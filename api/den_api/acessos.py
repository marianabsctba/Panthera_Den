"""Pedidos de acesso, decisão e concessões.

Acesso com prazo vence sozinho em dois lugares: o motor de autorização recusa depois do prazo, porque a
concessão vai para ele com a validade, e o expirador marca o vencimento aqui e limpa lá. Se o expirador
atrasar, o acesso já não vale.
"""

from datetime import timedelta
from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, Header, HTTPException, Request
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field

from den_api import integracoes, permissoes, segregacao
from den_api.nucleo import TAMANHO_DA_PAGINA, auditar, avisar_saida, chave_da_autorizacao, da_organizacao, exige

rotas = APIRouter()


class NovoPedido(BaseModel):
    direito_id: UUID
    identidade_id: UUID | None = None
    motivo: str = Field(min_length=3, max_length=1000)
    horas: int | None = Field(default=None, ge=1, le=9600)
    # O chamado no ITSM da organização (Jira, ServiceNow) que justifica o pedido.
    chamado: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_-]{2,40}$")


class Decisao(BaseModel):
    aprovar: bool
    motivo: str = Field(default="", max_length=1000)


class Revogacao(BaseModel):
    motivo: str = Field(min_length=3, max_length=1000)


def _avisar_bastion(con, organizacao_id, tipo, identidade_id, direito_id, concessao_id, expira_em=None):
    """Acesso a servidor ou banco atrás do bastion vai também para ele. Só pessoa entra pelo bastion: ela aprova a sessão no navegador."""
    alvo = con.execute(
        """SELECT i.email, r.id AS recurso_id, r.nome AS recurso, r.alvo_host, r.alvo_porta, r.alvo_usuario, r.alvo_autenticacao, r.alvo_protocolo,
                  r.alvo_conferir_certificado, r.alvo_nuvem_papel, r.alvo_credencial, r.alvo_url,
                  r.organizacao_id, d.nome AS direito
             FROM identidades i, direitos d JOIN recursos r ON r.id = d.recurso_id
            WHERE i.id = %s AND d.id = %s AND i.tipo = 'pessoa' AND i.email IS NOT NULL AND r.alvo_host IS NOT NULL
              AND r.alvo_protocolo NOT IN ('ad', 'sqlserver', 'oracle')""",
        (identidade_id, direito_id)).fetchone()
    if not alvo:
        return
    if alvo["alvo_protocolo"] == "aws":
        # Conta da AWS não passa pelo bastion. Quando o acesso cai, as sessões temporárias do papel deixam de valer.
        if tipo == "bastion.retirar" and alvo["alvo_nuvem_papel"]:
            avisar_saida(con, organizacao_id, "nuvem.retirar", f"nuvem:{identidade_id}:{direito_id}", {
                "concessao_id": str(concessao_id), "email": alvo["email"],
                "recurso": {"id": str(alvo["recurso_id"]), "host": alvo["alvo_host"], "porta": alvo["alvo_porta"], "papel": alvo["alvo_nuvem_papel"],
                            "conferir_certificado": alvo["alvo_conferir_certificado"]}})
        return
    avisar_saida(con, organizacao_id, tipo, f"bastion:{identidade_id}:{direito_id}", {
        "concessao_id": str(concessao_id), "email": alvo["email"], "expira_em": expira_em,
        "recurso": {"id": str(alvo["recurso_id"]), "nome": alvo["recurso"], "host": alvo["alvo_host"], "porta": alvo["alvo_porta"],
                    "usuario": alvo["alvo_usuario"], "autenticacao": alvo["alvo_autenticacao"], "protocolo": alvo["alvo_protocolo"],
                    "conferir_certificado": alvo["alvo_conferir_certificado"], "credencial": alvo["alvo_credencial"], "url": alvo["alvo_url"],
                    "organizacao_id": str(alvo["organizacao_id"])},
        "direito": {"id": str(direito_id), "nome": alvo["direito"]},
    })


def conceder(con, request, sessao, pedido_id, identidade, direito, duracao, atribuicao_id=None):
    """Grava a concessão e o aviso ao motor de autorização na mesma transação."""
    linha = con.execute(
        """INSERT INTO concessoes (organizacao_id, identidade_id, direito_id, pedido_id, atribuicao_id, expira_em)
           VALUES (%s, %s, %s, %s, %s, CASE WHEN %s::interval IS NULL AND %s::timestamptz IS NULL THEN NULL
                                            ELSE least(now() + %s::interval, %s::timestamptz) END)
           RETURNING id, expira_em""",
        (sessao["organizacao_id"], identidade["id"], direito["id"], pedido_id, atribuicao_id, duracao, identidade["expira_em"],
         duracao, identidade["expira_em"])).fetchone()
    avisar_saida(con, sessao["organizacao_id"], "autorizacao.conceder", chave_da_autorizacao(identidade["id"], direito["id"]), {
        "concessao_id": str(linha["id"]), "identidade_id": str(identidade["id"]), "direito_id": str(direito["id"]),
        "expira_em": linha["expira_em"].isoformat() if linha["expira_em"] else None,
    })
    _avisar_bastion(con, sessao["organizacao_id"], "bastion.conceder", identidade["id"], direito["id"], linha["id"],
                    linha["expira_em"].isoformat() if linha["expira_em"] else None)
    auditar(con, request, sessao, "acesso.concedido", "concessao", linha["id"], {
        "identidade_id": str(identidade["id"]), "direito_id": str(direito["id"]), "pedido_id": str(pedido_id) if pedido_id else None,
        "expira_em": linha["expira_em"].isoformat() if linha["expira_em"] else None, "privilegiado": direito["privilegiado"],
        "atribuicao_id": str(atribuicao_id) if atribuicao_id else None,
    })
    return linha


def revogar(con, request, sessao, concessoes, motivo):
    """Retira as concessões vigentes da lista. Devolve quantas estavam vigentes."""
    if not concessoes:
        return 0
    retiradas = con.execute(
        """UPDATE concessoes SET revogada_em = now(), revogada_por = %s, motivo_da_revogacao = %s
            WHERE id = ANY(%s) AND revogada_em IS NULL RETURNING id, identidade_id, direito_id""",
        (sessao["identidade_id"], motivo, list(concessoes))).fetchall()
    for c in retiradas:
        avisar_saida(con, sessao["organizacao_id"], "autorizacao.retirar", chave_da_autorizacao(c["identidade_id"], c["direito_id"]), {
            "concessao_id": str(c["id"]), "identidade_id": str(c["identidade_id"]), "direito_id": str(c["direito_id"]),
        })
        _avisar_bastion(con, sessao["organizacao_id"], "bastion.retirar", c["identidade_id"], c["direito_id"], c["id"])
        auditar(con, request, sessao, "acesso.revogado", "concessao", c["id"], {
            "identidade_id": str(c["identidade_id"]), "direito_id": str(c["direito_id"]), "motivo": motivo,
        })
    return len(retiradas)


def _identidade_valida(con, identidade_id):
    alvo = con.execute(
        "SELECT id, tipo, dono_id, estado, expira_em, (expira_em IS NOT NULL AND expira_em <= now()) AS vencida FROM identidades WHERE id = %s",
        (identidade_id,)).fetchone()
    if not alvo:
        raise HTTPException(status_code=404, detail="Identidade não encontrada.")
    if alvo["estado"] != "ativa" or alvo["vencida"]:
        raise HTTPException(status_code=422, detail="A identidade não está ativa.")
    return alvo


@rotas.post("/api/pedidos", status_code=201)
def pedir(dados: NovoPedido, request: Request, chave: str | None = Header(default=None, alias="Idempotency-Key", max_length=128),
          sessao=Depends(exige(permissoes.PEDIR_ACESSO))):
    """Repetir o mesmo pedido com a mesma chave devolve o primeiro, sem criar outro: quem tenta de novo depois
    de uma queda de rede não pede duas vezes."""
    if chave is not None and len(chave) < 8:
        raise HTTPException(status_code=422, detail="A chave de idempotência precisa de 8 caracteres ou mais.")
    para = dados.identidade_id or sessao["identidade_id"]
    with da_organizacao(request, sessao) as con:
        if chave:
            anterior = con.execute("SELECT id, estado FROM pedidos WHERE chave_de_idempotencia = %s", (chave,)).fetchone()
            if anterior:
                return anterior
        alvo = _identidade_valida(con, para)
        # Para outra pessoa, só quem administra. Para a própria máquina ou o próprio agente, quem responde por eles.
        if para != sessao["identidade_id"] and not permissoes.pode(sessao["perfil"], permissoes.PEDIR_PARA_OUTROS) \
                and alvo["dono_id"] != sessao["identidade_id"]:
            raise HTTPException(status_code=403, detail="Você só pede acesso para você e para as identidades de que é responsável.")
        direito = con.execute(
            "SELECT id, privilegiado, exige_aprovacao, duracao_maxima FROM direitos WHERE id = %s FOR SHARE", (dados.direito_id,)).fetchone()
        if not direito:
            raise HTTPException(status_code=404, detail="Direito não encontrado.")
        maximo = direito["duracao_maxima"]
        duracao = timedelta(hours=dados.horas) if dados.horas else maximo
        if maximo and duracao > maximo:
            raise HTTPException(status_code=422, detail=f"Este acesso dura no máximo {int(maximo.total_seconds() // 3600)} horas.")
        if con.execute("SELECT 1 FROM concessoes WHERE identidade_id = %s AND direito_id = %s AND revogada_em IS NULL",
                       (para, direito["id"])).fetchone():
            raise HTTPException(status_code=409, detail="Este acesso já está concedido.")
        segregacao.barrar(con, para, [direito["id"]])
        conferido = integracoes.conferir_chamado(con, request, dados.chamado, direito["privilegiado"])
        automatico = not direito["exige_aprovacao"]
        try:
            with con.transaction():
                pedido = con.execute(
                    """INSERT INTO pedidos (organizacao_id, identidade_id, direito_id, solicitante_id, motivo, duracao, estado,
                                            decidido_em, motivo_da_decisao, chave_de_idempotencia, chamado, chamado_conferido)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, CASE WHEN %s THEN now() END, %s, %s, %s, %s) RETURNING id, estado""",
                    (sessao["organizacao_id"], para, direito["id"], sessao["identidade_id"], dados.motivo, duracao,
                     "aprovado" if automatico else "pendente", automatico,
                     "aprovado pela regra do direito" if automatico else None, chave, dados.chamado,
                     Jsonb(conferido) if conferido else None)).fetchone()
        except psycopg.errors.UniqueViolation as erro:
            if "chave_de_idempotencia" in str(erro.diag.constraint_name or ""):
                return con.execute("SELECT id, estado FROM pedidos WHERE chave_de_idempotencia = %s", (chave,)).fetchone()
            raise HTTPException(status_code=409, detail="Já existe um pedido pendente deste acesso.") from None
        auditar(con, request, sessao, "pedido.criado", "pedido", pedido["id"], {
            "identidade_id": str(para), "direito_id": str(direito["id"]), "motivo": dados.motivo,
            "horas": int(duracao.total_seconds() // 3600) if duracao else None, "automatico": automatico,
            **({"chamado": dados.chamado, "chamado_conferido": conferido} if dados.chamado else {}),
        })
        if automatico:
            conceder(con, request, sessao, pedido["id"], alvo, direito, duracao)
    return pedido


@rotas.get("/api/pedidos")
def listar_pedidos(request: Request, estado: str = "pendente", sessao=Depends(exige(permissoes.VER_CATALOGO))):
    valores = []
    filtro = ""
    if estado in ("pendente", "aprovado", "negado", "cancelado"):
        filtro = "WHERE p.estado = %s"
        valores.append(estado)
    with da_organizacao(request, sessao) as con:
        return con.execute(f"""
            SELECT p.id, p.estado, p.motivo, p.criado_em, p.decidido_em, p.motivo_da_decisao, p.chamado, p.chamado_conferido,
                   (extract(epoch FROM p.duracao) / 3600)::int AS horas,
                   i.id AS identidade_id, i.nome AS identidade, i.tipo AS tipo_da_identidade, i.dono_id,
                   s.id AS solicitante_id, s.nome AS solicitante, a.nome AS decidido_por,
                   d.nome AS direito, d.privilegiado, r.nome AS recurso
              FROM pedidos p
              JOIN identidades i ON i.id = p.identidade_id
              JOIN identidades s ON s.id = p.solicitante_id
              LEFT JOIN identidades a ON a.id = p.decidido_por
              JOIN direitos d ON d.id = p.direito_id
              JOIN recursos r ON r.id = d.recurso_id
              {filtro} ORDER BY p.criado_em DESC, p.id LIMIT {TAMANHO_DA_PAGINA}""", valores).fetchall()


@rotas.post("/api/pedidos/{pedido_id}/decidir")
def decidir(pedido_id: UUID, dados: Decisao, request: Request, sessao=Depends(exige(permissoes.DECIDIR_PEDIDOS))):
    if not dados.aprovar and len(dados.motivo.strip()) < 3:
        raise HTTPException(status_code=422, detail="Diga por que o pedido foi negado.")
    with da_organizacao(request, sessao) as con:
        pedido = con.execute(
            """SELECT p.*, i.dono_id FROM pedidos p JOIN identidades i ON i.id = p.identidade_id
                WHERE p.id = %s FOR UPDATE OF p""", (pedido_id,)).fetchone()
        if not pedido:
            raise HTTPException(status_code=404)
        if pedido["estado"] != "pendente":
            raise HTTPException(status_code=409, detail="Este pedido já foi decidido.")
        eu = sessao["identidade_id"]
        if eu in (pedido["solicitante_id"], pedido["identidade_id"], pedido["dono_id"]):
            raise HTTPException(status_code=403, detail="Quem pede, recebe ou responde pela identidade não decide o próprio pedido.")
        if dados.aprovar:
            alvo = _identidade_valida(con, pedido["identidade_id"])
            # Entre o pedido e a decisão a pessoa pode ter ganhado outro acesso: confere de novo.
            segregacao.barrar(con, pedido["identidade_id"], [pedido["direito_id"]])
            direito = con.execute("SELECT id, privilegiado FROM direitos WHERE id = %s", (pedido["direito_id"],)).fetchone()
        con.execute("UPDATE pedidos SET estado = %s, decidido_por = %s, decidido_em = now(), motivo_da_decisao = %s WHERE id = %s",
                    ("aprovado" if dados.aprovar else "negado", eu, dados.motivo.strip() or None, pedido_id))
        auditar(con, request, sessao, "pedido.aprovado" if dados.aprovar else "pedido.negado", "pedido", pedido_id,
                {"motivo": dados.motivo.strip() or None})
        if dados.aprovar:
            try:
                with con.transaction():
                    conceder(con, request, sessao, pedido_id, alvo, direito, pedido["duracao"])
            except psycopg.errors.UniqueViolation:
                raise HTTPException(status_code=409, detail="Este acesso já está concedido.") from None
    return {"estado": "aprovado" if dados.aprovar else "negado"}


@rotas.get("/api/concessoes")
def listar_concessoes(request: Request, vigentes: bool = True, identidade: UUID | None = None,
                      sessao=Depends(exige(permissoes.VER_CATALOGO))):
    filtros, valores = [], []
    if vigentes:
        filtros.append("c.revogada_em IS NULL")
    if identidade:
        filtros.append("c.identidade_id = %s")
        valores.append(identidade)
    onde = ("WHERE " + " AND ".join(filtros)) if filtros else ""
    with da_organizacao(request, sessao) as con:
        return con.execute(f"""
            SELECT c.id, c.inicio, c.expira_em, c.revogada_em, c.motivo_da_revogacao,
                   i.id AS identidade_id, i.nome AS identidade, i.tipo AS tipo_da_identidade,
                   d.nome AS direito, d.privilegiado, r.nome AS recurso, rv.nome AS revogada_por
              FROM concessoes c
              JOIN identidades i ON i.id = c.identidade_id
              JOIN direitos d ON d.id = c.direito_id
              JOIN recursos r ON r.id = d.recurso_id
              LEFT JOIN identidades rv ON rv.id = c.revogada_por
              {onde} ORDER BY c.inicio DESC, c.id LIMIT {TAMANHO_DA_PAGINA}""", valores).fetchall()


@rotas.post("/api/concessoes/{concessao_id}/revogar")
def revogar_concessao(concessao_id: UUID, dados: Revogacao, request: Request, sessao=Depends(exige(permissoes.REVOGAR_ACESSOS))):
    with da_organizacao(request, sessao) as con:
        if not revogar(con, request, sessao, [concessao_id], dados.motivo):
            raise HTTPException(status_code=409, detail="Este acesso não está vigente.")
    return {"revogado": True}
