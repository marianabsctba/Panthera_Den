"""O Den para fora: chaves de API, a pergunta "pode?" dos sistemas da organização e as sessões do bastion."""

import gzip
import hashlib
import re
import secrets
from datetime import UTC, datetime, timedelta
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from den_api import permissoes
from den_api.nucleo import auditar, da_organizacao, exige

rotas = APIRouter()
PREFIXO = "den_"
PORTA_SSH = 2232
PORTAS = {"ssh": PORTA_SSH, "postgres": 55432, "mysql": 33306}
# Bilhete de entrada: o tempo para começar a conexão (a sessão dura o que o acesso durar) e quantas conexões abre.
MINUTOS_DO_BILHETE = 15
USOS_DO_BILHETE = 5


def _resumo(chave):
    return hashlib.sha256(chave.encode()).hexdigest()


# ------------------------------------------------------------------ chaves de API

class NovaChave(BaseModel):
    nome: str = Field(min_length=1, max_length=120)


@rotas.get("/api/chaves")
def listar_chaves(request: Request, sessao=Depends(exige(permissoes.GERIR_CHAVES))):
    with da_organizacao(request, sessao) as con:
        return con.execute("""SELECT c.id, c.nome, c.inicio, c.criada_em, c.usada_em, c.revogada_em, i.nome AS criada_por
                                FROM chaves_de_api c JOIN identidades i ON i.id = c.criada_por ORDER BY c.criada_em DESC""").fetchall()


@rotas.post("/api/chaves", status_code=201)
def criar_chave(dados: NovaChave, request: Request, sessao=Depends(exige(permissoes.GERIR_CHAVES))):
    """A chave aparece uma vez só. O Den guarda o resumo dela e os primeiros caracteres, para reconhecer depois."""
    chave = PREFIXO + secrets.token_urlsafe(32)
    with da_organizacao(request, sessao) as con:
        linha = con.execute(
            "INSERT INTO chaves_de_api (organizacao_id, nome, inicio, resumo, criada_por) VALUES (%s, %s, %s, %s, %s) RETURNING id",
            (sessao["organizacao_id"], dados.nome.strip(), chave[:12], _resumo(chave), sessao["identidade_id"])).fetchone()
        auditar(con, request, sessao, "chave.criada", "chave", linha["id"], {"nome": dados.nome, "inicio": chave[:12]})
    return {"id": linha["id"], "chave": chave}


@rotas.post("/api/chaves/{chave_id}/revogar")
def revogar_chave(chave_id: UUID, request: Request, sessao=Depends(exige(permissoes.GERIR_CHAVES))):
    with da_organizacao(request, sessao) as con:
        linha = con.execute("UPDATE chaves_de_api SET revogada_em = now() WHERE id = %s AND revogada_em IS NULL RETURNING nome",
                            (chave_id,)).fetchone()
        if not linha:
            raise HTTPException(status_code=409, detail="Esta chave não está ativa.")
        auditar(con, request, sessao, "chave.revogada", "chave", chave_id, {"nome": linha["nome"]})
    return {"revogada": True}


# ------------------------------------------------------------------ pode?

class Pergunta(BaseModel):
    # O id da identidade no Den, o e-mail da pessoa ou o identificador da máquina ou do agente.
    identidade: str = Field(min_length=1, max_length=512)
    direito: UUID


def _organizacao_da_chave(request: Request):
    cabecalho = request.headers.get("authorization", "")
    chave = cabecalho[7:].strip() if cabecalho[:7].lower() == "bearer " else ""
    if not chave.startswith(PREFIXO) or len(chave) > 100:
        raise HTTPException(status_code=401, headers={"WWW-Authenticate": "Bearer"})
    with request.app.state.banco.connection() as con:
        linha = con.execute("SELECT * FROM den_chave(%s)", (_resumo(chave),)).fetchone()
    if not linha:
        raise HTTPException(status_code=401, headers={"WWW-Authenticate": "Bearer"})
    return linha["organizacao_id"]


@rotas.post("/api/v1/verificar")
def verificar(pergunta: Pergunta, request: Request):
    """Na dúvida, nega: identidade ou direito de outra organização, identidade parada ou motor fora do ar, a resposta é não.
    Só o motor de autorização decide, então o prazo de cada acesso vale aqui também."""
    organizacao = _organizacao_da_chave(request)
    with request.app.state.banco.connection() as con, con.transaction():
        con.execute("SELECT set_config('den.organizacao', %s, true)", (str(organizacao),))
        campo = "i.id = %s::uuid" if re.fullmatch(r"[0-9a-fA-F-]{36}", pergunta.identidade) else "(lower(i.email) = lower(%s) OR i.externo_id = %s)"
        valores = [pergunta.identidade] if "uuid" in campo else [pergunta.identidade, pergunta.identidade]
        quem = con.execute(f"""SELECT i.id FROM identidades i WHERE {campo} AND i.estado = 'ativa'
                                 AND (i.expira_em IS NULL OR i.expira_em > now())""", valores).fetchall()
        direito = con.execute("SELECT id FROM direitos WHERE id = %s", (pergunta.direito,)).fetchone()
    if len(quem) != 1 or not direito:
        return {"pode": False}
    try:
        return {"pode": request.app.state.motor.pode(quem[0]["id"], direito["id"])}
    except Exception:
        return {"pode": False, "motivo": "motor de autorização indisponível"}


# ------------------------------------------------------------------ sessões do bastion

def _alvos_da_organizacao(con):
    return {f"den-{r['id']}": r["nome"] for r in con.execute("SELECT id, nome FROM recursos WHERE alvo_host IS NOT NULL").fetchall()}


def _sessoes_da_organizacao(request, sessao, so_ativas=False):
    if not request.app.state.bastion:
        raise HTTPException(status_code=503, detail="O bastion não está configurado nesta instalação.")
    with da_organizacao(request, sessao) as con:
        alvos = _alvos_da_organizacao(con)
    # Uma instalação, um bastion: o que é de outra organização nem sai daqui.
    resultado = []
    for s in request.app.state.bastion.sessoes(so_ativas=so_ativas, limite=500):
        nomes = [(t.get("target") or {}).get("name") for t in s.get("target_sessions", [])]
        da_org = [n for n in nomes if n in alvos]
        if da_org:
            resultado.append({"id": s["id"], "pessoa": s.get("username"), "protocolo": s.get("protocol"), "origem": s.get("remote_address"),
                              "inicio": s.get("started"), "fim": s.get("ended"), "alvo": alvos[da_org[0]], "ativa": not s.get("ended")})
    return resultado


def _sessoes_arquivadas(request, sessao):
    with da_organizacao(request, sessao) as con:
        return con.execute("""SELECT g.sessao_id::text AS id, g.pessoa, g.protocolo, g.origem, g.inicio, g.fim, r.nome AS alvo, g.resumo, g.tamanho
                                FROM gravacoes g JOIN recursos r ON r.id = g.recurso_id ORDER BY g.inicio DESC LIMIT 1000""").fetchall()


@rotas.get("/api/sessoes")
def listar_sessoes(request: Request, ativas: bool = False, sessao=Depends(exige(permissoes.VER_SESSOES))):
    """As sessões arquivadas vêm do Den, que guarda para sempre; as abertas e as recém-terminadas, do bastion.
    Com o bastion fora do ar, o histórico continua aqui."""
    arquivadas = [] if ativas else [{**g, "ativa": False, "arquivada": True} for g in _sessoes_arquivadas(request, sessao)]
    vistas = {g["id"] for g in arquivadas}
    try:
        recentes = [{**s, "arquivada": False} for s in _sessoes_da_organizacao(request, sessao, ativas) if s["id"] not in vistas]
    except Exception:
        if ativas:
            raise HTTPException(status_code=503, detail="O bastion não respondeu.") from None
        recentes = []
    return sorted(recentes + arquivadas, key=lambda s: str(s["inicio"]), reverse=True)


@rotas.get("/api/sessoes/{sessao_id}/gravacao")
def gravacao_da_sessao(sessao_id: UUID, request: Request, sessao=Depends(exige(permissoes.VER_SESSOES))):
    """A gravação de terminal da sessão, para o player da console. Do arquivo do Den quando já foi arquivada,
    conferida contra o resumo gravado; do bastion enquanto ainda não foi. Quem assistiu fica na auditoria."""
    with da_organizacao(request, sessao) as con:
        arquivo = con.execute("SELECT conteudo, resumo, formato FROM gravacoes WHERE sessao_id = %s", (sessao_id,)).fetchone()
    if arquivo:
        conteudo, formato = gzip.decompress(arquivo["conteudo"]), arquivo["formato"]
        if hashlib.sha256(conteudo).hexdigest() != arquivo["resumo"]:
            raise HTTPException(status_code=409, detail="A gravação arquivada não confere com o resumo gravado: ela foi alterada.")
    else:
        recente = next((s for s in _sessoes_da_organizacao(request, sessao) if s["id"] == str(sessao_id)), None)
        if not recente:
            raise HTTPException(status_code=404)
        if recente["protocolo"] in ("PostgreSQL", "MySQL"):
            formato, conteudo = "consultas-v1", request.app.state.bastion.consultas_da_sessao(str(sessao_id), recente["inicio"]).encode()
        else:
            terminais = [g for g in request.app.state.bastion.gravacoes(sessao_id) if g["kind"] == "Terminal"]
            if not terminais:
                raise HTTPException(status_code=404, detail="Esta sessão não tem gravação de terminal.")
            formato, conteudo = "asciicast-v2", request.app.state.bastion.gravacao_em_asciicast(terminais[0]["id"]).encode()
    with da_organizacao(request, sessao) as con:
        auditar(con, request, sessao, "gravacao.assistida", "sessao_do_bastion", sessao_id, {"do_arquivo": bool(arquivo)})
    # Sessão de banco não tem tela: a gravação é a lista das consultas, uma por linha.
    return Response(conteudo, media_type="application/x-asciicast" if formato == "asciicast-v2" else "application/x-ndjson")


@rotas.post("/api/sessoes/{sessao_id}/encerrar")
def encerrar_sessao(sessao_id: UUID, request: Request, sessao=Depends(exige(permissoes.REVOGAR_ACESSOS))):
    if str(sessao_id) not in {s["id"] for s in _sessoes_da_organizacao(request, sessao, True)}:
        raise HTTPException(status_code=404)
    request.app.state.bastion.encerrar(sessao_id)
    with da_organizacao(request, sessao) as con:
        auditar(con, request, sessao, "sessao.encerrada", "sessao_do_bastion", sessao_id)
    return {"encerrada": True}


@rotas.get("/api/meus-servidores")
def meus_servidores(request: Request, sessao=Depends(exige(permissoes.VER_CATALOGO))):
    """Os servidores e bancos que a pessoa pode acessar agora pelo bastion, com o que ela precisa para entrar."""
    with da_organizacao(request, sessao) as con:
        servidores = con.execute(
            """SELECT r.id AS recurso_id, r.nome, r.alvo_usuario, r.alvo_protocolo AS protocolo, r.alvo_banco AS banco,
                      d.nome AS direito, d.privilegiado, c.expira_em
                 FROM concessoes c JOIN direitos d ON d.id = c.direito_id JOIN recursos r ON r.id = d.recurso_id
                WHERE c.identidade_id = %s AND c.revogada_em IS NULL AND (c.expira_em IS NULL OR c.expira_em > now())
                  AND r.alvo_host IS NOT NULL
                ORDER BY r.nome""", (sessao["identidade_id"],)).fetchall()
    return {"email": sessao["email"], "porta_ssh": PORTA_SSH, "portas": PORTAS, "servidores": servidores}


@rotas.post("/api/meus-servidores/{recurso_id}/bilhete", status_code=201)
def bilhete_de_entrada(recurso_id: UUID, request: Request, sessao=Depends(exige(permissoes.VER_CATALOGO))):
    """Um bilhete para entrar num banco pelo bastion, para o cliente que não mostra o aviso de aprovação.

    Quem pede já entrou na console com o autenticador, e o bilhete é dela: vale por pouco tempo, para poucas
    conexões, só no alvo dela, e cai junto com o acesso. Aparece uma vez só.
    """
    if not request.app.state.bastion:
        raise HTTPException(status_code=503, detail="O bastion não está configurado nesta instalação.")
    with da_organizacao(request, sessao) as con:
        acesso = con.execute(
            """SELECT r.nome, r.alvo_protocolo, CASE WHEN bool_or(c.expira_em IS NULL) THEN NULL ELSE max(c.expira_em) END AS expira_em
                 FROM concessoes c JOIN direitos d ON d.id = c.direito_id JOIN recursos r ON r.id = d.recurso_id
                WHERE c.identidade_id = %s AND r.id = %s AND c.revogada_em IS NULL AND (c.expira_em IS NULL OR c.expira_em > now())
                GROUP BY r.nome, r.alvo_protocolo""", (sessao["identidade_id"], recurso_id)).fetchone()
        if not acesso:
            raise HTTPException(status_code=404, detail="Você não tem acesso liberado a este recurso agora.")
        if acesso["alvo_protocolo"] not in ("postgres", "mysql"):
            raise HTTPException(status_code=422, detail="Bilhete é para banco. No servidor, entre por SSH e aprove aqui.")
        vence = datetime.now(UTC) + timedelta(minutes=MINUTOS_DO_BILHETE)
        if acesso["expira_em"]:
            vence = min(vence, acesso["expira_em"])
        try:
            segredo = request.app.state.bastion.emitir_bilhete(sessao["email"], recurso_id, vence.isoformat(), USOS_DO_BILHETE,
                                                               f"Den: {sessao['nome']}")
        except Exception:
            raise HTTPException(status_code=503, detail="O bastion não emitiu o bilhete. Tente de novo em instantes.") from None
        auditar(con, request, sessao, "bastion.bilhete", "recurso", recurso_id,
                {"recurso": acesso["nome"], "vence_em": vence.isoformat(), "usos": USOS_DO_BILHETE})
    return {"usuario": f"ticket-{segredo}", "vence_em": vence, "usos": USOS_DO_BILHETE, "porta": PORTAS[acesso["alvo_protocolo"]]}
