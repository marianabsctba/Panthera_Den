"""Retirada de senha com controle duplo.

Para quando o bastion não serve: console física, ferramenta que não passa por ele, emergência. Quem tem acesso ao
recurso pede, com o motivo; outra pessoa aprova (ninguém aprova o próprio pedido); a senha fica com uma pessoa por vez,
pelo tempo aprovado, e cada vez que ela aparece na tela fica na auditoria. Quando volta, ou quando o prazo vence, o Den
troca a senha: quem viu sai sem ela valendo.
"""

import logging
from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from den_api import permissoes
from den_api.nucleo import auditar, da_organizacao, exige

rotas = APIRouter()
log = logging.getLogger("den_api")


class NovaRetirada(BaseModel):
    recurso_id: UUID
    motivo: str = Field(min_length=3, max_length=1000)
    minutos: int = Field(default=60, ge=5, le=480)


class Decisao(BaseModel):
    aprovar: bool
    motivo: str = Field(default="", max_length=1000)


@rotas.get("/api/retiradas")
def listar(request: Request, sessao=Depends(exige(permissoes.VER_CATALOGO))):
    """As retiradas da organização, e os recursos com senha no cofre que a pessoa pode pedir agora."""
    with da_organizacao(request, sessao) as con:
        retiradas = con.execute(
            """SELECT x.id, x.recurso_id, r.nome AS recurso, r.alvo_protocolo AS protocolo, x.identidade_id, i.nome AS pessoa, x.motivo, x.minutos,
                      x.estado, x.pedida_em, x.decidida_por, x.decidida_em, x.motivo_da_decisao, x.vence_em, x.vezes_revelada, x.revelada_em,
                      x.fechada_em, x.fechada_por
                 FROM retiradas x JOIN recursos r ON r.id = x.recurso_id JOIN identidades i ON i.id = x.identidade_id
                ORDER BY x.estado = 'pendente' DESC, x.estado = 'em_uso' DESC, x.pedida_em DESC LIMIT 300""").fetchall()
        recursos = con.execute(
            """SELECT DISTINCT r.id, r.nome, r.alvo_protocolo AS protocolo, r.alvo_usuario
                 FROM concessoes c JOIN direitos d ON d.id = c.direito_id JOIN recursos r ON r.id = d.recurso_id
                WHERE c.identidade_id = %s AND c.revogada_em IS NULL AND (c.expira_em IS NULL OR c.expira_em > now())
                  AND r.alvo_autenticacao = 'senha' AND r.credencial_gravada_em IS NOT NULL AND r.tipo <> 'segredo'
                ORDER BY r.nome""", (sessao["identidade_id"],)).fetchall()
    return {"eu": sessao["identidade_id"], "retiradas": retiradas, "recursos": recursos}


@rotas.post("/api/retiradas", status_code=201)
def pedir(dados: NovaRetirada, request: Request, sessao=Depends(exige(permissoes.PEDIR_ACESSO))):
    with da_organizacao(request, sessao) as con:
        recurso = con.execute("SELECT nome, tipo, alvo_autenticacao, credencial_gravada_em FROM recursos WHERE id = %s", (dados.recurso_id,)).fetchone()
        if not recurso:
            raise HTTPException(status_code=404)
        if recurso["tipo"] == "segredo":
            raise HTTPException(status_code=422, detail="Segredo de aplicação é lido pelas máquinas, pela API do Den, não retirado por pessoas.")
        if recurso["alvo_autenticacao"] != "senha" or not recurso["credencial_gravada_em"]:
            raise HTTPException(status_code=422, detail="Este recurso não tem senha no cofre para retirar.")
        # Retirar a senha é um jeito de usar o acesso: só quem tem o acesso vigente pode pedir.
        if not con.execute("""SELECT 1 FROM concessoes c JOIN direitos d ON d.id = c.direito_id
                               WHERE c.identidade_id = %s AND d.recurso_id = %s AND c.revogada_em IS NULL
                                 AND (c.expira_em IS NULL OR c.expira_em > now())""", (sessao["identidade_id"], dados.recurso_id)).fetchone():
            raise HTTPException(status_code=403, detail="Você precisa ter acesso vigente a este recurso para retirar a senha. Peça o acesso antes.")
        try:
            with con.transaction():
                linha = con.execute("""INSERT INTO retiradas (organizacao_id, recurso_id, identidade_id, motivo, minutos)
                                       VALUES (%s, %s, %s, %s, %s) RETURNING id""",
                                    (sessao["organizacao_id"], dados.recurso_id, sessao["identidade_id"], dados.motivo.strip(), dados.minutos)).fetchone()
        except psycopg.errors.UniqueViolation:
            raise HTTPException(status_code=409, detail="Você já tem um pedido aberto para esta senha.") from None
        auditar(con, request, sessao, "retirada.pedida", "retirada", linha["id"],
                {"recurso_id": str(dados.recurso_id), "recurso": recurso["nome"], "motivo": dados.motivo, "minutos": dados.minutos})
    return linha


def _retirada(con, retirada_id):
    linha = con.execute("""SELECT x.*, r.nome AS recurso, r.alvo_protocolo, r.rotaciona, r.alvo_host, r.alvo_porta, r.alvo_usuario
                             FROM retiradas x JOIN recursos r ON r.id = x.recurso_id WHERE x.id = %s FOR UPDATE OF x""",
                        (retirada_id,)).fetchone()
    if not linha:
        raise HTTPException(status_code=404)
    return linha


@rotas.post("/api/retiradas/{retirada_id}/decidir")
def decidir(retirada_id: UUID, dados: Decisao, request: Request, sessao=Depends(exige(permissoes.DECIDIR_PEDIDOS))):
    with da_organizacao(request, sessao) as con:
        retirada = _retirada(con, retirada_id)
        if retirada["identidade_id"] == sessao["identidade_id"]:
            raise HTTPException(status_code=403, detail="Controle duplo: outra pessoa precisa decidir o seu pedido.")
        if retirada["estado"] != "pendente":
            raise HTTPException(status_code=409, detail="Este pedido já foi decidido.")
        if not dados.aprovar and len(dados.motivo.strip()) < 3:
            raise HTTPException(status_code=422, detail="Diga por que negou.")
        if dados.aprovar:
            com_quem = con.execute("""SELECT i.nome, x.vence_em FROM retiradas x JOIN identidades i ON i.id = x.identidade_id
                                       WHERE x.recurso_id = %s AND x.estado = 'em_uso'""", (retirada["recurso_id"],)).fetchone()
            if com_quem:
                raise HTTPException(status_code=409, detail=f"A senha está com {com_quem['nome']} agora. Aprove quando ela voltar.")
        con.execute("""UPDATE retiradas SET estado = %s, decidida_por_id = %s, decidida_por = %s, decidida_em = now(), motivo_da_decisao = %s,
                              vence_em = CASE WHEN %s THEN now() + make_interval(mins => minutos) END
                        WHERE id = %s""",
                    ("em_uso" if dados.aprovar else "negada", sessao["identidade_id"], sessao["nome"], dados.motivo.strip() or None,
                     dados.aprovar, retirada_id))
        auditar(con, request, sessao, "retirada.aprovada" if dados.aprovar else "retirada.negada", "retirada", retirada_id,
                {"recurso": retirada["recurso"], "pedida_por": str(retirada["identidade_id"]), "motivo": dados.motivo, "minutos": retirada["minutos"]})
    return {"estado": "em_uso" if dados.aprovar else "negada"}


@rotas.post("/api/retiradas/{retirada_id}/revelar")
def revelar(retirada_id: UUID, request: Request, response: Response, sessao=Depends(exige(permissoes.PEDIR_ACESSO))):
    """A senha, para quem pediu e foi aprovado, dentro do prazo. Cada vez que ela aparece fica na auditoria."""
    if not request.app.state.cofre_da_retirada:
        raise HTTPException(status_code=503, detail="A retirada de senha não está configurada nesta instalação.")
    response.headers["Cache-Control"] = "no-store"
    with da_organizacao(request, sessao) as con:
        retirada = _retirada(con, retirada_id)
        if retirada["identidade_id"] != sessao["identidade_id"]:
            raise HTTPException(status_code=403, detail="Só quem pediu vê a senha.")
        if retirada["estado"] != "em_uso" or con.execute("SELECT %s <= now() AS venceu", (retirada["vence_em"],)).fetchone()["venceu"]:
            raise HTTPException(status_code=409, detail="Esta retirada não está valendo.")
        try:
            guardado = request.app.state.cofre_da_retirada.ler(str(sessao["organizacao_id"]), str(retirada["recurso_id"]))
        except Exception:
            log.exception("falha ao ler do cofre")
            raise HTTPException(status_code=503, detail="O cofre não respondeu. Tente de novo em instantes.") from None
        if not guardado or not guardado.get("senha"):
            raise HTTPException(status_code=404, detail="Não há senha no cofre para este recurso.")
        con.execute("UPDATE retiradas SET vezes_revelada = vezes_revelada + 1, revelada_em = now() WHERE id = %s", (retirada_id,))
        auditar(con, request, sessao, "senha.revelada", "retirada", retirada_id,
                {"recurso": retirada["recurso"], "vez": retirada["vezes_revelada"] + 1})
    resposta = {"senha": guardado["senha"], "usuario": retirada["alvo_usuario"], "endereco": f"{retirada['alvo_host']}:{retirada['alvo_porta']}",
                "vence_em": retirada["vence_em"]}
    if guardado.get("chave_de_acesso"):
        # Conta da AWS: a chave de acesso vai junto da chave secreta (a "senha").
        resposta["chave_de_acesso"] = guardado["chave_de_acesso"]
    return resposta


def fechar(con, request, sessao, retirada, estado, acao):
    """Fecha a retirada e põe a troca da senha na fila, se o Den sabe trocar ali. A senha vista deixa de valer."""
    con.execute("UPDATE retiradas SET estado = %s, fechada_em = now(), fechada_por = %s WHERE id = %s", (estado, sessao["nome"], retirada["id"]))
    troca = retirada["rotaciona"] and retirada["vezes_revelada"] > 0
    if troca:
        con.execute("""INSERT INTO rotacoes (organizacao_id, recurso_id, motivo, pedida_por) VALUES (%s, %s, 'retirada', %s)
                       ON CONFLICT DO NOTHING""", (retirada["organizacao_id"], retirada["recurso_id"], f"Den: retirada de {sessao['nome']}"))
    auditar(con, request, sessao, acao, "retirada", retirada["id"],
            {"recurso": retirada["recurso"], "vezes_revelada": retirada["vezes_revelada"], "troca_na_fila": troca,
             **({} if troca or not retirada["vezes_revelada"] else {"aviso": "troque a senha no destino e grave a nova no cofre"})})
    return troca


@rotas.post("/api/retiradas/{retirada_id}/devolver")
def devolver(retirada_id: UUID, request: Request, sessao=Depends(exige(permissoes.PEDIR_ACESSO))):
    with da_organizacao(request, sessao) as con:
        retirada = _retirada(con, retirada_id)
        if retirada["identidade_id"] != sessao["identidade_id"]:
            raise HTTPException(status_code=403, detail="Só quem retirou devolve. Para tirar de alguém, encerre a retirada.")
        if retirada["estado"] != "em_uso":
            raise HTTPException(status_code=409, detail="Esta retirada não está em uso.")
        troca = fechar(con, request, sessao, retirada, "devolvida", "retirada.devolvida")
    return {"estado": "devolvida", "troca_na_fila": troca}


@rotas.post("/api/retiradas/{retirada_id}/encerrar")
def encerrar(retirada_id: UUID, request: Request, sessao=Depends(exige(permissoes.REVOGAR_ACESSOS))):
    """Tira a senha de quem está com ela antes do prazo, e a troca."""
    with da_organizacao(request, sessao) as con:
        retirada = _retirada(con, retirada_id)
        if retirada["estado"] != "em_uso":
            raise HTTPException(status_code=409, detail="Esta retirada não está em uso.")
        troca = fechar(con, request, sessao, retirada, "encerrada", "retirada.encerrada")
    return {"estado": "encerrada", "troca_na_fila": troca}


@rotas.post("/api/retiradas/{retirada_id}/cancelar")
def cancelar(retirada_id: UUID, request: Request, sessao=Depends(exige(permissoes.PEDIR_ACESSO))):
    with da_organizacao(request, sessao) as con:
        retirada = _retirada(con, retirada_id)
        if retirada["identidade_id"] != sessao["identidade_id"] or retirada["estado"] != "pendente":
            raise HTTPException(status_code=409, detail="Só o pedido ainda sem decisão, por quem pediu, pode ser cancelado.")
        con.execute("UPDATE retiradas SET estado = 'cancelada', fechada_em = now(), fechada_por = %s WHERE id = %s", (sessao["nome"], retirada_id))
        auditar(con, request, sessao, "retirada.cancelada", "retirada", retirada_id, {"recurso": retirada["recurso"]})
    return {"estado": "cancelada"}

