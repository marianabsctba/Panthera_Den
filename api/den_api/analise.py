"""Análise de sessão: as regras de risco e os alertas que o analista gravou.

As regras de fábrica valem em todas as organizações; cada uma pode desligar as que não servem para ela e criar as
próprias. Toda mudança de regra vai para a auditoria: desligar uma regra é decisão que alguém precisa poder conferir.
"""

import re
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from den_api import permissoes
from den_api.nucleo import auditar, da_organizacao, exige

rotas = APIRouter()


class NovaRegra(BaseModel):
    nome: str = Field(min_length=1, max_length=200)
    onde: Literal["terminal", "banco", "cluster"]
    padrao: str = Field(min_length=1, max_length=500)
    gravidade: Literal["baixa", "media", "alta", "critica"]
    acao: Literal["alertar", "encerrar", "encerrar_e_revogar"] = "alertar"


class Ligar(BaseModel):
    ativa: bool


@rotas.get("/api/analise")
def ver(request: Request, sessao=Depends(exige(permissoes.VER_SESSOES))):
    with da_organizacao(request, sessao) as con:
        eventos = con.execute(
            """SELECT e.id, e.sessao_id, e.pessoa, e.protocolo, e.regra, e.gravidade, e.trecho, e.momento, e.acao, e.criado_em, r.nome AS recurso
                 FROM eventos_de_sessao e JOIN recursos r ON r.id = e.recurso_id ORDER BY e.criado_em DESC LIMIT 500""").fetchall()
        regras = con.execute(
            """SELECT r.id, r.nome, r.onde, r.padrao, r.gravidade, r.acao, r.organizacao_id IS NULL AS de_fabrica, r.criada_por,
                      CASE WHEN r.organizacao_id IS NULL THEN NOT EXISTS (SELECT 1 FROM regras_desligadas d WHERE d.regra_id = r.id) ELSE r.ativa END AS ativa
                 FROM regras_de_sessao r ORDER BY r.onde, CASE r.gravidade WHEN 'critica' THEN 0 WHEN 'alta' THEN 1 WHEN 'media' THEN 2 ELSE 3 END, r.nome""").fetchall()
    return {"eventos": eventos, "regras": regras}


# Grupo que tem + ou * dentro e é ele mesmo repetido: (a+)+, (a|aa)*, (\w+\s?)*.
REPETICAO_ANINHADA = re.compile(r"\((?:[^()\\]|\\.)*(?:[+*]|\{\d*,\d*\})(?:[^()\\]|\\.)*\)(?:[+*]|\{\d*,\d*\})")


@rotas.post("/api/regras-de-sessao", status_code=201)
def criar(dados: NovaRegra, request: Request, sessao=Depends(exige(permissoes.GERIR_GOVERNANCA))):
    try:
        re.compile(dados.padrao, re.IGNORECASE)
    except re.error as erro:
        raise HTTPException(status_code=422, detail=f"O padrão não é uma expressão regular válida: {erro}") from None
    # O analista roda as regras de todas as organizações: um padrão com repetição dentro de repetição, como (a+)+, leva
    # tempo exponencial numa linha feita para isso e trava a análise de todo mundo.
    if REPETICAO_ANINHADA.search(dados.padrao) or len(dados.padrao) > 300:
        raise HTTPException(status_code=422, detail="O padrão tem repetição dentro de repetição (como (a+)+), ou é longo demais: "
                                                    "ele travaria a análise. Reescreva sem o grupo repetido.")
    with da_organizacao(request, sessao) as con:
        linha = con.execute("""INSERT INTO regras_de_sessao (organizacao_id, nome, onde, padrao, gravidade, acao, criada_por)
                               VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING id""",
                            (sessao["organizacao_id"], dados.nome.strip(), dados.onde, dados.padrao, dados.gravidade, dados.acao, sessao["nome"])).fetchone()
        auditar(con, request, sessao, "regra_de_sessao.criada", "regra_de_sessao", linha["id"], dados.model_dump())
    return linha


@rotas.post("/api/regras-de-sessao/{regra_id}/ligar")
def ligar(regra_id: UUID, dados: Ligar, request: Request, sessao=Depends(exige(permissoes.GERIR_GOVERNANCA))):
    """Regra de fábrica se desliga só para esta organização; regra da organização, de vez."""
    with da_organizacao(request, sessao) as con:
        regra = con.execute("SELECT id, nome, organizacao_id FROM regras_de_sessao WHERE id = %s", (regra_id,)).fetchone()
        if not regra:
            raise HTTPException(status_code=404)
        if regra["organizacao_id"] is None:
            if dados.ativa:
                con.execute("DELETE FROM regras_desligadas WHERE regra_id = %s", (regra_id,))
            else:
                con.execute("""INSERT INTO regras_desligadas (organizacao_id, regra_id, desligada_por) VALUES (%s, %s, %s)
                               ON CONFLICT DO NOTHING""", (sessao["organizacao_id"], regra_id, sessao["nome"]))
        else:
            con.execute("UPDATE regras_de_sessao SET ativa = %s WHERE id = %s", (dados.ativa, regra_id))
        auditar(con, request, sessao, "regra_de_sessao.ligada" if dados.ativa else "regra_de_sessao.desligada", "regra_de_sessao", regra_id,
                {"nome": regra["nome"], "de_fabrica": regra["organizacao_id"] is None})
    return {"ativa": dados.ativa}


@rotas.get("/api/sessoes/{sessao_id}/eventos")
def eventos_da_sessao(sessao_id: UUID, request: Request, sessao=Depends(exige(permissoes.VER_SESSOES))):
    with da_organizacao(request, sessao) as con:
        return con.execute("""SELECT regra, gravidade, trecho, momento, acao, criado_em FROM eventos_de_sessao
                               WHERE sessao_id = %s ORDER BY momento, criado_em""", (sessao_id,)).fetchall()
