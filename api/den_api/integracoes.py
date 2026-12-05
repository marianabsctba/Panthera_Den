"""Integrações da organização: SIEM, webhook e ITSM (Jira, ServiceNow), e a regra do chamado nos pedidos.

O token ou a senha de cada integração vão para o cofre, numa pasta só delas, e não voltam para a tela. O segredo do
webhook é o Den que gera, e aparece uma vez só, para quem recebe conferir a assinatura.
"""

import logging
import re
import secrets
from typing import Literal
from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Request
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field

from den_api import permissoes
from den_api.nucleo import auditar, da_organizacao, exige
from den_trabalhador import cofre, destinos, itsm

rotas = APIRouter()
log = logging.getLogger("den_api")


class NovaIntegracao(BaseModel):
    tipo: Literal["siem_syslog", "siem_http", "webhook", "jira", "servicenow"]
    nome: str = Field(min_length=1, max_length=120)
    config: dict = Field(default_factory=dict)
    segredo: str | None = Field(default=None, max_length=4096)
    # Mandar também o que aconteceu antes de a integração existir (SIEM que quer o histórico inteiro).
    desde_o_comeco: bool = False


class Ligar(BaseModel):
    ativa: bool


class Politica(BaseModel):
    chamado_obrigatorio: Literal["nunca", "privilegiado", "sempre"]


class Teste(BaseModel):
    chamado: str = Field(pattern=r"^[A-Za-z0-9_-]{2,40}$")


def _config_valida(dados: NovaIntegracao):
    c, tipo = dados.config, dados.tipo
    if tipo == "siem_syslog":
        if not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}", str(c.get("host", ""))) or not str(c.get("porta", "")).isdigit():
            raise HTTPException(status_code=422, detail="Informe o endereço e a porta do syslog.")
        motivo = destinos.conferir_host(c["host"], int(c["porta"]))
        if motivo:
            raise HTTPException(status_code=422, detail=motivo)
        return {"host": c["host"], "porta": int(c["porta"]), "tls": bool(c.get("tls", True))}
    motivo = destinos.conferir_url(str(c.get("endereco", "")))
    if motivo:
        raise HTTPException(status_code=422, detail=motivo)
    if tipo == "siem_http":
        formato = c.get("formato", "json")
        if formato not in ("json", "splunk_hec"):
            raise HTTPException(status_code=422, detail="Formato: json ou splunk_hec.")
        if formato == "splunk_hec" and not dados.segredo:
            raise HTTPException(status_code=422, detail="O coletor do Splunk precisa do token.")
        return {"endereco": c["endereco"], "formato": formato}
    if tipo == "webhook":
        return {"endereco": c["endereco"]}
    if not c.get("usuario") or not dados.segredo:
        raise HTTPException(status_code=422, detail="Informe o usuário e o token (ou a senha) da conta de integração.")
    config = {"endereco": c["endereco"].rstrip("/"), "usuario": str(c["usuario"])[:200]}
    if tipo == "servicenow":
        config["tabela"] = c.get("tabela", "change_request")
        if config["tabela"] not in ("change_request", "incident"):
            raise HTTPException(status_code=422, detail="Tabela do ServiceNow: change_request ou incident.")
    return config


@rotas.get("/api/integracoes")
def listar(request: Request, sessao=Depends(exige(permissoes.GERIR_CHAVES))):
    with da_organizacao(request, sessao) as con:
        ultima = con.execute("SELECT coalesce(max(posicao), 0) AS p FROM auditoria").fetchone()["p"]
        integracoes = con.execute("""SELECT id, tipo, nome, config, ativa, posicao, falhas, ultimo_erro, ultimo_envio_em, criada_em
                                       FROM integracoes ORDER BY criada_em""").fetchall()
        politica = con.execute("SELECT chamado_obrigatorio FROM politicas_de_chamado").fetchone()
    return {"integracoes": [{**i, "atraso": max(ultima - i["posicao"], 0)} for i in integracoes],
            "chamado_obrigatorio": politica["chamado_obrigatorio"] if politica else "nunca"}


@rotas.post("/api/integracoes", status_code=201)
def criar(dados: NovaIntegracao, request: Request, sessao=Depends(exige(permissoes.GERIR_CHAVES))):
    config = _config_valida(dados)
    segredo = dados.segredo
    gerado = None
    if dados.tipo == "webhook" and not segredo:
        segredo = gerado = "den_whk_" + secrets.token_urlsafe(32)
    if segredo and not request.app.state.cofre:
        raise HTTPException(status_code=503, detail="O cofre não está configurado nesta instalação.")
    with da_organizacao(request, sessao) as con:
        inicio = 0 if dados.desde_o_comeco else con.execute("SELECT coalesce(max(posicao), 0) AS p FROM auditoria").fetchone()["p"]
        try:
            with con.transaction():
                linha = con.execute("""INSERT INTO integracoes (organizacao_id, tipo, nome, config, posicao, criada_por)
                                       VALUES (%s, %s, %s, %s, %s, %s) RETURNING id""",
                                    (sessao["organizacao_id"], dados.tipo, dados.nome.strip(), Jsonb(config), inicio, sessao["identidade_id"])).fetchone()
                if segredo:
                    request.app.state.cofre.guardar(sessao["organizacao_id"], linha["id"], segredo, pasta=cofre.PASTA_DE_INTEGRACOES)
        except psycopg.errors.UniqueViolation as erro:
            if "nome" in str(erro.diag.constraint_name or ""):
                raise HTTPException(status_code=409, detail="Já existe uma integração com este nome.") from None
            raise HTTPException(status_code=409, detail="A organização já tem um ITSM ligado: desligue o outro antes.") from None
        auditar(con, request, sessao, "integracao.criada", "integracao", linha["id"],
                {"tipo": dados.tipo, "nome": dados.nome, "config": config, "desde_o_comeco": dados.desde_o_comeco})
    return {"id": linha["id"], "segredo": gerado}


@rotas.post("/api/integracoes/{integracao_id}/ligar")
def ligar(integracao_id: UUID, dados: Ligar, request: Request, sessao=Depends(exige(permissoes.GERIR_CHAVES))):
    with da_organizacao(request, sessao) as con:
        try:
            with con.transaction():
                linha = con.execute("UPDATE integracoes SET ativa = %s, falhas = 0, proxima_em = now() WHERE id = %s RETURNING nome",
                                    (dados.ativa, integracao_id)).fetchone()
        except psycopg.errors.UniqueViolation:
            raise HTTPException(status_code=409, detail="A organização já tem um ITSM ligado: desligue o outro antes.") from None
        if not linha:
            raise HTTPException(status_code=404)
        auditar(con, request, sessao, "integracao.ligada" if dados.ativa else "integracao.desligada", "integracao", integracao_id, {"nome": linha["nome"]})
    return {"ativa": dados.ativa}


@rotas.put("/api/integracoes/politica")
def politica(dados: Politica, request: Request, sessao=Depends(exige(permissoes.GERIR_CHAVES))):
    with da_organizacao(request, sessao) as con:
        if dados.chamado_obrigatorio != "nunca" and not con.execute(
                "SELECT 1 FROM integracoes WHERE tipo IN ('jira', 'servicenow') AND ativa").fetchone():
            raise HTTPException(status_code=422, detail="Ligue um Jira ou ServiceNow antes: é nele que o Den confere o chamado.")
        con.execute("""INSERT INTO politicas_de_chamado (organizacao_id, chamado_obrigatorio, mudada_por) VALUES (%s, %s, %s)
                       ON CONFLICT (organizacao_id) DO UPDATE SET chamado_obrigatorio = excluded.chamado_obrigatorio,
                                                                  mudada_por = excluded.mudada_por, mudada_em = now()""",
                    (sessao["organizacao_id"], dados.chamado_obrigatorio, sessao["nome"]))
        auditar(con, request, sessao, "politica_de_chamado.mudada", "organizacao", sessao["organizacao_id"], dados.model_dump())
    return dados


def itsm_da_organizacao(con, request):
    """O cliente do ITSM ligado na organização, ou None."""
    integracao = con.execute("SELECT id, organizacao_id, tipo, config FROM integracoes WHERE tipo IN ('jira', 'servicenow') AND ativa").fetchone()
    if not integracao:
        return None
    if not request.app.state.cofre_das_integracoes:
        raise HTTPException(status_code=503, detail="As integrações não estão configuradas nesta instalação.")
    guardado = request.app.state.cofre_das_integracoes.ler(str(integracao["organizacao_id"]), str(integracao["id"]), pasta=cofre.PASTA_DE_INTEGRACOES)
    return {"tipo": integracao["tipo"], "cliente": itsm.cliente(integracao, (guardado or {}).get("senha", ""))}


def conferir_chamado(con, request, chamado, privilegiado):
    """O chamado do pedido, conferido no ITSM. Exigido pela regra da organização; conferido sempre que houver ITSM.
    Na dúvida (ITSM fora do ar), o pedido não passa."""
    regra = con.execute("SELECT chamado_obrigatorio FROM politicas_de_chamado").fetchone()
    regra = regra["chamado_obrigatorio"] if regra else "nunca"
    obrigatorio = regra == "sempre" or (regra == "privilegiado" and privilegiado)
    if not chamado:
        if obrigatorio:
            raise HTTPException(status_code=422, detail="Este acesso pede o número de um chamado aberto no ITSM da organização.")
        return None
    sistema = itsm_da_organizacao(con, request)
    if not sistema:
        if obrigatorio:
            raise HTTPException(status_code=503, detail="A organização exige chamado, mas o ITSM está desligado: sem conferir, o pedido não passa.")
        return None
    try:
        resposta = sistema["cliente"].conferir(chamado)
    except Exception:
        log.exception("falha ao conferir o chamado")
        raise HTTPException(status_code=503, detail="O ITSM não respondeu, e sem conferir o chamado o pedido não passa. Tente de novo.") from None
    if not resposta["existe"]:
        raise HTTPException(status_code=422, detail=f"O chamado {chamado} não existe no {sistema['tipo'].capitalize()}.")
    if not resposta["aberto"]:
        raise HTTPException(status_code=422, detail=f"O chamado {chamado} está {resposta.get('situacao', 'fechado')}: use um chamado aberto.")
    return {"sistema": sistema["tipo"], "titulo": resposta.get("titulo"), "situacao": resposta.get("situacao")}


@rotas.post("/api/integracoes/testar-chamado")
def testar_chamado(dados: Teste, request: Request, sessao=Depends(exige(permissoes.GERIR_CHAVES))):
    """Confere um chamado no ITSM ligado, para quem configura ver que a conexão funciona."""
    with da_organizacao(request, sessao) as con:
        sistema = itsm_da_organizacao(con, request)
    if not sistema:
        raise HTTPException(status_code=422, detail="Nenhum Jira ou ServiceNow ligado.")
    try:
        return sistema["cliente"].conferir(dados.chamado)
    except Exception as erro:
        raise HTTPException(status_code=502, detail=f"O ITSM respondeu com erro: {str(erro)[:200]}") from None
