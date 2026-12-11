"""API e console do Panthera Den.

    DEN_ENV=/opt/panthera-den/.env uvicorn den_api.app:app --port 8700

A organização de cada consulta vem da sessão e vira a definição do RLS da transação. Nenhuma rota
aceita organização vinda do navegador, então um id de outra organização simplesmente não é encontrado.
A API não guarda estado na memória: dá para rodar quantas cópias forem precisas atrás da borda.
"""

import logging
import os
import secrets
import sys
import time
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import quote

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from psycopg.rows import dict_row
from pydantic import BaseModel, Field
from psycopg_pool import ConnectionPool

# Os clientes do motor, do bastion e do provedor são os mesmos que os trabalhadores usam.
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "trabalhador"))
from den_api import (acessos, administracao, analise, catalogo, descoberta, entrada, epm, governanca, integracao, integracoes,  # noqa: E402
                     conformidade, maquinas, retirada)
from den_api.nucleo import COOKIE, HORAS_DE_SESSAO, ler_env, origem, resumo_do_token, resumo_do_vinculo  # noqa: E402
from den_trabalhador import autorizacao, bastion, cofre, comum, destinos, provedor  # noqa: E402

log = logging.getLogger("den_api")
ESTATICO = Path(__file__).parent / "estatico"
COOKIE_DA_ENTRADA = "den_entrada"
COOKIE_DO_VINCULO = "den_vinculo"
SEGURANCA = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Opener-Policy": "same-origin",
}


@asynccontextmanager
async def ciclo_de_vida(app):
    valores = ler_env()
    url = (f"postgresql://den_api:{valores['DEN_API_SENHA']}@"
           f"{os.getenv('DEN_BANCO_ENDERECO', valores.get('DEN_BANCO_ENDERECO', '127.0.0.1:5455'))}/den")
    # Em várias máquinas: os nós do banco, e as opções acham o primário e conferem o certificado (infra/cluster/subir.sh).
    if valores.get("DEN_BANCO_OPCOES"):
        url += "?" + valores["DEN_BANCO_OPCOES"]
    # Conexões por cópia da API. Com muitas cópias, quem junta as conexões é o PgBouncer da célula (docs/arquitetura.md).
    app.state.banco = ConnectionPool(url, min_size=2, max_size=int(valores.get("DEN_CONEXOES", "20")), open=True,
                                     timeout=5, kwargs={"row_factory": dict_row})
    app.state.provedor = entrada.Provedor(valores)
    app.state.seguro = valores.get("DEN_ENDERECO_PUBLICO", "").startswith("https://")
    app.state.motor = autorizacao.Motor.do_env(valores)
    app.state.provedor_admin = provedor.Provedor.do_env(valores) if valores.get("DEN_PROVEDOR_SEGREDO") else None
    app.state.bastion = bastion.Bastion.do_env(valores) if valores.get("DEN_BASTION_CHAVE") else None
    # Onde as aplicações web atrás do bastion abrem (infra/subir.sh).
    app.state.aplicacoes = valores.get("DEN_APLICACOES_PUBLICO")
    app.state.ociosa = min(max(int(valores.get("DEN_SESSAO_OCIOSA_MINUTOS", "15") or 15), 1), 480)
    # Em várias máquinas (infra/cluster/subir.sh), a tela da alta disponibilidade sonda os nós de todas.
    app.state.cluster = None
    if valores.get("DEN_CLUSTER") == "sim":
        maquinas, testemunhas = valores.get("DEN_MAQUINAS", "").split(), valores.get("DEN_TESTEMUNHAS", "").split()
        app.state.cluster = {"maquina": valores.get("DEN_MAQUINA", "?"),
                             "banco": [f"den-banco-{i}" for i, ip in enumerate(maquinas, 1) if ip not in testemunhas],
                             "cofre": [(f"cofre {i}", f"https://{ip}:8200") for i, ip in enumerate(maquinas, 1)],
                             "ca": "/opt/panthera-den/cluster/certificados/ca.crt"}
    app.state.cofre = cofre.Cofre.do_env(valores) if valores.get("DEN_COFRE_API_SEGREDO") else None
    app.state.cofre_da_retirada = cofre.Cofre.da_retirada(valores) if valores.get("DEN_COFRE_RETIRADA_SEGREDO") else None
    app.state.cofre_dos_segredos = cofre.Cofre.dos_segredos(valores) if valores.get("DEN_COFRE_SEGREDOS_SEGREDO") else None
    app.state.cofre_das_integracoes = cofre.Cofre.das_integracoes(valores) if valores.get("DEN_COFRE_INTEGRACOES_SEGREDO") else None
    # Sem a chave, nenhum token de máquina é aceito: um valor que ninguém conhece no lugar dela.
    app.state.chave_de_maquinas = valores.get("DEN_CHAVE_DE_MAQUINAS") or secrets.token_hex(32)
    destinos.liberar(valores)
    # Cada processo da API diz ao banco que está vivo; a tela Instalação conta as cópias pela porta de cada uma.
    porta = next((sys.argv[i + 1] for i, a in enumerate(sys.argv[:-1]) if a == "--port"), "?")
    comum.bater(app.state.banco, "api", f"porta {porta}")
    yield
    app.state.banco.close()


app = FastAPI(title="Panthera Den", description="Identidade, governança e acesso privilegiado. Powered by Mariana BS.",
              lifespan=ciclo_de_vida, docs_url=None, redoc_url=None, openapi_url=None)
for modulo in (catalogo, acessos, administracao, integracao, governanca, descoberta, retirada, maquinas, analise, integracoes, epm, conformidade):
    app.include_router(modulo.rotas)


@app.middleware("http")
async def cabecalhos(request: Request, chamada):
    # Sem cabeçalho Origin é requisição fora do navegador; com ele, precisa ser a própria tela.
    origem_do_pedido = request.headers.get("origin")
    if (request.method not in ("GET", "HEAD") and origem_do_pedido and origem_do_pedido.split("://")[-1] != request.headers.get("host")
            and not request.url.path.startswith("/api/v1/")):
        return Response(status_code=403)
    resposta = await chamada(request)
    resposta.headers.update(SEGURANCA)
    chave = getattr(request.state, "chave_de_estilo", None)
    if chave:
        # A tela injeta uma tag de estilo: só aceita a que traz a chave desta resposta.
        # O player das gravações roda o terminal em WebAssembly: libera só isso, não o eval de JavaScript.
        resposta.headers["Content-Security-Policy"] = (
            f"default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'nonce-{chave}'; img-src 'self' data:; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
    resposta.headers["Cache-Control"] = "no-store" if request.url.path.startswith("/api/") else "no-cache"
    return resposta


@app.get("/api/saude")
def saude(request: Request):
    """Para quem monitora e para o balanceador: diz se esta cópia fala com o banco, e nada além disso. Cópia que está
    sendo parada (o systemd cria o arquivo de dreno antes do sinal) diz que não, para a borda parar de mandar pedidos."""
    dreno = os.getenv("DEN_DRENO")
    if dreno and os.path.exists(dreno):
        return Response('{"drenando": true}', status_code=503, media_type="application/json")
    try:
        with request.app.state.banco.connection(timeout=2) as con:
            con.execute("SELECT 1")
    except Exception:
        return Response('{"banco": false}', status_code=503, media_type="application/json")
    return {"banco": True}


# ------------------------------------------------------------------ entrada

def _voltar_com_erro(motivo):
    return RedirectResponse("/?entrada=" + quote(motivo), status_code=303)


@app.get("/api/entrar")
def entrar(request: Request, organizacao: str = ""):
    if organizacao and not organizacao.replace("-", "").isalnum():
        return _voltar_com_erro("Organização inválida.")
    try:
        endereco, pedido = request.app.state.provedor.iniciar(organizacao or None)
    except entrada.EntradaRecusada as erro:
        return _voltar_com_erro(str(erro))
    except Exception:
        log.exception("provedor de identidade fora do ar")
        return _voltar_com_erro("O provedor de identidade não respondeu. Tente de novo em instantes.")
    resposta = RedirectResponse(endereco, status_code=303)
    resposta.set_cookie(COOKIE_DA_ENTRADA, pedido, max_age=entrada.MINUTOS_DO_PEDIDO * 60, httponly=True,
                        secure=request.app.state.seguro, samesite="lax", path="/api/entrar")
    return resposta


@app.get("/api/entrar/retorno")
def retorno_da_entrada(request: Request, code: str = "", state: str = "", error: str = ""):
    if error or not code:
        return _voltar_com_erro("A entrada foi cancelada no provedor.")
    try:
        sujeito, email, organizacao = request.app.state.provedor.concluir(request.cookies.get(COOKIE_DA_ENTRADA), code, state)
    except entrada.EntradaRecusada as erro:
        return _voltar_com_erro(str(erro))
    except Exception:
        log.exception("falha ao concluir a entrada")
        return _voltar_com_erro("Não foi possível concluir a entrada. Tente de novo.")
    token = secrets.token_urlsafe(32)
    with request.app.state.banco.connection() as con:
        resultado = con.execute("SELECT resultado FROM den_abrir_sessao(%s, %s, %s, %s, %s, %s)",
                                (sujeito, email, organizacao, resumo_do_token(token), HORAS_DE_SESSAO, origem(request))).fetchone()["resultado"]
    if resultado == "desconhecida":
        return _voltar_com_erro("Sua conta ainda não está liberada no Den. Peça a quem administra a sua organização.")
    if resultado == "escolher_organizacao":
        return _voltar_com_erro("Você está em mais de uma organização. Escreva o apelido dela para entrar.")
    if resultado == "confirmar_vinculo":
        # A conta já existia antes do cadastro nesta organização: falta o código de vínculo. Quem entrou fica guardado,
        # cifrado, por 10 minutos, só para o passo do código.
        resposta = RedirectResponse("/?vincular=1", status_code=303)
        resposta.set_cookie(COOKIE_DO_VINCULO, request.app.state.provedor._cifrar(
            {"s": sujeito, "e": email, "o": organizacao, "t": int(time.time())}), max_age=600, httponly=True,
            secure=request.app.state.seguro, samesite="strict", path="/api/entrar")
        resposta.delete_cookie(COOKIE_DA_ENTRADA, path="/api/entrar")
        return resposta
    resposta = RedirectResponse("/", status_code=303)
    resposta.set_cookie(COOKIE, token, max_age=HORAS_DE_SESSAO * 3600, httponly=True, secure=request.app.state.seguro, samesite="lax")
    resposta.delete_cookie(COOKIE_DA_ENTRADA, path="/api/entrar")
    return resposta


class Vinculo(BaseModel):
    codigo: str = Field(min_length=8, max_length=40)


@app.post("/api/entrar/vincular")
def vincular(dados: Vinculo, request: Request):
    """O passo do código de vínculo, logo depois de entrar no provedor com uma conta que já existia."""
    guardado = request.app.state.provedor._decifrar(request.cookies.get(COOKIE_DO_VINCULO, ""))
    if not guardado or time.time() - guardado.get("t", 0) > 600:
        raise HTTPException(status_code=403, detail="Entre de novo pelo provedor antes de digitar o código.")
    token = secrets.token_urlsafe(32)
    with request.app.state.banco.connection() as con:
        resultado = con.execute("SELECT resultado FROM den_vincular(%s, %s, %s, %s, %s, %s, %s)",
                                (guardado["s"], guardado["e"], guardado["o"], resumo_do_vinculo(dados.codigo), resumo_do_token(token),
                                 HORAS_DE_SESSAO, origem(request))).fetchone()["resultado"]
    if resultado != "aberta":
        raise HTTPException(status_code=400 if resultado == "codigo_errado" else 403, detail={
            "codigo_errado": "Código errado. Confira com quem administra a organização.",
            "vencido": "Este código não vale mais (venceu ou errou cinco vezes). Peça outro a quem administra a organização.",
        }.get(resultado, "Não há vínculo pendente para esta conta."))
    resposta = Response(status_code=204)
    resposta.set_cookie(COOKIE, token, max_age=HORAS_DE_SESSAO * 3600, httponly=True, secure=request.app.state.seguro, samesite="lax")
    resposta.delete_cookie(COOKIE_DO_VINCULO, path="/api/entrar")
    return resposta


@app.post("/api/sair")
def sair(request: Request):
    token = request.cookies.get(COOKIE)
    if token:
        with request.app.state.banco.connection() as con:
            con.execute("SELECT den_fechar_sessao(%s)", (resumo_do_token(token),))
    resposta = Response(status_code=204)
    resposta.delete_cookie(COOKIE)
    return resposta


# ------------------------------------------------------------------ console

app.mount("/estatico", StaticFiles(directory=ESTATICO), name="estatico")


@app.get("/{caminho:path}", include_in_schema=False)
def console(caminho: str, request: Request):
    if caminho.startswith("api/"):
        return Response(status_code=404)
    pagina = ESTATICO / "console" / "index.html"
    if not pagina.exists():
        return HTMLResponse("A console ainda não foi construída: rode npm --prefix web run construir.", status_code=503)
    chave = secrets.token_urlsafe(16)
    request.state.chave_de_estilo = chave
    return HTMLResponse(pagina.read_text(encoding="utf-8").replace("__CHAVE__", chave))
