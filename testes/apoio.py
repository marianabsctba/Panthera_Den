"""O que os testes usam: a instalação local, o provedor de identidade e um navegador que passa pelo login de verdade."""

import html
import os
import re
import secrets
import sys
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import paramiko
import psycopg
from psycopg.rows import dict_row

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "trabalhador"))
from den_trabalhador import autorizacao, bastion  # noqa: E402

ENV = os.getenv("DEN_ENV", "/opt/panthera-den/.env")
VALORES = dict(linha.strip().split("=", 1) for linha in open(ENV, encoding="utf-8") if "=" in linha and not linha.startswith("#"))
PUBLICO = VALORES["DEN_ENDERECO_PUBLICO"]
ADMIN_DO_PROVEDOR = "http://127.0.0.1:8180/identidade"
RODADA = secrets.token_hex(3)

resultados = []


def registrar(nome, ok, detalhe=""):
    ok = bool(ok)
    resultados.append(ok)
    print(("  ok   " if ok else "  FALHA ") + nome + ("" if ok else f"  ({detalhe})"), flush=True)


def esperar(condicao, segundos=10):
    fim = time.monotonic() + segundos
    while time.monotonic() < fim:
        if condicao():
            return True
        time.sleep(0.25)
    return condicao()


OPCOES_DO_BANCO = f"?{VALORES['DEN_BANCO_OPCOES']}" if VALORES.get("DEN_BANCO_OPCOES") else ""
banco = psycopg.connect(f"postgresql://den_admin:{VALORES['BANCO_SENHA']}@{VALORES['DEN_BANCO_ENDERECO']}/den{OPCOES_DO_BANCO}", autocommit=True, row_factory=dict_row)
motor = autorizacao.Motor.do_env(VALORES)
portao = bastion.Bastion.do_env(VALORES)


# ------------------------------------------------------------------ provedor

def token_do_provedor():
    r = httpx.post(f"{ADMIN_DO_PROVEDOR}/realms/master/protocol/openid-connect/token", data={
        "grant_type": "password", "client_id": "admin-cli", "username": "den-instalacao", "password": VALORES["KEYCLOAK_ADMIN_SENHA"]})
    r.raise_for_status()
    return r.json()["access_token"]


ADMIN = {"Authorization": f"Bearer {token_do_provedor()}"}


def conta_no_provedor(email, senha):
    """Conta pronta para entrar: sem as ações da primeira entrada (senha nova e autenticador), que o reino põe em toda conta nova."""
    r = httpx.post(f"{ADMIN_DO_PROVEDOR}/admin/realms/den/users", headers=ADMIN, json={
        "username": email, "email": email, "emailVerified": True, "enabled": True, "firstName": "Teste", "lastName": RODADA,
        "credentials": [{"type": "password", "value": senha, "temporary": False}]})
    assert r.status_code == 201, r.text
    sujeito = r.headers["location"].rsplit("/", 1)[-1]
    conta = httpx.get(f"{ADMIN_DO_PROVEDOR}/admin/realms/den/users/{sujeito}", headers=ADMIN).json()
    httpx.put(f"{ADMIN_DO_PROVEDOR}/admin/realms/den/users/{sujeito}", headers=ADMIN, json={**conta, "requiredActions": []}).raise_for_status()
    return sujeito


def conta_do_provedor(sujeito):
    return httpx.get(f"{ADMIN_DO_PROVEDOR}/admin/realms/den/users/{sujeito}", headers=ADMIN).json()


def entrar(email, senha, organizacao=None):
    """Faz o que o navegador faz: vai ao provedor, preenche o formulário e volta com o código."""
    nav = httpx.Client(verify=False, timeout=20)
    r = nav.get(f"{PUBLICO}/api/entrar" + (f"?organizacao={organizacao}" if organizacao else ""), follow_redirects=True)
    acao = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', r.text)
    assert acao, "formulário de login não encontrado"
    r = nav.post(html.unescape(acao.group(1)), data={"username": email, "password": senha, "credentialId": ""}, follow_redirects=False)
    # Senha certa: o provedor manda de volta ao Den com o código. Errada: mostra o formulário de novo, com 200.
    if r.status_code in (302, 303) and r.headers["location"].startswith(PUBLICO + "/api/entrar/retorno"):
        r = nav.get(r.headers["location"], follow_redirects=False)
    return nav, r


SENHAS = {}


def conta_existe(email):
    return bool(httpx.get(f"{ADMIN_DO_PROVEDOR}/admin/realms/den/users", headers=ADMIN, params={"email": email, "exact": "true"}).json())


def pessoa(org_id, nome, perfil, email=None):
    email = email or f"{nome.lower()}-{RODADA}@den.test"
    senha = secrets.token_urlsafe(18) + "Aa1"  # a política do provedor pede maiúscula, minúscula e número
    banco.execute("INSERT INTO identidades (organizacao_id, tipo, nome, email, perfil) VALUES (%s, 'pessoa', %s, %s, %s)", (org_id, nome, email, perfil))
    sujeito = conta_no_provedor(email, senha) if not conta_existe(email) else None
    if sujeito:
        SENHAS[email] = senha
    # Com o apelido, a entrada vale também para quem está em mais de uma organização.
    apelido = banco.execute("SELECT apelido FROM organizacoes WHERE id = %s", (org_id,)).fetchone()["apelido"]
    nav, r = entrar(email, senha if sujeito else SENHAS[email], apelido)
    assert r.status_code == 303 and r.headers["location"] == "/", f"entrada de {nome} falhou: {r.status_code} {r.headers.get('location')}"
    return nav


def organizacao(apelido, redes_do_bastion=("127.0.0.0/8",)):
    """Organização de teste. Os servidores do laboratório moram nesta máquina: a plataforma libera o 127.0.0.0/8 para o
    bastion entrar neles pela chave (migração 021), a não ser que o teste peça outra coisa."""
    org = banco.execute("INSERT INTO organizacoes (apelido, nome) VALUES (%s, %s) RETURNING id", (apelido, apelido.title())).fetchone()["id"]
    for rede in redes_do_bastion:
        banco.execute("INSERT INTO redes_do_bastion (organizacao_id, rede, liberada_por) VALUES (%s, %s, 'teste')", (org, rede))
    return org


def api(nav, metodo, rota, **kwargs):
    return nav.request(metodo, PUBLICO + rota, **kwargs)


# ------------------------------------------------------------------ bastion

# O bastion responde pela mesma borda da console.
BASTION = PUBLICO


def entrar_no_bastion(email, senha):
    """O navegador da pessoa: entra no bastion pelo provedor do Den e fica com a sessão web dele."""
    nav = httpx.Client(verify=False, timeout=20)
    inicio = nav.get(f"{BASTION}/@warpgate/api/sso/providers/den/start", params={"next": "/"}).json()["url"]
    pagina = nav.get(inicio, follow_redirects=True)
    acao = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', pagina.text).group(1)
    nav.post(html.unescape(acao), data={"username": email, "password": senha, "credentialId": ""}, follow_redirects=True)
    return nav


def aprovar_quando_pedir(nav, parar, aprovado):
    """Aprova no navegador o pedido de sessão que o SSH abriu, como a pessoa faria ao ver o aviso."""
    while not parar.is_set():
        for pedido in nav.get(f"{BASTION}/@warpgate/api/auth/web-auth-requests").json() or []:
            if nav.post(f"{BASTION}/@warpgate/api/auth/state/{pedido['id']}/approve", json={"scope": "Once"}).status_code < 300:
                aprovado.set()
        time.sleep(0.3)


def abrir_ssh(usuario, nav):
    transporte = paramiko.Transport(("127.0.0.1", 2232))
    transporte.start_client(timeout=20)
    parar, aprovado = threading.Event(), threading.Event()
    threading.Thread(target=aprovar_quando_pedir, args=(nav, parar, aprovado), daemon=True).start()

    def responder(titulo, instrucoes, perguntas):
        # O bastion mostra o aviso e espera o Enter: a pessoa só aperta depois de aprovar no navegador.
        aprovado.wait(30)
        return ["" for _ in perguntas]
    try:
        transporte.auth_interactive(usuario, responder)
    finally:
        parar.set()
    return transporte


def ler_ate(canal, texto, segundos=20):
    recebido, fim_ = "", time.monotonic() + segundos
    while time.monotonic() < fim_ and texto not in recebido:
        if canal.recv_ready():
            recebido += canal.recv(65536).decode("utf-8", "replace")
        else:
            time.sleep(0.2)
    return recebido


def fim():
    print(f"\n{sum(resultados)} de {len(resultados)} conferências passaram")
    sys.exit(0 if all(resultados) else 1)


