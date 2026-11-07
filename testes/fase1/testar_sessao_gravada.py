"""Fase 1: uma sessão SSH de verdade pelo bastion, do pedido à gravação, contra a instalação local.

    sudo bash infra/laboratorio.sh
    sudo bash testes/rodar.sh testes/fase1/testar_sessao_gravada.py

Faz o caminho de uma pessoa: pede acesso ao servidor de laboratório, outra pessoa aprova, ela entra no bastion
pelo provedor de identidade, abre o SSH, aprova a sessão no navegador, digita um comando e sai. Depois confere
que a sessão ficou gravada, que a gravação mostra o que apareceu na tela e que revogar derruba quem está dentro.
"""

import html
import re
import secrets
import sys
import threading
import time
from pathlib import Path

import httpx
import paramiko

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apoio import RODADA, SENHAS, api, banco, esperar, fim, organizacao, pessoa, portao, registrar  # noqa: E402

BASTION = "https://localhost:8889"
MARCA = f"marca-da-gravacao-{secrets.token_hex(4)}"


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


print(f"== rodada {RODADA}")
org = organizacao(f"ssh-{RODADA}")
dona = pessoa(org, "Lia", "administrador")
aprovador = pessoa(org, "Rui", "aprovador")
auditor = pessoa(org, "Tom", "auditor")
eu = api(dona, "GET", "/api/eu").json()

servidor = api(dona, "POST", "/api/recursos", json={"tipo": "servidor", "nome": f"laboratorio-{RODADA}", "alvo_host": "127.0.0.1",
                                                     "alvo_porta": 2242, "alvo_usuario": "den"}).json()["id"]
direito = api(dona, "POST", f"/api/recursos/{servidor}/direitos", json={"nome": "shell", "privilegiado": True, "exige_aprovacao": True,
                                                                         "horas_maximas": 1}).json()["id"]
pedido = api(dona, "POST", "/api/pedidos", json={"direito_id": direito, "motivo": "teste da sessão gravada", "horas": 1}).json()["id"]
api(aprovador, "POST", f"/api/pedidos/{pedido}/decidir", json={"aprovar": True, "motivo": "ok"})
esperar(lambda: banco.execute("SELECT count(*) AS n FROM saida WHERE organizacao_id = %s AND concluida_em IS NULL", (org,)).fetchone()["n"] == 0, 20)

print("== sessão")
navegador = entrar_no_bastion(eu["email"], SENHAS[eu["email"]])
registrar("a pessoa entra no bastion pelo provedor do Den", navegador.get(f"{BASTION}/@warpgate/api/info").json().get("username") == eu["email"])
transporte = abrir_ssh(f"{eu['email']}:den-{servidor}", navegador)
registrar("o SSH abre depois da aprovação no navegador", transporte.is_authenticated())
canal = transporte.open_session()
canal.get_pty(width=100, height=30)
canal.invoke_shell()
ler_ate(canal, "$")
canal.send(f"echo {MARCA}\n")
saida = ler_ate(canal, MARCA + "\r\n")
registrar("o comando roda no servidor de laboratório", MARCA in saida, saida[-200:])

sessoes = api(dona, "GET", "/api/sessoes", params={"ativas": True}).json()
ativa = next((s for s in sessoes if s["alvo"] == f"laboratorio-{RODADA}"), None)
registrar("a console mostra a pessoa dentro do servidor agora", ativa is not None and ativa["pessoa"] == eu["email"], sessoes)

print("== revogação")
concessao = banco.execute("SELECT id FROM concessoes WHERE pedido_id = %s", (pedido,)).fetchone()["id"]
api(dona, "POST", f"/api/concessoes/{concessao}/revogar", json={"motivo": "fim do teste"})
registrar("revogar derruba quem está dentro", esperar(lambda: canal.closed or canal.exit_status_ready() or not transporte.is_active(), 30))
transporte.close()
registrar("e o bastion encerra a sessão", esperar(lambda: not [s for s in api(dona, "GET", "/api/sessoes", params={"ativas": True}).json()
                                                         if s["alvo"] == f"laboratorio-{RODADA}"], 30))

print("== gravação")
gravacoes = esperar(lambda: [g for g in portao.gravacoes(ativa["id"]) if g["kind"] == "Terminal"], 20) if ativa else False
registrar("a sessão ficou gravada", bool(gravacoes))
r = api(auditor, "GET", f"/api/sessoes/{ativa['id']}/gravacao") if ativa else None
registrar("quem audita assiste à gravação pela console", r is not None and r.status_code == 200 and r.text.startswith('{"version": 2'),
          r.status_code if r is not None else None)
registrar("a gravação mostra o que apareceu na tela", r is not None and MARCA in r.text)
registrar("assistir fica na auditoria", "gravacao.assistida" in {l["acao"] for l in api(dona, "GET", "/api/auditoria").json()["itens"]})
outra = organizacao(f"ssh-outra-{RODADA}")
estranho = pessoa(outra, "Zed", "auditor")
registrar("quem é de outra organização não acha a gravação", api(estranho, "GET", f"/api/sessoes/{ativa['id']}/gravacao").status_code == 404 if ativa else False)

fim()
