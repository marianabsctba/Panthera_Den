"""Fase 1: uma sessão SSH de verdade pelo bastion, do pedido à gravação, contra a instalação local.

    sudo bash infra/laboratorio.sh
    sudo bash testes/rodar.sh testes/fase1/testar_sessao_gravada.py

Faz o caminho de uma pessoa: pede acesso ao servidor de laboratório, outra pessoa aprova, ela entra no bastion
pelo provedor de identidade, abre o SSH, aprova a sessão no navegador, digita um comando e sai. Depois confere
que a sessão ficou gravada, que a gravação mostra o que apareceu na tela e que revogar derruba quem está dentro.
"""

import gzip
import secrets
import sys
from pathlib import Path

import httpx
import psycopg

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apoio import (BASTION, RODADA, SENHAS, abrir_ssh, api, banco, entrar_no_bastion, esperar, fim, ler_ate, organizacao,  # noqa: E402
                   pessoa, portao, registrar)

MARCA = f"marca-da-gravacao-{secrets.token_hex(4)}"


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

print("== integração com a console")
fora = httpx.Client(verify=False, timeout=10)
r = fora.get(f"{BASTION}/@warpgate", follow_redirects=False)
registrar("a tela do bastion não existe para fora: cai em Meus servidores", r.status_code in (301, 302) and r.headers["location"] == "/servidores", r.status_code)
r = fora.get(f"{BASTION}/@warpgate/admin/api/users", follow_redirects=False)
registrar("a administração do bastion não passa pela borda", r.status_code in (301, 302, 404), r.status_code)
registrar("o bastion atende só a borda, nesta máquina", fora.get(f"{BASTION}/@warpgate/api/info").status_code == 200)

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

print("== arquivo permanente")
arquivada = esperar(lambda: banco.execute("SELECT 1 FROM gravacoes WHERE sessao_id = %s", (ativa["id"],)).fetchone() is not None, 60) if ativa else False
registrar("a gravação é arquivada no Den depois que a sessão termina", arquivada)
linha = banco.execute("SELECT resumo, tamanho FROM gravacoes WHERE sessao_id = %s", (ativa["id"],)).fetchone() if ativa else None
registrar("o resumo da gravação entra na trilha de auditoria", linha is not None and any(
    l["acao"] == "gravacao.arquivada" and l["dados"].get("sha256") == linha["resumo"] for l in api(dona, "GET", "/api/auditoria").json()["itens"]))
r = api(auditor, "GET", f"/api/sessoes/{ativa['id']}/gravacao")
registrar("a console toca a gravação do arquivo", r.status_code == 200 and MARCA in r.text, r.status_code)
listada = next((s for s in api(dona, "GET", "/api/sessoes").json() if s["id"] == ativa["id"]), {})
registrar("a sessão aparece como arquivada", listada.get("arquivada") is True, listada)
for comando, nome in [("DELETE FROM gravacoes WHERE sessao_id = %s", "apagar"), ("UPDATE gravacoes SET pessoa = 'outra' WHERE sessao_id = %s", "alterar")]:
    try:
        banco.execute(comando, (ativa["id"],))
        registrar(f"o banco recusa {nome} a gravação", False, "passou")
    except psycopg.errors.RaiseException:
        registrar(f"o banco recusa {nome} a gravação", True)
# Quem tem o banco inteiro desliga a trava e troca o conteúdo: o resumo denuncia.
with banco.transaction():
    banco.execute("ALTER TABLE gravacoes DISABLE TRIGGER so_acrescenta")
    banco.execute("UPDATE gravacoes SET conteudo = %s WHERE sessao_id = %s", (gzip.compress(b'{"version": 2, "width": 80, "height": 24}'), ativa["id"]))
    banco.execute("ALTER TABLE gravacoes ENABLE TRIGGER so_acrescenta")
r = api(auditor, "GET", f"/api/sessoes/{ativa['id']}/gravacao")
registrar("gravação alterada por fora é denunciada, não tocada", r.status_code == 409, r.status_code)

outra = organizacao(f"ssh-outra-{RODADA}")
estranho = pessoa(outra, "Zed", "auditor")
registrar("quem é de outra organização não acha a gravação", api(estranho, "GET", f"/api/sessoes/{ativa['id']}/gravacao").status_code == 404 if ativa else False)

fim()
