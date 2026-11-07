"""Demonstração na organização da instalação: um servidor atrás do bastion e uma sessão de verdade, gravada.

    sudo bash infra/laboratorio.sh
    sudo /opt/panthera-den/venv-testes/bin/python testes/semear_demonstracao.py [apelido da organização]

Cria (ou reaproveita) o servidor de laboratório e duas pessoas de demonstração: uma pede acesso, a outra aprova,
e a primeira entra pelo bastion e roda alguns comandos. A sessão e a gravação aparecem em Sessões nos servidores.
Rodar de novo cria outra sessão. Para a máquina de demonstração, não para produção.
"""

import secrets
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from apoio import SENHAS, abrir_ssh, api, banco, entrar_no_bastion, esperar, ler_ate, pessoa  # noqa: E402

apelido = sys.argv[1] if len(sys.argv) > 1 else banco.execute(
    "SELECT o.apelido FROM organizacoes o JOIN identidades i ON i.organizacao_id = o.id WHERE i.plataforma ORDER BY o.criada_em LIMIT 1").fetchone()["apelido"]
org = banco.execute("SELECT id FROM organizacoes WHERE apelido = %s", (apelido,)).fetchone()["id"]
marca = secrets.token_hex(3)

# As pessoas de demonstração são novas a cada rodada: a senha delas só existe aqui.
operador = pessoa(org, "Operador da demonstração", "membro", f"operador-{marca}@demo.den.test")
aprovadora = pessoa(org, "Aprovadora da demonstração", "aprovador", f"aprovadora-{marca}@demo.den.test")
eu = api(operador, "GET", "/api/eu").json()

recurso = banco.execute("SELECT id FROM recursos WHERE organizacao_id = %s AND nome = 'Servidor de laboratório'", (org,)).fetchone()
if recurso:
    servidor = recurso["id"]
    direito = banco.execute("SELECT id FROM direitos WHERE recurso_id = %s AND nome = 'shell'", (servidor,)).fetchone()["id"]
else:
    admin = pessoa(org, "Administração da demonstração", "administrador", f"admin-{marca}@demo.den.test")
    servidor = api(admin, "POST", "/api/recursos", json={"tipo": "servidor", "nome": "Servidor de laboratório", "alvo_host": "127.0.0.1",
                                                         "alvo_porta": 2242, "alvo_usuario": "den"}).json()["id"]
    direito = api(admin, "POST", f"/api/recursos/{servidor}/direitos", json={"nome": "shell", "privilegiado": True, "exige_aprovacao": True,
                                                                              "horas_maximas": 1}).json()["id"]

pedido = api(operador, "POST", "/api/pedidos", json={"direito_id": direito, "motivo": "Demonstração: conferir o servidor", "horas": 1}).json()["id"]
api(aprovadora, "POST", f"/api/pedidos/{pedido}/decidir", json={"aprovar": True, "motivo": "Demonstração"})
esperar(lambda: banco.execute("SELECT count(*) AS n FROM saida WHERE organizacao_id = %s AND concluida_em IS NULL", (org,)).fetchone()["n"] == 0, 30)

navegador = entrar_no_bastion(eu["email"], SENHAS[eu["email"]])
transporte = abrir_ssh(f"{eu['email']}:den-{servidor}", navegador)
canal = transporte.open_session()
canal.get_pty(width=100, height=30)
canal.invoke_shell()
ler_ate(canal, "$")
for comando in ["whoami", "hostname", "uptime", "ls -la /etc | head -8", "cat /etc/os-release | head -3", "exit"]:
    canal.send(comando + "\n")
    time.sleep(0.8)
    ler_ate(canal, "$", 5)
transporte.close()
print(f"Sessão gravada na organização {apelido}, por {eu['email']}. Veja em Sessões nos servidores, com o filtro Todas.")
