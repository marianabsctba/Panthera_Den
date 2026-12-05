"""Fase 1: EPM (privilégio mínimo nas máquinas), contra a instalação de verdade e a máquina de laboratório.

    sudo bash testes/rodar.sh testes/fase1/testar_epm.py

A máquina den-lab-estacao (infra/laboratorio.sh) é um Debian com sudo, onde ana e carla estão no grupo sudo e beto não.
O teste registra o agente, observa o sudo de sempre, cria regras de elevação, passa para o modo aplicar (o sudo
permanente de ana sai; carla é exceção), pede uma elevação pela máquina com o den-elevar, aprova na console, usa,
encerra, e no fim desliga a máquina no Den, que devolve tudo como estava.
"""

import json
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apoio import PUBLICO, RODADA, api, banco, esperar, fim, organizacao, pessoa, registrar  # noqa: E402

MAQUINA = "den-lab-estacao"
NOME = f"epm-{RODADA}"
v1 = httpx.Client(base_url=PUBLICO, verify=False, timeout=20)


def na_maquina(usuario, *comando, entrada=None):
    return subprocess.run(["docker", "exec", "-i", "-u", usuario, MAQUINA, *comando], capture_output=True, text=True, input=entrada, timeout=120)


def instalar(chave):
    return na_maquina("root", "den-agente", "instalar", "--den", PUBLICO, "--ca", "/etc/den-agente/den-ca.crt", "--chave", chave,
                      "--nome", NOME, "--sem-servico")


def painel():
    return api(admin, "GET", "/api/epm").json()


def estacao():
    return next((e for e in painel()["estacoes"] if e["nome"] == NOME), None)


def evento(usuario, comando, resultado):
    return next((e for e in painel()["eventos"] if e["usuario"] == usuario and e["comando"] == comando and e["resultado"] == resultado), None)


def sudo(usuario, *comando):
    return na_maquina(usuario, "sudo", "-n", *comando)


def no_soquete(usuario, pedido):
    """Fala com o agente direto pelo soquete, como faria um programa qualquer daquela conta."""
    codigo = ("import json,socket,sys; s=socket.socket(socket.AF_UNIX); s.connect('/run/den-agente.sock'); "
              "s.sendall(sys.stdin.read().encode()+b'\\n'); print(s.makefile().readline())")
    return json.loads(na_maquina(usuario, "python3", "-c", codigo, entrada=json.dumps(pedido)).stdout or "{}")


print(f"== rodada {RODADA}")
org = organizacao(f"epm-{RODADA}")
admin = pessoa(org, "Rita", "administrador")
aprovador = pessoa(org, "Saulo", "aprovador")
auditor = pessoa(org, "Tais", "auditor")
membro = pessoa(org, "Ugo", "membro")
outra_org = organizacao(f"epm2-{RODADA}")
admin_de_fora = pessoa(outra_org, "Vera", "administrador")
registrada = False
try:
    print("== registro")
    registrar("membro não cria chave de instalação", api(membro, "POST", "/api/epm/chaves", json={"nome": "x"}).status_code == 403)
    chave = api(admin, "POST", "/api/epm/chaves", json={"nome": "laboratório", "dias": 1}).json()["chave"]
    registrar("a chave aparece uma vez, e o Den guarda só o resumo", chave.startswith("den_inst_") and banco.execute(
        "SELECT count(*) AS n FROM chaves_de_instalacao WHERE resumo = %s OR inicio = %s", (chave, chave)).fetchone()["n"] == 0)
    r = instalar("den_inst_inventada")
    registrar("chave inventada não registra", r.returncode != 0 and "recusou" in r.stderr, r.stderr)
    r = instalar(chave)
    registrada = r.returncode == 0
    registrar("o agente se registra com a chave", registrada and NOME in r.stdout, r.stderr or r.stdout)
    primeira = json.loads(na_maquina("root", "cat", "/etc/den-agente/agente.json").stdout)
    r = instalar(chave)
    registrar("reinstalar troca o registro: uma máquina só na console, e a credencial antiga para de valer",
              r.returncode == 0 and len([e for e in painel()["estacoes"] if e["nome"] == NOME]) == 1
              and v1.get("/api/v1/epm/politica", headers={"Authorization": f"Bearer {primeira['credencial']}"}).status_code == 410)
    registrar("sem credencial, o agente não lê política", v1.get("/api/v1/epm/politica").status_code == 401
              and v1.get("/api/v1/epm/politica", headers={"Authorization": "Bearer den_est_inventada"}).status_code == 401)
    registrar("o agente dá notícia e conta quem tem sudo permanente",
              esperar(lambda: (e := estacao()) and e["em_contato"] and set(e["administradores"]) == {"ana:sudo", "carla:sudo"}, 30), estacao())
    registrar("começa observando: não tira o sudo de ninguém", estacao()["modo_efetivo"] == "observar" and estacao()["removidos"] == [])
    registrar("outra organização não vê a máquina", all(e["nome"] != NOME for e in api(admin_de_fora, "GET", "/api/epm").json()["estacoes"]))

    print("== observar")
    r = sudo("ana", "/usr/bin/id", "-u")
    registrar("no modo observar, o sudo de sempre continua", r.returncode == 0 and r.stdout.strip() == "0", r.stderr)
    r = sudo("beto", "/usr/bin/id", "-u")
    registrar("quem não tem sudo continua sem", r.returncode != 0)
    registrar("o uso vai para o Den, marcado como sudo que o Den não escreveu",
              esperar(lambda: (e := evento("ana", "/usr/bin/id -u", "permitido")) and e["origem"] == "fora", 30))
    registrar("a recusa também vai, com o motivo do sudo", esperar(lambda: (e := evento("beto", "/usr/bin/id -u", "negado")) and e["motivo"], 30))

    print("== regras")
    regra = lambda dono, **c: api(dono, "POST", "/api/epm/regras", json={"usuarios": ["beto"], "acao": "elevar", **c})  # noqa: E731
    registrar("membro não cria regra", regra(membro, nome="x", comando="/usr/bin/id").status_code == 403)
    registrar("comando sem caminho completo não entra", regra(admin, nome="x", comando="systemctl restart nginx").status_code == 422)
    registrar("argumento com sintaxe do sudo não entra", regra(admin, nome="x", comando="/usr/bin/id a,b").status_code == 422
              and regra(admin, nome="x", comando="/usr/bin/id ALL=(ALL)").status_code == 422)
    registrar("shell como root não vira regra", regra(admin, nome="x", comando="/bin/bash").status_code == 422)
    r = regra(admin, nome="editor", comando="/usr/bin/vim /etc/hosts")
    registrar("programa que abre shell entra, com aviso", r.status_code == 201 and "shell" in (r.json()["aviso"] or ""), r.text)
    api(admin, "POST", f"/api/epm/regras/{r.json()['id']}/ligar", json={"ativa": False})
    shadow = regra(admin, nome="ler-shadow", comando="/usr/bin/cat /etc/shadow").json()["id"]
    whoami = regra(admin, nome="quem-sou", comando="/usr/bin/whoami").json()["id"]
    registrar("a regra chega ao sudo da máquina", esperar(lambda: sudo("beto", "/usr/bin/cat", "/etc/shadow").returncode == 0, 30))
    r = sudo("beto", "/usr/bin/cat", "/etc/shadow")
    registrar("beto lê o /etc/shadow como root, pela regra", r.returncode == 0 and r.stdout.startswith("root:"), r.stderr)
    registrar("só com os argumentos da regra", sudo("beto", "/usr/bin/cat", "/etc/gshadow").returncode != 0)
    registrar("regra sem argumentos vale só sem argumentos", sudo("beto", "/usr/bin/whoami").stdout.strip() == "root"
              and sudo("beto", "/usr/bin/whoami", "--version").returncode != 0)
    sudoers = na_maquina("root", "cat", "/etc/sudoers.d/zz-den-agente").stdout
    registrar("a regra entra no sudo sem deixar abrir outro programa (NOEXEC) e presa ao resumo do programa (sha256)",
              re.search(r"NOPASSWD:NOEXEC: sha256:[0-9a-f]{64} /usr/bin/cat /etc/shadow", sudoers) is not None, sudoers[-400:])
    registrar("o uso vai para o Den com a regra que valeu",
              esperar(lambda: (e := evento("beto", "/usr/bin/cat /etc/shadow", "permitido")) and e["origem"] == "regra" and e["por"] == "ler-shadow", 30))
    api(admin, "POST", f"/api/epm/regras/{whoami}/ligar", json={"ativa": False})
    registrar("regra desligada sai do sudo na próxima volta", esperar(lambda: sudo("beto", "/usr/bin/whoami").returncode != 0, 30))
    registrar("regra usada não se apaga (fica no histórico)", api(admin, "DELETE", f"/api/epm/regras/{shadow}").status_code == 409)

    print("== aplicar")
    r = api(admin, "PUT", "/api/epm/politica", json={"modo": "aplicar", "excecoes": ["carla"], "minutos_padrao": 15})
    registrar("a organização passa para o modo aplicar, com carla de exceção", r.status_code == 200, r.text)
    registrar("o agente tira o sudo permanente de ana e conta ao Den", esperar(lambda: estacao()["removidos"] == ["ana:sudo"], 30), estacao())
    registrar("ana sai do grupo sudo na máquina", "sudo" not in na_maquina("root", "id", "-nG", "ana").stdout.split())
    registrar("ana não usa mais o sudo", sudo("ana", "/usr/bin/id", "-u").returncode != 0)
    registrar("nem por outra linha do sudo, nem numa sessão aberta antes: o Den nega tudo a quem não é exceção, antes das regras dele",
              "ALL, !root, !carla ALL=(ALL:ALL) !ALL" in na_maquina("root", "cat", "/etc/sudoers.d/zz-den-agente").stdout)
    na_maquina("root", "sh", "-c", "echo 'beto ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/50-por-fora && chmod 440 /etc/sudoers.d/50-por-fora")
    registrar("sudo que alguém pôs por fora do Den não vale no modo aplicar", sudo("beto", "/usr/bin/id", "-u").returncode != 0)
    na_maquina("root", "rm", "-f", "/etc/sudoers.d/50-por-fora")
    na_maquina("root", "sh", "-c", "cp /usr/bin/id /tmp/meu-id && chown beto /tmp/meu-id")
    r = api(admin, "POST", "/api/epm/regras", json={"nome": f"fora-{RODADA}", "comando": "/tmp/meu-id", "usuarios": ["beto"], "acao": "elevar"})
    time.sleep(15)
    registrar("programa que a própria pessoa pode trocar não entra no sudo, mesmo com regra", r.status_code == 201
              and "/tmp/meu-id" not in na_maquina("root", "cat", "/etc/sudoers.d/zz-den-agente").stdout and sudo("beto", "/tmp/meu-id").returncode != 0)
    api(admin, "DELETE", f"/api/epm/regras/{r.json()['id']}")
    na_maquina("root", "rm", "-f", "/tmp/meu-id")
    registrar("carla, exceção, continua com o sudo", sudo("carla", "/usr/bin/id", "-u").stdout.strip() == "0")
    registrar("o uso da exceção vai marcado como exceção", esperar(lambda: (e := evento("carla", "/usr/bin/id -u", "permitido")) and e["origem"] == "excecao", 30))

    print("== pedido pela máquina")
    r = na_maquina("ana", "den-elevar", "-m", "conferir o tamanho dos logs", "--sem-esperar", "/usr/bin/ls", "/root")
    registrar("ana pede pelo den-elevar", r.returncode == 0 and "pendente" in r.stdout, r.stderr or r.stdout)
    pedido = next(p for p in painel()["pedidos"] if p["usuario"] == "ana" and p["comando"] == "/usr/bin/ls /root")
    registrar("o pedido chega à console, com a máquina e o motivo", pedido["estado"] == "pendente" and pedido["estacao"] == NOME
              and pedido["motivo"] == "conferir o tamanho dos logs")
    na_maquina("ana", "den-elevar", "-m", "de novo", "--sem-esperar", "/usr/bin/ls", "/root")
    registrar("pedir de novo não duplica", len([p for p in painel()["pedidos"] if p["comando"] == "/usr/bin/ls /root"]) == 1)
    r = na_maquina("ana", "den-elevar", "-m", "preciso", "bash")
    registrar("shell como root não se pede: o caminho é o bastion", r.returncode != 0 and "bastion" in r.stderr, r.stderr)
    api(admin, "POST", "/api/epm/regras", json={"nome": "sem-trocar-senha", "comando": "/usr/bin/passwd *", "usuarios": ["*"], "acao": "negar"})
    r = na_maquina("ana", "den-elevar", "-m", "trocar", "/usr/bin/passwd", "root")
    registrar("comando proibido pela política nem vira pedido", r.returncode != 0 and "proíbe" in r.stderr, r.stderr)
    r = na_maquina("beto", "den-elevar", "-m", "ler", "/usr/bin/cat", "/etc/shadow")
    registrar("comando que a regra já libera roda direto", r.returncode == 0 and r.stdout.startswith("root:"), r.stderr)
    r = no_soquete("ana", {"acao": "pedir", "comando": "/usr/bin/id\nana ALL=(ALL) NOPASSWD: ALL", "motivo": "injeção"})
    registrar("quebra de linha no comando não vira linha nova no sudo", "erro" in r and "sudo" in r["erro"], r)
    r = no_soquete("beto", {"acao": "ver", "id": pedido["id"]})
    registrar("beto não vê nem usa o pedido de ana: o agente sabe quem pediu pela conta da conexão", r.get("erro") == "pedido não encontrado", r)

    print("== decisão")
    registrar("auditor não decide", api(auditor, "POST", f"/api/epm/pedidos/{pedido['id']}/decidir", json={"aprovar": True}).status_code == 403)
    registrar("auditor vê o painel", api(auditor, "GET", "/api/epm").status_code == 200 and api(membro, "GET", "/api/epm").status_code == 403)
    r = api(aprovador, "POST", f"/api/epm/pedidos/{pedido['id']}/decidir", json={"aprovar": True, "minutos": 10})
    registrar("o aprovador aprova por 10 minutos", r.status_code == 200 and r.json()["minutos"] == 10, r.text)
    registrar("outro comando não vale pelo pedido aprovado", sudo("ana", "/usr/bin/ls", "-a", "/root").returncode != 0)
    r = na_maquina("ana", "den-elevar", "-m", "conferir o tamanho dos logs", "/usr/bin/ls", "/root")
    registrar("aprovado, o den-elevar roda o comando como root", r.returncode == 0, r.stderr)
    linhas = na_maquina("root", "cat", "/etc/sudoers.d/zz-den-agente").stdout
    registrar("a elevação vai para o sudo com a data de fim escrita nela", "ana ALL=(root) NOTAFTER=" in linhas and "/usr/bin/ls /root" in linhas, linhas)
    registrar("o uso vai para o Den ligado ao pedido",
              esperar(lambda: any(p["id"] == pedido["id"] and p["usos"] >= 1 for p in painel()["pedidos"]), 30))
    r = api(admin, "POST", f"/api/epm/pedidos/{pedido['id']}/encerrar")
    registrar("quem revoga encerra antes do prazo", r.status_code == 200, r.text)
    registrar("encerrada, a elevação sai do sudo na próxima volta", esperar(lambda: sudo("ana", "/usr/bin/ls", "/root").returncode != 0, 30))

    print("== negar e prazo")
    saida = {}
    espera = threading.Thread(target=lambda: saida.update(r=na_maquina("ana", "den-elevar", "-m", "olhar a rede", "--esperar", "1", "/usr/bin/cat", "/etc/hosts")))
    espera.start()
    esperar(lambda: any(p["comando"] == "/usr/bin/cat /etc/hosts" for p in painel()["pedidos"]), 20)
    outro = next(p for p in painel()["pedidos"] if p["comando"] == "/usr/bin/cat /etc/hosts")
    registrar("negar pede o motivo", api(aprovador, "POST", f"/api/epm/pedidos/{outro['id']}/decidir", json={"aprovar": False}).status_code == 422)
    api(aprovador, "POST", f"/api/epm/pedidos/{outro['id']}/decidir", json={"aprovar": False, "motivo": "use o bastion"})
    espera.join(60)
    registrar("quem esperava no den-elevar fica sabendo da negativa, com o motivo",
              saida.get("r") and saida["r"].returncode != 0 and "negado" in saida["r"].stderr and "use o bastion" in saida["r"].stderr,
              saida.get("r") and saida["r"].stderr)
    na_maquina("ana", "den-elevar", "-m", "data", "--sem-esperar", "/usr/bin/date")
    ultimo = next(p for p in painel()["pedidos"] if p["comando"] == "/usr/bin/date")
    api(aprovador, "POST", f"/api/epm/pedidos/{ultimo['id']}/decidir", json={"aprovar": True, "minutos": 5})
    banco.execute("UPDATE pedidos_de_elevacao SET valido_ate = now() - interval '1 second' WHERE id = %s", (ultimo["id"],))
    registrar("no fim do prazo, o expirador fecha a elevação", esperar(lambda: next(
        p for p in painel()["pedidos"] if p["id"] == ultimo["id"])["estado"] == "encerrado", 20))

    print("== o que o agente manda")
    credencial = json.loads(na_maquina("root", "cat", "/etc/den-agente/agente.json").stdout)["credencial"]
    falso = {"chave": f"teste-{RODADA}-0001", "momento": "2026-12-05T10:00:00Z", "usuario": "ana", "comando": "/usr/bin/true", "resultado": "negado"}
    relato = lambda: v1.post("/api/v1/epm/relato", headers={"Authorization": f"Bearer {credencial}"}, json={"eventos": [falso]}).json()  # noqa: E731
    registrar("o mesmo evento mandado duas vezes entra uma vez", relato()["recebidos"] == 1 and relato()["recebidos"] == 0)
    try:
        banco.execute("UPDATE eventos_de_elevacao SET resultado = 'permitido' WHERE chave = %s", (falso["chave"],))
        mudou = True
    except Exception:
        mudou = False
    registrar("os eventos de elevação não se alteram, nem pelo administrador do banco", not mudou)

    print("== panorama e auditoria")
    numeros = api(admin, "GET", "/api/panorama").json()
    registrar("o panorama conta as recusas do sudo", numeros["sudo_recusado"] >= 2 and "elevacoes_pendentes" in numeros, numeros)
    # A trilha inteira desta organização (a tela mostra as 100 mais novas).
    acoes = {l["acao"] for l in banco.execute("SELECT DISTINCT acao FROM auditoria WHERE organizacao_id = %s", (org,)).fetchall()}
    registrar("a auditoria conta a história inteira", {"elevacao.estacao_registrada", "elevacao.usada", "elevacao.recusada", "elevacao.pedida",
                                                         "elevacao.aprovada", "elevacao.encerrada", "elevacao.sudo_permanente",
                                                         "elevacao.fim_do_prazo"} <= acoes, sorted(a for a in acoes if a.startswith("elevacao")))
    registrar("a cadeia continua inteira", api(admin, "GET", "/api/auditoria/conferir").json()["inteira"])

    print("== desligar")
    e = estacao()
    registrar("desligar na console", api(admin, "POST", f"/api/epm/estacoes/{e['id']}/desligar").status_code == 200)
    registrar("o agente devolve o sudo de ana", esperar(lambda: "sudo" in na_maquina("root", "id", "-nG", "ana").stdout.split(), 40))
    registrar("e apaga a regra do Den do sudo", esperar(lambda: na_maquina("root", "test", "-e", "/etc/sudoers.d/zz-den-agente").returncode != 0, 20))
    registrar("ana volta a ter o sudo de antes", sudo("ana", "/usr/bin/id", "-u").stdout.strip() == "0")
    registrada = False
finally:
    if registrada:
        # O teste parou no meio: devolve a máquina como estava.
        na_maquina("root", "den-agente", "desinstalar")

fim()
