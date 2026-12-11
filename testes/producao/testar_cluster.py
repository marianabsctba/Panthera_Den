"""Produção: o Den em várias máquinas aguenta perder uma máquina inteira, e uma rede partida não vira dois primários.

    sudo bash testes/producao/maquinas/montar.sh          # três máquinas de teste com o Den (infra/cluster/subir.sh)
    sudo /opt/panthera-den/venv-testes/bin/python testes/producao/testar_cluster.py
    sudo bash testes/producao/maquinas/montar.sh desmontar

As máquinas são contêineres com systemd e Docker próprios, na rede den-maquinas: a 1 e a 2 são completas, a 3 é a
testemunha. Na frente, um balanceador (como o da empresa) manda as pessoas à borda que responde. Com escritas chegando
o tempo todo, o teste:

- desliga de uma vez a máquina com o primário do banco: a outra assume o banco, o cofre e (se estava lá) o bastion,
  com o retrato dele; nenhuma escrita confirmada se perde, e a sessão de quem estava logado continua;
- liga a máquina de volta: ela volta como reserva;
- isola da rede a máquina com o primário: ela se rebaixa sozinha (nunca dois primários), e a outra assume;
- devolve a rede: a isolada volta como reserva, pelo pg_rewind;
- desliga a testemunha: com duas de três, tudo segue.
"""

import json
import re
import html
import secrets
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx
import psycopg

DOMINIO = "den.cluster.test"
BALANCEADOR = "10.77.0.10"
IPS = {1: "10.77.0.11", 2: "10.77.0.12", 3: "10.77.0.13"}
CA = "/opt/panthera-den-maquinas/ca.crt"
PUBLICO = f"https://{DOMINIO}"
RODADA = secrets.token_hex(3)

# O nome do Den leva ao balanceador, só neste processo (como o DNS da empresa).
_resolver = socket.getaddrinfo
socket.getaddrinfo = lambda host, *a, **k: _resolver(BALANCEADOR if host == DOMINIO else host, *a, **k)

resultados = []


def registrar(nome, ok, detalhe=""):
    ok = bool(ok)
    resultados.append(ok)
    print(("  ok   " if ok else "  FALHA ") + nome + ("" if ok else f"  ({str(detalhe)[:400]})"), flush=True)


def esperar(condicao, segundos=30, intervalo=1.0):
    fim = time.monotonic() + segundos
    while time.monotonic() < fim:
        try:
            if condicao():
                return True
        except Exception:  # noqa: BLE001 - a condição pode falhar enquanto a parte está caindo ou voltando
            pass
        time.sleep(intervalo)
    try:
        return bool(condicao())
    except Exception:  # noqa: BLE001
        return False


def sh(*comando, segundos=120, entrada=None):
    return subprocess.run(comando, capture_output=True, text=True, timeout=segundos, input=entrada)


def na(n, *comando, segundos=60, entrada=None):
    return sh("docker", "exec", "-i", f"den-maquina-{n}", *comando, segundos=segundos, entrada=entrada)


def ligada(n):
    return sh("docker", "inspect", "-f", "{{.State.Running}}", f"den-maquina-{n}").stdout.strip() == "true"


ENV = dict(l.split("=", 1) for l in na(1, "cat", "/opt/panthera-den/.env").stdout.splitlines() if "=" in l and not l.startswith("#"))


def conectar(n, alvo="any"):
    return psycopg.connect(host=IPS[n], port=5432, dbname="den", user="den_admin", password=ENV["BANCO_SENHA"], sslmode="verify-full",
                           sslrootcert=CA, connect_timeout=3, autocommit=True, target_session_attrs=alvo)


def primario_de_fora():
    """Quem aceita escrita, perguntando a cada nó do banco pela rede."""
    achados = []
    for n in (1, 2):
        try:
            with conectar(n) as con:
                if not con.execute("SELECT pg_is_in_recovery()").fetchone()[0]:
                    achados.append(n)
        except psycopg.Error:
            pass
    return achados


def escreve_por_dentro(n):
    """O nó da máquina n aceita escrita? Perguntado de dentro dela (funciona mesmo com a máquina fora da rede)."""
    # Pelo soquete local (confiança local, sem senha): o -h 127.0.0.1 pediria senha, e a falha pareceria "não escreve".
    r = na(n, "docker", "exec", "den-banco", "psql", "-h", "/var/run/postgresql", "-U", "den_admin", "-d", "postgres", "-Atc",
           "SELECT pg_is_in_recovery()", segundos=10)
    if r.returncode != 0:
        raise RuntimeError(f"não deu para perguntar ao nó da máquina {n}: {r.stderr.strip()[:200]}")
    return r.stdout.strip() == "f"


def membros_do_patroni(n):
    r = na(n, "docker", "exec", "den-banco", "patronictl", "list", "-f", "json", segundos=20)
    return json.loads(r.stdout) if r.returncode == 0 and r.stdout.strip() else []


def bastion_em():
    return [n for n in (1, 2) if ligada(n) and na(n, "docker", "inspect", "-f", "{{.State.Running}}", "den-bastion").stdout.strip() == "true"]


def bastion_pela_borda(n, rota="/users"):
    r = na(n, "curl", "-s", "-o", "/dev/stderr", "-w", "%{http_code}", "-H", f"X-Warpgate-Token: {ENV['DEN_BASTION_CHAVE']}",
           f"http://127.0.0.1:8292/@warpgate/admin/api{rota}", segundos=40)
    return r.stdout.strip(), r.stderr


def cofre_pela_borda(n):
    return na(n, "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "http://127.0.0.1:8291/v1/sys/health", segundos=30).stdout.strip()


def gravar_no_cofre(n, valor):
    corpo = json.dumps({"data": {"valor": valor}})
    r = na(n, "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-H", f"X-Vault-Token: {ENV['DEN_COFRE_RAIZ']}", "-X", "POST", "-d", "@-",
           f"http://127.0.0.1:8291/v1/den/data/teste-cluster-{RODADA}", segundos=40, entrada=corpo)
    return r.stdout.strip()


def ler_do_cofre(n):
    r = na(n, "curl", "-s", "-H", f"X-Vault-Token: {ENV['DEN_COFRE_RAIZ']}", f"http://127.0.0.1:8291/v1/den/data/teste-cluster-{RODADA}", segundos=40)
    try:
        return json.loads(r.stdout)["data"]["data"]["valor"]
    except (ValueError, KeyError, TypeError):
        return None


def entrar(email, senha, organizacao):
    nav = httpx.Client(verify=False, timeout=20)
    r = nav.get(f"{PUBLICO}/api/entrar?organizacao={organizacao}", follow_redirects=True)
    acao = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', r.text)
    assert acao, f"formulário de login não encontrado: {r.status_code} {r.text[:200]}"
    r = nav.post(html.unescape(acao.group(1)), data={"username": email, "password": senha, "credentialId": ""}, follow_redirects=False)
    if r.status_code in (302, 303) and r.headers["location"].startswith(PUBLICO + "/api/entrar/retorno"):
        r = nav.get(r.headers["location"], follow_redirects=False)
    return nav, r


def pessoa_de_teste():
    """Uma conta no provedor (pela máquina 1, onde a administração dele escuta) e a identidade de plataforma no Den."""
    email, senha = f"cluster-{RODADA}@den.test", secrets.token_urlsafe(18) + "Aa1"
    script = f"""
import httpx
base = "http://127.0.0.1:8180/identidade"
t = httpx.post(base + "/realms/master/protocol/openid-connect/token", data={{"grant_type": "password", "client_id": "admin-cli",
               "username": "den-instalacao", "password": {ENV['KEYCLOAK_ADMIN_SENHA']!r}}}).json()["access_token"]
h = {{"Authorization": "Bearer " + t}}
r = httpx.post(base + "/admin/realms/den/users", headers=h, json={{"username": {email!r}, "email": {email!r}, "emailVerified": True,
               "enabled": True, "firstName": "Teste", "lastName": "Cluster", "requiredActions": [],
               "credentials": [{{"type": "password", "value": {senha!r}, "temporary": False}}]}})
assert r.status_code == 201, r.text
s = r.headers["location"].rsplit("/", 1)[-1]
c = httpx.get(base + "/admin/realms/den/users/" + s, headers=h).json()
httpx.put(base + "/admin/realms/den/users/" + s, headers=h, json={{**c, "requiredActions": []}}).raise_for_status()
"""
    r = na(1, "/opt/panthera-den/venv/bin/python", "-", entrada=script)
    assert r.returncode == 0, r.stderr
    with conectar(1, "read-write") if 1 in primario_de_fora() else conectar(2, "read-write") as con:
        org = con.execute("SELECT id FROM organizacoes WHERE apelido = 'cluster'").fetchone()[0]
        con.execute("INSERT INTO identidades (organizacao_id, tipo, nome, email, perfil, plataforma) VALUES (%s, 'pessoa', 'Cluster', %s, 'administrador', true)",
                    (org, email))
    nav, r = entrar(email, senha, "cluster")
    assert r.status_code == 303 and r.headers["location"] == "/", f"entrada falhou: {r.status_code} {r.headers.get('location')}"
    return nav, email, senha


class Escritas:
    """Escritas sem parar pelo balanceador, guardando as confirmadas e o maior tempo sem conseguir escrever."""
    def __init__(self, nav):
        self.nav, self.confirmados, self.falhas, self.parar = nav, [], 0, False
        self.ultima_ok, self.maior_buraco, self.motivos = time.monotonic(), 0.0, []
        self.fio = threading.Thread(target=self.rodar, daemon=True)
        self.lote = secrets.token_hex(2)

    def rodar(self):
        n = 0
        while not self.parar:
            n += 1
            try:
                r = self.nav.post(f"{PUBLICO}/api/recursos", json={"tipo": "aplicacao", "nome": f"cluster-{RODADA}-{self.lote}-{n}"}, timeout=15)
                if r.status_code == 201:
                    self.confirmados.append(r.json()["id"])
                    agora = time.monotonic()
                    self.maior_buraco = max(self.maior_buraco, agora - self.ultima_ok)
                    self.ultima_ok = agora
                else:
                    self.falhas += 1
                    self.motivos.append(f"{r.status_code} {r.text[:80]}")
            except Exception as erro:  # noqa: BLE001
                self.falhas += 1
                self.motivos.append(repr(erro)[:100])
            time.sleep(0.3)

    def __enter__(self):
        self.fio.start()
        return self

    def __exit__(self, *_):
        self.parar = True
        self.fio.join(30)


def todas_confirmadas(confirmados):
    alvo = primario_de_fora()[0]
    with conectar(alvo) as con:
        return con.execute("SELECT count(*) FROM recursos WHERE id = ANY(%s::uuid[])", (confirmados,)).fetchone()[0]


def marca_no_bastion(n, nome):
    corpo = json.dumps({"username": nome, "credentials": [], "credential_policy": {}})
    r = na(n, "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-H", f"X-Warpgate-Token: {ENV['DEN_BASTION_CHAVE']}", "-H",
           "Content-Type: application/json", "-X", "POST", "-d", "@-", "http://127.0.0.1:8292/@warpgate/admin/api/users", entrada=corpo, segundos=40)
    return r.stdout.strip()


def tem_marca(n, nome):
    codigo, corpo = bastion_pela_borda(n)
    return codigo == "200" and any(u.get("username") == nome for u in json.loads(corpo or "[]"))


def retrato_em():
    with conectar(primario_de_fora()[0]) as con:
        linha = con.execute("SELECT feito_em FROM retratos_do_bastion WHERE id = 1").fetchone()
        return linha[0] if linha else None


print(f"== rodada {RODADA}")
print("== estado inicial")
etcd = na(1, "docker", "exec", "den-etcd", "etcdctl", "--endpoints=" + ",".join(f"https://{ip}:2379" for ip in IPS.values()),
          "--cacert=/certificados/ca.crt", "--cert=/certificados/maquina.crt", "--key=/certificados/maquina.key", "endpoint", "health")
registrar("o etcd tem os três membros saudáveis", etcd.stdout.count("is healthy") == 3, etcd.stdout + etcd.stderr)
membros = membros_do_patroni(1)
registrar("o banco tem um primário e uma reserva síncrona", sorted(m["Role"] for m in membros) == ["Leader", "Sync Standby"]
          and all(m["State"] in ("running", "streaming") for m in membros), membros)
registrar("só um nó do banco aceita escrita", len(primario_de_fora()) == 1, primario_de_fora())
pares = na(1, "docker", "exec", "-e", "BAO_ADDR=https://127.0.0.1:8200", "-e", "BAO_CACERT=/certificados/ca.crt", "-e", f"BAO_TOKEN={ENV['DEN_COFRE_RAIZ']}",
           "den-cofre", "bao", "operator", "raft", "list-peers")
registrar("o cofre tem três nós no mesmo Raft, um em cada máquina", pares.stdout.count("den-cofre-") == 3 and " leader " in pares.stdout, pares.stdout + pares.stderr)
registrar("o bastion roda em uma máquina só", esperar(lambda: len(bastion_em()) == 1, 60), bastion_em())
registrar("a borda das duas máquinas alcança o bastion", all(bastion_pela_borda(n)[0] == "200" for n in (1, 2)), [bastion_pela_borda(n)[0] for n in (1, 2)])
registrar("o cofre responde pela borda das duas máquinas", all(cofre_pela_borda(n) == "200" for n in (1, 2)), [cofre_pela_borda(n) for n in (1, 2)])
logs_kc = na(1, "docker", "logs", "den-identidade", segundos=30)
registrar("as duas cópias do provedor se acham (cache dividido)", esperar(lambda: re.search(
    r"members \(2\)|\(2\) \[", na(1, "docker", "logs", "den-identidade", segundos=30).stdout + na(1, "docker", "logs", "den-identidade", segundos=30).stderr), 60))

nav, EMAIL, SENHA = pessoa_de_teste()
registrar("entra pelo balanceador e o provedor da célula", nav.get(f"{PUBLICO}/api/eu").status_code == 200)
estado = nav.get(f"{PUBLICO}/api/instalacao/alta-disponibilidade").json()
registrar("a tela Instalação mostra os nós do banco e do cofre das máquinas", sorted(n["papel"] for n in estado["banco"]) == ["primário", "reserva"]
          and sorted(n["estado"] for n in estado["cofre"]) == ["ativo", "seguidor", "seguidor"] and estado.get("maquina"),
          {k: estado.get(k) for k in ("banco", "cofre", "motor", "maquina", "bastion")})
registrar("o cofre grava pela borda", gravar_no_cofre(1, "antes") in ("200", "204"))

# Uma marca no bastion, para conferir que o retrato a leva à outra máquina.
marca = f"marca-{RODADA}"
registrar("o bastion aceita uma conta nova", marca_no_bastion(1, marca) in ("200", "201"))
antes_do_retrato = retrato_em()
registrar("o retrato do bastion vai para o banco em menos de um minuto",
          esperar(lambda: (r := retrato_em()) is not None and (antes_do_retrato is None or r > antes_do_retrato), 75, 3), retrato_em())

print("== a máquina do primário cai de uma vez")
x = primario_de_fora()[0]
y = 3 - x
bastion_estava = bastion_em()
with Escritas(nav) as escritas:
    time.sleep(5)
    sh("docker", "kill", f"den-maquina-{x}")
    queda = time.monotonic()
    assumiu = esperar(lambda: primario_de_fora() == [y], 90)
    tempo_do_banco = time.monotonic() - queda
    esperar(lambda: len(escritas.confirmados) and time.monotonic() - escritas.ultima_ok < 2, 90)
    time.sleep(8)
registrar(f"a máquina {y} assume o banco ({tempo_do_banco:.0f} s)", assumiu and tempo_do_banco < 60, primario_de_fora())
registrar(f"as escritas voltam em menos de um minuto (maior intervalo: {escritas.maior_buraco:.0f} s)", escritas.maior_buraco < 60,
          escritas.motivos[-3:])
achados = todas_confirmadas(escritas.confirmados)
registrar(f"nenhuma escrita confirmada se perdeu ({achados} de {len(escritas.confirmados)})", achados == len(escritas.confirmados) and achados > 0)
registrar("quem estava logado continua logado", nav.get(f"{PUBLICO}/api/eu").status_code == 200)
registrar("entra de novo pelo balanceador, no provedor da máquina que ficou", esperar(lambda: entrar(EMAIL, SENHA, "cluster")[1].status_code == 303, 60))
registrar("o cofre segue gravando e lendo pela máquina que ficou", esperar(lambda: gravar_no_cofre(y, "depois") in ("200", "204"), 60)
          and ler_do_cofre(y) == "depois")
registrar(f"o bastion está na máquina {y} (antes: {bastion_estava})", esperar(lambda: bastion_em() == [y], 60), bastion_em())
registrar("o bastion responde pela borda, com a conta marcada antes da queda", esperar(lambda: tem_marca(y, marca), 60), bastion_pela_borda(y))

print("== a máquina volta")
sh("docker", "start", f"den-maquina-{x}")
registrar(f"a máquina {x} volta como reserva síncrona", esperar(lambda: sorted((m["Member"], m["Role"]) for m in membros_do_patroni(y)) ==
          sorted([(f"den-banco-{y}", "Leader"), (f"den-banco-{x}", "Sync Standby")]), 300, 5), membros_do_patroni(y))
registrar("o bastion fica onde estava", bastion_em() == [y], bastion_em())
registrar(f"o nó do cofre da máquina {x} volta destrancado, como seguidor", esperar(lambda: na(
    x, "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--cacert", "/opt/panthera-den/cluster/certificados/ca.crt",
    "https://127.0.0.1:8200/v1/sys/health").stdout.strip() in ("429", "473"), 180, 5))
registrar(f"a borda da máquina {x} volta a atender", esperar(lambda: na(x, "curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}",
          "--resolve", f"{DOMINIO}:443:127.0.0.1", f"{PUBLICO}/api/saude").stdout.strip() == "200", 300, 5))

print("== a rede parte: a máquina do primário fica sozinha")
p = primario_de_fora()[0]
q = 3 - p
bastion_estava = bastion_em()
dois_primarios = []
parar = False


amostras = []


def vigiar():
    while not parar:
        try:
            if escreve_por_dentro(p) and escreve_por_dentro(q):
                dois_primarios.append(time.monotonic())
            amostras.append(time.monotonic())
        except Exception:  # noqa: BLE001 - nó reiniciando: esta amostra não conta
            pass
        time.sleep(0.5)


fio = threading.Thread(target=vigiar, daemon=True)
fio.start()
with Escritas(nav) as escritas:
    time.sleep(5)
    sh("docker", "network", "disconnect", "den-maquinas", f"den-maquina-{p}")
    queda = time.monotonic()
    rebaixou = esperar(lambda: not escreve_por_dentro(p), 60)
    tempo_rebaixar = time.monotonic() - queda
    assumiu = esperar(lambda: primario_de_fora() == [q], 90)
    esperar(lambda: time.monotonic() - escritas.ultima_ok < 2, 90)
    time.sleep(8)
registrar(f"a máquina isolada deixa de aceitar escrita sozinha ({tempo_rebaixar:.0f} s)", rebaixou)
registrar(f"a máquina {q} assume o banco", assumiu, primario_de_fora())
registrar(f"as escritas voltam em menos de um minuto (maior intervalo: {escritas.maior_buraco:.0f} s)", escritas.maior_buraco < 60, escritas.motivos[-3:])
registrar("o bastion não fica na máquina isolada", esperar(lambda: bastion_em() == [q], 60), bastion_em())
registrar("o bastion responde pela borda da máquina que ficou, com a marca", esperar(lambda: tem_marca(q, marca), 60))

sh("docker", "network", "connect", "--ip", IPS[p], "den-maquinas", f"den-maquina-{p}")
registrar(f"a máquina {p} volta da partição como reserva", esperar(lambda: sorted((m["Member"], m["Role"]) for m in membros_do_patroni(q)) ==
          sorted([(f"den-banco-{q}", "Leader"), (f"den-banco-{p}", "Sync Standby")]), 300, 5), membros_do_patroni(q))
parar = True
fio.join(10)
registrar(f"em nenhum momento os dois nós aceitaram escrita ({len(amostras)} amostras dos dois nós)", not dois_primarios and len(amostras) > 30,
          len(dois_primarios))
achados = todas_confirmadas(escritas.confirmados)
registrar(f"nenhuma escrita confirmada se perdeu na partição ({achados} de {len(escritas.confirmados)})", achados == len(escritas.confirmados))

print("== a testemunha cai")
sh("docker", "stop", "-t", "5", "den-maquina-3")
try:
    with Escritas(nav) as escritas:
        time.sleep(20)
    registrar("com duas de três máquinas, as escritas seguem sem falha", escritas.falhas == 0 and len(escritas.confirmados) > 10,
              f"{escritas.falhas} falhas: {escritas.motivos[:3]}")
    registrar("o cofre segue com dois de três nós", gravar_no_cofre(q, "testemunha fora") in ("200", "204"))
finally:
    sh("docker", "start", "den-maquina-3")
registrar("a testemunha volta ao etcd", esperar(lambda: na(1, "docker", "exec", "den-etcd", "etcdctl", "--endpoints=" + ",".join(
    f"https://{ip}:2379" for ip in IPS.values()), "--cacert=/certificados/ca.crt", "--cert=/certificados/maquina.crt", "--key=/certificados/maquina.key",
    "endpoint", "health").stdout.count("is healthy") == 3, 180, 5))
registrar("a cadeia da auditoria continua inteira", nav.get(f"{PUBLICO}/api/auditoria/conferir").json().get("inteira"))

total, falhas = len(resultados), resultados.count(False)
print(f"\n{total - falhas} de {total} conferências passaram")
sys.exit(1 if falhas else 0)
