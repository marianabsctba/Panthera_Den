"""Produção: alta disponibilidade, contra a instalação de verdade, derrubando uma parte de cada vez.

    sudo bash testes/rodar.sh testes/producao/testar_alta_disponibilidade.py

Com pedidos chegando o tempo todo: derruba cada cópia da API (nenhum pedido pode falhar), o propagador e o motor de
autorização (a concessão chega ao motor pela outra cópia), o líder do cofre (a senha grava pelo nó que assumir) e o
primário do banco (o vigia passa para a reserva sozinho, e nenhuma escrita confirmada se perde). No fim, devolve o
banco ao nó em que ele estava, com uma troca planejada.
"""

import subprocess
import sys
import threading
import time
from pathlib import Path

import psycopg

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apoio import RODADA, VALORES, api, banco, esperar, fim, organizacao, pessoa, registrar  # noqa: E402

INFRA = Path(__file__).resolve().parents[2] / "infra"
DESTINO = Path("/opt/panthera-den")


def sh(*comando, segundos=300):
    return subprocess.run(comando, capture_output=True, text=True, timeout=segundos)


def env(chave, padrao=""):
    for linha in (DESTINO / ".env").read_text(encoding="utf-8").splitlines():
        if linha.startswith(chave + "="):
            return linha.split("=", 1)[1]
    return padrao


def lider_do_cofre():
    raiz = env("DEN_COFRE_RAIZ")
    saida = sh("docker", "exec", "-e", "BAO_ADDR=http://127.0.0.1:8200", "-e", f"BAO_TOKEN={raiz}", "den-cofre-2", "bao", "operator", "raft", "list-peers").stdout
    nome = next(l.split()[0] for l in saida.splitlines() if " leader " in f" {l} ")
    return {"den-cofre-1": "den-cofre", "den-cofre-2": "den-cofre-2", "den-cofre-3": "den-cofre-3"}[nome]


class Trafego:
    """Pedidos sem parar, de leitura ou de escrita, contando o que falhou e guardando o que foi confirmado."""

    def __init__(self, nav, escrever=False):
        self.nav, self.escrever, self.falhas, self.feitos, self.confirmados, self.parar = nav, escrever, 0, 0, [], False
        self.motivos = []
        self.fio = threading.Thread(target=self.rodar, daemon=True)

    def rodar(self):
        n = 0
        while not self.parar:
            n += 1
            try:
                if self.escrever:
                    r = api(self.nav, "POST", "/api/recursos", json={"tipo": "aplicacao", "nome": f"carga-{RODADA}-{n}"}, timeout=10)
                    if r.status_code == 201:
                        self.confirmados.append(r.json()["id"])
                else:
                    r = api(self.nav, "GET", "/api/eu", timeout=10)
                ok = r.status_code == (201 if self.escrever else 200)
                if not ok:
                    self.motivos.append(f"{r.status_code} {r.text[:80]}")
            except Exception as erro:
                ok = False
                self.motivos.append(repr(erro)[:120])
            self.feitos += 1
            self.falhas += 0 if ok else 1
            time.sleep(0.05 if not self.escrever else 0.2)

    def __enter__(self):
        self.fio.start()
        return self

    def __exit__(self, *_):
        self.parar = True
        self.fio.join(15)


print(f"== rodada {RODADA}")
org = organizacao(f"ha-{RODADA}")
admin = pessoa(org, "Yara", "administrador")
banco.execute("UPDATE identidades SET plataforma = true WHERE organizacao_id = %s AND nome = 'Yara'", (org,))
primario_no_comeco = env("DEN_BANCO_CONTEINER", "den-banco")

print("== estado")
esperar(lambda: all(len({(p["maquina"], p["detalhe"] if p["nome"] == "api" else p["pid"]) for p in
                         api(admin, "GET", "/api/instalacao/alta-disponibilidade").json()["processos"] if p["nome"] == n and p["vivo"]}) >= 2
                    for n in ("api", "propagador", "expirador", "integrador")), 40)
estado = api(admin, "GET", "/api/instalacao/alta-disponibilidade").json()
vivos = {}
for p in estado["processos"]:
    if p["vivo"]:
        vivos.setdefault(p["nome"], set()).add((p["maquina"], p["detalhe"] if p["nome"] == "api" else p["pid"]))
registrar("a API e cada trabalhador rodam em duas cópias", all(len(vivos.get(n, ())) >= 2 for n in
          ("api", "propagador", "expirador", "arquivador", "rotacionador", "descobridor", "analista", "integrador")), {n: len(v) for n, v in vivos.items()})
registrar("o banco tem primário e reserva recebendo", sorted(n["papel"] for n in estado["banco"]) == ["primário", "reserva"]
          and all(n["estado"] in ("de pé", "streaming") for n in estado["banco"]), estado["banco"])
registrar("o cofre tem três nós, um ativo", sorted(n["estado"] for n in estado["cofre"]) == ["ativo", "seguidor", "seguidor"], estado["cofre"])
registrar("o motor de autorização tem duas cópias de pé", [n["estado"] for n in estado["motor"]] == ["de pé", "de pé"], estado["motor"])

print("== API")
with Trafego(admin) as trafego:
    for unidade in ("den-api", "den-api-2"):
        time.sleep(2)
        sh("systemctl", "stop", unidade)
        time.sleep(6)
        sh("systemctl", "start", unidade)
        esperar(lambda: sh("curl", "-sf", f"http://127.0.0.1:{8700 if unidade == 'den-api' else 8701}/api/saude").returncode == 0, 30)
        # Como numa atualização em ondas: a próxima cópia só cai quando a borda já viu esta de pé (a saúde é olhada a cada 3 s).
        time.sleep(8)
    time.sleep(4)
registrar(f"cada cópia da API cai e volta, e nenhum dos {trafego.feitos} pedidos falha", trafego.falhas == 0 and trafego.feitos > 100,
          f"{trafego.falhas} falhas em {trafego.feitos}: {trafego.motivos[:3]}")

print("== propagador e motor")
sh("systemctl", "stop", "den-propagador")
sh("docker", "stop", "den-autorizacao")
try:
    recurso = api(admin, "POST", "/api/recursos", json={"tipo": "aplicacao", "nome": f"erp-{RODADA}"}).json()["id"]
    direito = api(admin, "POST", f"/api/recursos/{recurso}/direitos", json={"nome": "leitura", "exige_aprovacao": False, "horas_maximas": 8}).json()["id"]
    eu = api(admin, "GET", "/api/eu").json()["identidade_id"]
    r = api(admin, "POST", "/api/pedidos", json={"direito_id": direito, "identidade_id": eu, "motivo": "teste de alta disponibilidade", "horas": 1})
    registrar("o pedido sem aprovação vira concessão", r.status_code == 201, r.text)
    registrar("com um propagador e um motor fora, a concessão chega ao motor pela outra cópia de cada um", esperar(lambda: banco.execute(
        "SELECT count(*) AS n FROM saida WHERE organizacao_id = %s AND concluida_em IS NULL", (org,)).fetchone()["n"] == 0, 30))
finally:
    sh("systemctl", "start", "den-propagador")
    sh("docker", "start", "den-autorizacao")

print("== cofre")
lider = lider_do_cofre()
sh("docker", "stop", lider)
try:
    segredo = api(admin, "POST", "/api/recursos", json={"tipo": "segredo", "nome": f"ha.chave-{RODADA}"}).json()["id"]
    r = api(admin, "PUT", f"/api/recursos/{segredo}/credencial", json={"senha": "valor-de-teste"})
    registrar(f"com o líder do cofre ({lider}) fora, a senha grava pelo nó que assumiu", r.status_code in (200, 204), r.text)
    novo = lider_do_cofre()
    registrar("outro nó virou líder", novo != lider, novo)
finally:
    sh("docker", "start", lider)
registrar("o nó que caiu volta como seguidor", esperar(lambda: sorted(n["estado"] for n in api(admin, "GET", "/api/instalacao/alta-disponibilidade").json()["cofre"])
                                                    == ["ativo", "seguidor", "seguidor"], 60))

print("== banco: o primário some")
antes = env("DEN_BANCO_CONTEINER", "den-banco")
with Trafego(admin, escrever=True) as escrita:
    time.sleep(3)
    queda = time.monotonic()
    sh("docker", "stop", antes)
    trocou = esperar(lambda: env("DEN_BANCO_CONTEINER") not in ("", antes), 90)
    voltou = esperar(lambda: sh("curl", "-sfk", f"{VALORES['DEN_ENDERECO_PUBLICO']}/api/saude").returncode == 0, 60)
    fora = time.monotonic() - queda
    time.sleep(5)
registrar(f"o vigia passa o banco para a reserva sozinho ({env('DEN_BANCO_CONTEINER')})", trocou and voltou)
registrar(f"o Den volta a escrever em menos de um minuto ({fora:.0f} s)", fora < 60, fora)
# A conexão do começo do teste era com o primário antigo: a conferência vai ao novo.
primario = psycopg.connect(f"postgresql://den_admin:{VALORES['BANCO_SENHA']}@{env('DEN_BANCO_ENDERECO')}/den", autocommit=True)
achados = primario.execute("SELECT count(*) FROM recursos WHERE id = ANY(%s::uuid[])", (escrita.confirmados,)).fetchone()[0]
registrar(f"nenhuma escrita confirmada se perdeu ({achados} de {len(escrita.confirmados)})", achados == len(escrita.confirmados) and achados > 0)
registrar("o nó que caiu volta como reserva do novo primário", esperar(lambda: any(
    n["papel"] == "reserva" and n["estado"] == "streaming" for n in api(admin, "GET", "/api/instalacao/alta-disponibilidade").json()["banco"]), 180))
trocas = api(admin, "GET", "/api/instalacao/alta-disponibilidade").json()["trocas_de_banco"]
registrar("a troca fica registrada, com o motivo", trocas and trocas[0]["detalhes"]["motivo"] == "o primário caiu" and trocas[0]["detalhes"]["de"] == antes)

print("== banco: troca planejada de volta")
with Trafego(admin, escrever=True) as escrita:
    time.sleep(2)
    r = sh("bash", str(INFRA / "trocar_banco.sh"), segundos=300)
    esperar(lambda: sh("curl", "-sfk", f"{VALORES['DEN_ENDERECO_PUBLICO']}/api/saude").returncode == 0, 60)
    time.sleep(4)
registrar("a troca planejada devolve o banco ao nó do começo, sem perda", r.returncode == 0 and "Perda: nenhuma" in r.stdout
          and env("DEN_BANCO_CONTEINER") == primario_no_comeco, r.stdout[-300:] + r.stderr[-300:])
primario = psycopg.connect(f"postgresql://den_admin:{VALORES['BANCO_SENHA']}@{env('DEN_BANCO_ENDERECO')}/den", autocommit=True)
achados = primario.execute("SELECT count(*) FROM recursos WHERE id = ANY(%s::uuid[])", (escrita.confirmados,)).fetchone()[0]
registrar(f"nenhuma escrita confirmada se perdeu na troca planejada ({achados} de {len(escrita.confirmados)})", achados == len(escrita.confirmados))
esperar(lambda: any(n["papel"] == "reserva" and n["estado"] == "streaming" for n in api(admin, "GET", "/api/instalacao/alta-disponibilidade").json()["banco"]), 180)
registrar("a cadeia da auditoria continua inteira", api(admin, "GET", "/api/auditoria/conferir").json()["inteira"])

fim()
