"""Fase 1: bancos de dados atrás do bastion (PostgreSQL e MySQL), contra a instalação de verdade.

    sudo bash infra/laboratorio.sh
    sudo bash testes/rodar.sh testes/fase1/testar_bancos.py

Confere o cadastro, a entrada pelo bastion com a senha do cofre (no PostgreSQL com aprovação no navegador, no MySQL
com bilhete), as consultas gravadas e arquivadas, o bilhete que cai com o acesso e a troca da senha depois do uso.
No fim, devolve ao arquivo do laboratório as senhas que ficaram valendo.
"""

import re
import secrets
import sys
import threading
from pathlib import Path

import httpx
import psycopg
import pymysql

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apoio import (RODADA, SENHAS, VALORES, aprovar_quando_pedir, api, banco, entrar_no_bastion, esperar, fim, organizacao,  # noqa: E402
                   pessoa, registrar)

COFRE = VALORES["DEN_COFRE_ENDERECO"] + "/v1"
RAIZ = {"X-Vault-Token": VALORES["DEN_COFRE_RAIZ"]}
LABORATORIO = "/opt/panthera-den/laboratorio.txt"
BANCOS = {
    "postgres": {"porta": 5462, "bastion": 55432, "rotulo": "PostgreSQL"},
    "mysql": {"porta": 3316, "bastion": 33306, "rotulo": "MySQL"},
}


def no_cofre(org, recurso):
    return httpx.get(f"{COFRE}/den/data/{org}/{recurso}", headers=RAIZ).json()["data"]["data"]


def abre(protocolo, senha):
    """Entra direto no banco de laboratório, sem o bastion."""
    try:
        if protocolo == "postgres":
            psycopg.connect(host="127.0.0.1", port=5462, user="den_dba", password=senha, dbname="loja", connect_timeout=10).close()
        else:
            pymysql.connect(host="127.0.0.1", port=3316, user="den_dba", password=senha, database="loja", connect_timeout=10).close()
        return True
    except (psycopg.OperationalError, pymysql.err.OperationalError):
        return False


def pelo_bastion_mysql(usuario, consulta):
    con = pymysql.connect(host="127.0.0.1", port=33306, user=usuario, password="", database="loja", connect_timeout=20,
                          ssl={"check_hostname": False, "verify_mode": 0})
    try:
        with con.cursor() as cursor:
            cursor.execute(consulta)
            return cursor.fetchone()
    finally:
        con.close()


def ultima(recurso):
    return banco.execute("SELECT estado, motivo, erro FROM rotacoes WHERE recurso_id = %s ORDER BY pedida_em DESC LIMIT 1", (recurso,)).fetchone()


texto = open(LABORATORIO).read()
senhas = {p: re.search(rf"Senha do {d['rotulo']}: (\S+)", texto).group(1) for p, d in BANCOS.items()}
print(f"== rodada {RODADA}")
org = organizacao(f"bancos-{RODADA}")
admin = pessoa(org, "Vera", "administrador")
aprovador = pessoa(org, "Ciro", "aprovador")
membro = pessoa(org, "Davi", "membro")
eu = api(admin, "GET", "/api/eu").json()
recursos = {}

try:
    print("== cadastro")
    r = api(admin, "POST", "/api/recursos", json={"tipo": "banco", "nome": f"pg-chave-{RODADA}", "alvo_host": "127.0.0.1", "alvo_porta": 5462,
                                                  "alvo_usuario": "den_dba", "alvo_protocolo": "postgres", "alvo_autenticacao": "chave"})
    registrar("banco não entra por chave", r.status_code == 422, r.text)
    r = api(admin, "POST", "/api/recursos", json={"tipo": "servidor", "nome": f"srv-pg-{RODADA}", "alvo_host": "127.0.0.1", "alvo_porta": 5462,
                                                  "alvo_usuario": "den_dba", "alvo_protocolo": "postgres"})
    registrar("servidor não é PostgreSQL", r.status_code == 422, r.text)
    r = api(admin, "POST", "/api/recursos", json={"tipo": "banco", "nome": f"sem-protocolo-{RODADA}", "alvo_host": "127.0.0.1", "alvo_porta": 5462,
                                                  "alvo_usuario": "den_dba", "alvo_autenticacao": "senha"})
    registrar("banco precisa dizer se é PostgreSQL ou MySQL", r.status_code == 422, r.text)
    for protocolo, dados in BANCOS.items():
        r = api(admin, "POST", "/api/recursos", json={"tipo": "banco", "nome": f"loja-{protocolo}-{RODADA}", "alvo_host": "127.0.0.1",
                                                      "alvo_porta": dados["porta"], "alvo_usuario": "den_dba", "alvo_protocolo": protocolo,
                                                      "alvo_banco": "loja", "alvo_autenticacao": "senha", "rotacao_dias": 30,
                                                      # O MySQL do laboratório usa certificado próprio.
                                                      "alvo_conferir_certificado": False})
        registrar(f"{dados['rotulo']} entra no catálogo atrás do bastion", r.status_code == 201, r.text)
        recursos[protocolo] = r.json()["id"]
        api(admin, "PUT", f"/api/recursos/{recursos[protocolo]}/credencial", json={"senha": senhas[protocolo]})
    lista = {x["id"]: x for x in api(admin, "GET", "/api/recursos").json()}
    registrar("o catálogo mostra o protocolo e o banco", lista[recursos["mysql"]]["alvo_protocolo"] == "mysql" and lista[recursos["postgres"]]["alvo_banco"] == "loja")

    print("== acesso")
    concessoes = {}
    for protocolo, recurso in recursos.items():
        direito = api(admin, "POST", f"/api/recursos/{recurso}/direitos", json={"nome": "dba", "privilegiado": True, "exige_aprovacao": True,
                                                                                "horas_maximas": 1}).json()["id"]
        pedido = api(admin, "POST", "/api/pedidos", json={"direito_id": direito, "motivo": "ajuste de índice", "horas": 1}).json()["id"]
        api(aprovador, "POST", f"/api/pedidos/{pedido}/decidir", json={"aprovar": True, "motivo": "ok"})
        concessoes[protocolo] = banco.execute("SELECT id FROM concessoes WHERE pedido_id = %s", (pedido,)).fetchone()["id"]
    esperar(lambda: banco.execute("SELECT count(*) AS n FROM saida WHERE organizacao_id = %s AND concluida_em IS NULL", (org,)).fetchone()["n"] == 0, 30)
    meus = api(admin, "GET", "/api/meus-servidores").json()
    registrar("Meus servidores lista os dois bancos com o protocolo", {s["protocolo"] for s in meus["servidores"]} == {"postgres", "mysql"}, meus)

    marca = secrets.token_hex(4)
    nav = entrar_no_bastion(eu["email"], SENHAS[eu["email"]])
    parar, aprovado = threading.Event(), threading.Event()
    threading.Thread(target=aprovar_quando_pedir, args=(nav, parar, aprovado), daemon=True).start()
    try:
        with psycopg.connect(host="127.0.0.1", port=55432, user=f"{eu['email']}#den-{recursos['postgres']}", password="", dbname="loja",
                             sslmode="require", connect_timeout=40) as con:
            resposta = con.execute(f"SELECT current_user, 'pg-{marca}'").fetchone()
        registrar("PostgreSQL pelo bastion, aprovado no navegador, com a senha do cofre", resposta == ("den_dba", f"pg-{marca}"), resposta)
    finally:
        parar.set()

    r = api(membro, "POST", f"/api/meus-servidores/{recursos['mysql']}/bilhete")
    registrar("quem não tem o acesso não ganha bilhete", r.status_code == 404, r.status_code)
    bilhete = api(admin, "POST", f"/api/meus-servidores/{recursos['mysql']}/bilhete").json()
    registrar("o bilhete sai com prazo curto e poucos usos", bilhete["usuario"].startswith("ticket-") and bilhete["usos"] == 5, bilhete)
    resposta = pelo_bastion_mysql(bilhete["usuario"], f"SELECT current_user(), 'my-{marca}'")
    registrar("MySQL pelo bastion, com bilhete e a senha do cofre", resposta == ("den_dba@%", f"my-{marca}"), resposta)
    guardado = api(admin, "POST", f"/api/meus-servidores/{recursos['mysql']}/bilhete").json()["usuario"]
    registrar("o bilhete não fica em lugar nenhum do Den", banco.execute(
        "SELECT count(*) AS n FROM auditoria WHERE dados::text LIKE %s", (f"%{guardado[7:]}%",)).fetchone()["n"] == 0)

    print("== gravação")
    def arquivada(protocolo):
        return banco.execute("""SELECT g.sessao_id, g.formato FROM gravacoes g WHERE g.recurso_id = %s ORDER BY g.inicio DESC LIMIT 1""",
                             (recursos[protocolo],)).fetchone()
    registrar("as sessões de banco são arquivadas no Den", esperar(lambda: arquivada("postgres") and arquivada("mysql"), 60))
    for protocolo, prefixo in (("postgres", "pg"), ("mysql", "my")):
        g = arquivada(protocolo)
        r = api(admin, "GET", f"/api/sessoes/{g['sessao_id']}/gravacao")
        consultas = [l for l in r.text.splitlines() if l]
        registrar(f"a gravação do {BANCOS[protocolo]['rotulo']} é a lista das consultas, com a de agora",
                  g["formato"] == "consultas-v1" and "ndjson" in r.headers.get("content-type", "") and any(f"{prefixo}-{marca}" in l for l in consultas),
                  consultas[-3:])
    sessoes = api(admin, "GET", "/api/sessoes").json()
    registrar("a tela de sessões mostra os bancos", {"PostgreSQL", "MySQL"} <= {s["protocolo"] for s in sessoes}, [s["protocolo"] for s in sessoes][:5])

    print("== depois do uso")
    antes = {p: no_cofre(org, recursos[p])["senha"] for p in BANCOS}
    for protocolo in BANCOS:
        api(admin, "POST", f"/api/concessoes/{concessoes[protocolo]}/revogar", json={"motivo": "ajuste concluído"})
    esperar(lambda: banco.execute("SELECT count(*) AS n FROM saida WHERE organizacao_id = %s AND concluida_em IS NULL", (org,)).fetchone()["n"] == 0, 30)
    try:
        pelo_bastion_mysql(guardado, "SELECT 1")
        caiu = False
    except pymysql.err.MySQLError:
        caiu = True
    registrar("revogado o acesso, o bilhete que sobrou não abre mais", caiu)
    for protocolo, dados in BANCOS.items():
        recurso = recursos[protocolo]
        trocou = esperar(lambda: (u := ultima(recurso)) is not None and u["motivo"] == "apos_uso" and u["estado"] == "feita", 90)
        registrar(f"fechada a janela, a senha do {dados['rotulo']} é trocada sozinha", trocou, ultima(recurso))
        depois = no_cofre(org, recurso)
        registrar(f"a nova abre o {dados['rotulo']} e a usada não", depois["senha"] != antes[protocolo] and "senha_em_troca" not in depois
                  and abre(protocolo, depois["senha"]) and not abre(protocolo, antes[protocolo]))

    print("== falha")
    quebrado = api(admin, "POST", "/api/recursos", json={"tipo": "banco", "nome": f"pg-errado-{RODADA}", "alvo_host": "127.0.0.1", "alvo_porta": 5462,
                                                          "alvo_usuario": "den_dba", "alvo_protocolo": "postgres", "alvo_autenticacao": "senha", "alvo_conferir_certificado": False}).json()["id"]
    api(admin, "PUT", f"/api/recursos/{quebrado}/credencial", json={"senha": "nao-e-esta-1A"})
    api(admin, "POST", f"/api/recursos/{quebrado}/trocar-senha")
    falhou = esperar(lambda: (u := ultima(quebrado)) is not None and u["erro"] is not None, 60)
    registrar("senha errada no cofre: a troca falha com o motivo claro", falhou and "não abre" in ultima(quebrado)["erro"], ultima(quebrado))
    registrar("e o banco de verdade não foi mexido", abre("postgres", no_cofre(org, recursos["postgres"])["senha"]))
    banco.execute("UPDATE rotacoes SET estado = 'falhou' WHERE recurso_id = %s AND estado = 'pendente'", (quebrado,))
    acoes = {l["acao"] for l in api(admin, "GET", "/api/auditoria").json()["itens"]}
    registrar("bilhete, gravação e troca ficam na auditoria", {"bastion.bilhete", "gravacao.arquivada", "gravacao.assistida", "credencial.trocada"} <= acoes, acoes)
    registrar("a cadeia continua inteira", api(admin, "GET", "/api/auditoria/conferir").json()["inteira"])
finally:
    # O laboratório fica com as senhas que valem agora, e os bancos deste teste saem da rotação.
    novo = texto
    for protocolo, recurso in recursos.items():
        # Sai da rotação e a fila se esvazia antes de ler a senha: troca atrasada não muda o banco depois. Cancelar
        # espera a troca em andamento acabar.
        banco.execute("UPDATE recursos SET rotacao_dias = NULL, rotacionar_apos_uso = false WHERE id = %s", (recurso,))
        banco.execute("UPDATE rotacoes SET estado = 'falhou', erro = 'teste encerrado' WHERE recurso_id = %s AND estado = 'pendente'", (recurso,))
        try:
            vale = no_cofre(org, recurso)["senha"]
        except Exception:
            continue
        if abre(protocolo, vale):
            novo = novo.replace(senhas[protocolo], vale)
    open(LABORATORIO, "w").write(novo)

fim()
