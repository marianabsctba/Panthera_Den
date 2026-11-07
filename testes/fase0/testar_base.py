"""Fase 0: a base do Den, contra a instalação de verdade.

    sudo bash testes/rodar.sh testes/fase0/testar_base.py

Entra pela console como um navegador, passando pelo provedor de identidade, e confere: isolamento entre
organizações, perfis, segregação de quem pede e quem aprova, entrega ao motor de autorização, vencimento,
desligamento, idempotência e a cadeia de auditoria. Cada rodada cria organizações novas, com apelido próprio.
"""

import html
import os
import re
import secrets
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import psycopg
from psycopg.rows import dict_row

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "trabalhador"))
from den_trabalhador import autorizacao  # noqa: E402

ENV = os.getenv("DEN_ENV", "/opt/panthera-den/.env")
VALORES = dict(linha.strip().split("=", 1) for linha in open(ENV, encoding="utf-8") if "=" in linha and not linha.startswith("#"))
PUBLICO = VALORES["DEN_ENDERECO_PUBLICO"]
ADMIN_DO_PROVEDOR = "http://127.0.0.1:8180/identidade"
RODADA = secrets.token_hex(3)

resultados = []


def registrar(nome, ok, detalhe=""):
    resultados.append(ok)
    print(("  ok   " if ok else "  FALHA ") + nome + ("" if ok else f"  ({detalhe})"), flush=True)


def esperar(condicao, segundos=10):
    fim = time.monotonic() + segundos
    while time.monotonic() < fim:
        if condicao():
            return True
        time.sleep(0.25)
    return condicao()


banco = psycopg.connect(f"postgresql://den_admin:{VALORES['BANCO_SENHA']}@{VALORES['DEN_BANCO_ENDERECO']}/den", autocommit=True, row_factory=dict_row)
motor = autorizacao.Motor.do_env(VALORES)


# ------------------------------------------------------------------ provedor

def token_do_provedor():
    r = httpx.post(f"{ADMIN_DO_PROVEDOR}/realms/master/protocol/openid-connect/token", data={
        "grant_type": "password", "client_id": "admin-cli", "username": "den-instalacao", "password": VALORES["KEYCLOAK_ADMIN_SENHA"]})
    r.raise_for_status()
    return r.json()["access_token"]


ADMIN = {"Authorization": f"Bearer {token_do_provedor()}"}


def conta_no_provedor(email, senha):
    r = httpx.post(f"{ADMIN_DO_PROVEDOR}/admin/realms/den/users", headers=ADMIN, json={
        "username": email, "email": email, "emailVerified": True, "enabled": True, "firstName": "Teste", "lastName": RODADA,
        "credentials": [{"type": "password", "value": senha, "temporary": False}]})
    assert r.status_code == 201, r.text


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


def pessoa(org_id, nome, perfil):
    email = f"{nome.lower()}-{RODADA}@den.test"
    senha = secrets.token_urlsafe(18)
    banco.execute("INSERT INTO identidades (organizacao_id, tipo, nome, email, perfil) VALUES (%s, 'pessoa', %s, %s, %s)", (org_id, nome, email, perfil))
    conta_no_provedor(email, senha)
    nav, r = entrar(email, senha)
    assert r.status_code == 303 and r.headers["location"] == "/", f"entrada de {nome} falhou: {r.status_code} {r.headers.get('location')}"
    return nav


def organizacao(apelido):
    return banco.execute("INSERT INTO organizacoes (apelido, nome) VALUES (%s, %s) RETURNING id", (apelido, apelido.title())).fetchone()["id"]


def api(nav, metodo, rota, **kwargs):
    return nav.request(metodo, PUBLICO + rota, **kwargs)


# ------------------------------------------------------------------ cenário

print(f"== rodada {RODADA}")
org_a = organizacao(f"acme-{RODADA}")
org_b = organizacao(f"beta-{RODADA}")
admin_a = pessoa(org_a, "Ana", "administrador")
membro_a = pessoa(org_a, "Bruno", "membro")
aprovador_a = pessoa(org_a, "Carla", "aprovador")
auditor_a = pessoa(org_a, "Davi", "auditor")
admin_b = pessoa(org_b, "Elisa", "administrador")

print("== entrada")
_, r = entrar(f"ninguem-{RODADA}@den.test", "senha-que-nao-existe-123")
registrar("conta que o provedor não conhece não entra", r.status_code == 200 and "den_sessao" not in r.headers.get("set-cookie", ""), r.status_code)
email_fantasma = f"fantasma-{RODADA}@den.test"
conta_no_provedor(email_fantasma, "Fantasma-1234567")
_, r = entrar(email_fantasma, "Fantasma-1234567")
registrar("conta do provedor fora do catálogo do Den não entra", r.status_code == 303 and "entrada=" in r.headers["location"], r.headers.get("location"))
eu = api(membro_a, "GET", "/api/eu")
registrar("a sessão sabe a organização e o perfil", eu.status_code == 200 and eu.json()["perfil"] == "membro" and eu.json()["organizacao_id"] == str(org_a))
cookie = next((c for c in membro_a.cookies.jar if c.name == "den_sessao"), None)
registrar("o cookie de sessão é HttpOnly e Secure", cookie is not None and cookie.secure and cookie.has_nonstandard_attr("HttpOnly"))
sujeito = banco.execute("SELECT externo_id FROM identidades WHERE email = %s", (f"bruno-{RODADA}@den.test",)).fetchone()["externo_id"]
registrar("a primeira entrada prende a pessoa ao sujeito do provedor", bool(sujeito))

print("== perfis")
r = api(membro_a, "POST", "/api/identidades", json={"tipo": "pessoa", "nome": "X", "email": f"x-{RODADA}@den.test"})
registrar("membro não cria identidade", r.status_code == 403, r.status_code)
r = api(auditor_a, "POST", "/api/pedidos", json={"direito_id": str(uuid.uuid4()), "motivo": "teste"})
registrar("auditoria não pede acesso", r.status_code == 403, r.status_code)
r = api(membro_a, "GET", "/api/auditoria")
registrar("membro não vê a auditoria", r.status_code == 403, r.status_code)
r = api(membro_a, "GET", "/api/organizacoes")
registrar("quem não é da plataforma não vê as organizações", r.status_code == 403, r.status_code)
r = api(membro_a, "POST", "/api/identidades", headers={"Origin": "https://outro.site"}, json={})
registrar("pedido de outro site é recusado", r.status_code == 403, r.status_code)

print("== catálogo")
recurso = api(admin_a, "POST", "/api/recursos", json={"tipo": "banco", "nome": "Banco de vendas"}).json()["id"]
r = api(admin_a, "POST", f"/api/recursos/{recurso}/direitos", json={"nome": "administrador", "privilegiado": True, "exige_aprovacao": False, "horas_maximas": 4})
registrar("privilegiado sem aprovação é recusado", r.status_code == 422, r.status_code)
r = api(admin_a, "POST", f"/api/recursos/{recurso}/direitos", json={"nome": "administrador", "privilegiado": True, "exige_aprovacao": True, "horas_maximas": 24})
registrar("privilegiado com mais de 12 horas é recusado", r.status_code == 422, r.status_code)
privilegiado = api(admin_a, "POST", f"/api/recursos/{recurso}/direitos", json={"nome": "administrador", "privilegiado": True, "exige_aprovacao": True, "horas_maximas": 4}).json()["id"]
leitura = api(admin_a, "POST", f"/api/recursos/{recurso}/direitos", json={"nome": "leitura", "exige_aprovacao": False, "horas_maximas": 8}).json()["id"]

print("== isolamento")
alvo_b = api(admin_b, "POST", "/api/identidades", json={"tipo": "pessoa", "nome": "Fabio", "email": f"fabio-{RODADA}@den.test"}).json()["id"]
nomes_a = [i["nome"] for i in api(admin_a, "GET", "/api/identidades").json()["itens"]]
registrar("uma organização não vê as identidades da outra", "Fabio" not in nomes_a and "Ana" in nomes_a)
r = api(admin_a, "POST", f"/api/identidades/{alvo_b}/estado", json={"estado": "suspensa", "motivo": "tentativa"})
registrar("id de outra organização não é encontrado", r.status_code == 404, r.status_code)
r = api(admin_b, "POST", "/api/pedidos", json={"direito_id": privilegiado, "motivo": "quero o de lá"})
registrar("direito de outra organização não é encontrado", r.status_code == 404, r.status_code)
r = api(admin_b, "GET", "/api/recursos")
registrar("o catálogo de uma organização não aparece na outra", r.status_code == 200 and r.json() == [])

print("== pedido, aprovação e motor de autorização")
eu_membro = api(membro_a, "GET", "/api/eu").json()["identidade_id"]
chave = str(uuid.uuid4())
p1 = api(membro_a, "POST", "/api/pedidos", headers={"Idempotency-Key": chave}, json={"direito_id": privilegiado, "motivo": "manutenção do banco", "horas": 2})
p2 = api(membro_a, "POST", "/api/pedidos", headers={"Idempotency-Key": chave}, json={"direito_id": privilegiado, "motivo": "manutenção do banco", "horas": 2})
registrar("repetir com a mesma chave devolve o mesmo pedido", p1.status_code == 201 and p2.json()["id"] == p1.json()["id"], (p1.status_code, p2.text))
pedido = p1.json()["id"]
r = api(membro_a, "POST", "/api/pedidos", json={"direito_id": privilegiado, "motivo": "de novo", "horas": 2})
registrar("um pedido pendente por acesso", r.status_code == 409, r.status_code)
r = api(membro_a, "POST", "/api/pedidos", json={"direito_id": privilegiado, "motivo": "mais tempo", "horas": 5})
registrar("pedir mais que o prazo máximo é recusado", r.status_code in (409, 422), r.status_code)
r = api(admin_a, "POST", f"/api/pedidos/{pedido}/decidir", json={"aprovar": True})
registrar("administração aprova pedido dos outros", r.status_code == 200, r.text)
registrar("o motor de autorização libera o acesso aprovado", esperar(lambda: motor.pode(eu_membro, privilegiado)))
concessao = banco.execute("SELECT id, expira_em - inicio AS prazo FROM concessoes WHERE pedido_id = %s", (pedido,)).fetchone()
registrar("o acesso tem o prazo pedido", concessao and abs(concessao["prazo"] - timedelta(hours=2)) < timedelta(seconds=5), concessao)
r = api(membro_a, "POST", f"/api/pedidos/{pedido}/decidir", json={"aprovar": True})
registrar("quem pediu não decide", r.status_code == 403, r.status_code)

eu_aprovador = api(aprovador_a, "GET", "/api/eu").json()["identidade_id"]
proprio = api(aprovador_a, "POST", "/api/pedidos", json={"direito_id": privilegiado, "motivo": "para mim", "horas": 1}).json()["id"]
r = api(aprovador_a, "POST", f"/api/pedidos/{proprio}/decidir", json={"aprovar": True})
registrar("ninguém aprova o próprio pedido", r.status_code == 403, r.status_code)
r = api(admin_a, "POST", f"/api/pedidos/{proprio}/decidir", json={"aprovar": False, "motivo": ""})
registrar("negar exige motivo", r.status_code == 422, r.status_code)
r = api(admin_a, "POST", f"/api/pedidos/{proprio}/decidir", json={"aprovar": False, "motivo": "não precisa"})
registrar("negado não chega ao motor", r.status_code == 200 and not esperar(lambda: motor.pode(eu_aprovador, privilegiado), 2))

r = api(membro_a, "POST", "/api/pedidos", json={"direito_id": leitura, "motivo": "relatório mensal"})
registrar("direito sem aprovação é concedido na hora", r.status_code == 201 and r.json()["estado"] == "aprovado", r.text)
registrar("e chega ao motor", esperar(lambda: motor.pode(eu_membro, leitura)))

r = api(admin_a, "POST", f"/api/concessoes/{concessao['id']}/revogar", json={"motivo": "manutenção encerrada"})
registrar("revogar tira o acesso do motor", r.status_code == 200 and esperar(lambda: not motor.pode(eu_membro, privilegiado)), r.text)

print("== vencimento")
banco.execute("UPDATE concessoes SET inicio = now() - interval '2 hours', expira_em = now() - interval '1 second' WHERE identidade_id = %s AND direito_id = %s AND revogada_em IS NULL",
              (eu_membro, leitura))
registrar("o expirador vence o acesso e o motor deixa de liberar", esperar(lambda: not motor.pode(eu_membro, leitura), 20))
vencida = banco.execute("SELECT motivo_da_revogacao FROM concessoes WHERE identidade_id = %s AND direito_id = %s ORDER BY inicio DESC LIMIT 1", (eu_membro, leitura)).fetchone()
registrar("a concessão fica marcada como vencida", vencida["motivo_da_revogacao"] == "venceu o prazo", vencida)
quem, objeto = str(uuid.uuid4()), str(uuid.uuid4())
passado = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
motor.gravar(conceder=[autorizacao.tupla(quem, objeto, passado)])
registrar("o motor recusa sozinho o acesso vencido, mesmo antes da retirada", not motor.pode(quem, objeto))

print("== identidades não humanas")
r = api(admin_a, "POST", "/api/identidades", json={"tipo": "agente", "nome": "Agente sem finalidade", "dono_id": eu_membro, "dias_de_validade": 30})
registrar("agente de IA sem finalidade é recusado", r.status_code == 422, r.status_code)
r = api(admin_a, "POST", "/api/identidades", json={"tipo": "agente", "nome": "Agente eterno", "dono_id": eu_membro, "finalidade": "x", "dias_de_validade": 365})
registrar("agente de IA com mais de 90 dias é recusado", r.status_code == 422, r.status_code)
r = api(admin_a, "POST", "/api/identidades", json={"tipo": "maquina", "nome": "Sem dono"})
registrar("máquina sem responsável é recusada", r.status_code == 422, r.status_code)
agente = api(admin_a, "POST", "/api/identidades", json={"tipo": "agente", "nome": f"Agente de relatórios {RODADA}", "dono_id": eu_membro,
                                                       "externo_id": f"agente-{RODADA}", "finalidade": "Monta o relatório mensal de vendas", "dias_de_validade": 30}).json()["id"]
r = api(membro_a, "POST", "/api/pedidos", json={"direito_id": leitura, "identidade_id": agente, "motivo": "ler as vendas", "horas": 4})
registrar("quem responde pelo agente pede acesso para ele", r.status_code == 201, r.text)
registrar("o agente recebe o acesso no motor", esperar(lambda: motor.pode(agente, leitura)))
r = api(aprovador_a, "POST", "/api/pedidos", json={"direito_id": leitura, "identidade_id": agente, "motivo": "não é meu"})
registrar("quem não responde pelo agente não pede para ele", r.status_code == 403, r.status_code)

print("== desligamento")
membro_id = eu_membro
r = api(admin_a, "POST", f"/api/identidades/{membro_id}/estado", json={"estado": "desligada", "motivo": "saiu da empresa"})
registrar("desligar responde quantos acessos saíram", r.status_code == 200 and r.json()["agentes_suspensos"] == 1, r.text)
registrar("o agente de quem saiu perde o acesso no motor", esperar(lambda: not motor.pode(agente, leitura)))
estado_do_agente = banco.execute("SELECT estado FROM identidades WHERE id = %s", (agente,)).fetchone()["estado"]
registrar("o agente de quem saiu fica suspenso", estado_do_agente == "suspensa", estado_do_agente)
r = api(membro_a, "GET", "/api/eu")
registrar("a sessão de quem foi desligado deixa de valer", r.status_code == 401, r.status_code)
r = api(admin_a, "POST", f"/api/identidades/{membro_id}/estado", json={"estado": "ativa", "motivo": "voltou"})
registrar("desligada não volta", r.status_code == 409, r.status_code)

print("== auditoria")
conferencia = api(auditor_a, "GET", "/api/auditoria/conferir").json()
registrar("a cadeia da organização está inteira", conferencia["inteira"] and conferencia["registros"] > 10, conferencia)
acoes = {l["acao"] for l in api(auditor_a, "GET", "/api/auditoria").json()["itens"]}
registrar("pedido, aprovação, concessão, revogação e vencimento ficam registrados",
          {"pedido.criado", "pedido.aprovado", "acesso.concedido", "acesso.revogado", "acesso.vencido", "identidade.estado"} <= acoes, acoes)
try:
    banco.execute("UPDATE auditoria SET ator = 'outra pessoa' WHERE organizacao_id = %s AND posicao = 1", (org_a,))
    registrar("a trilha recusa alteração", False, "UPDATE passou")
except psycopg.errors.RaiseException:
    registrar("a trilha recusa alteração", True)
try:
    banco.execute("DELETE FROM auditoria WHERE organizacao_id = %s", (org_a,))
    registrar("a trilha recusa apagar", False, "DELETE passou")
except psycopg.errors.RaiseException:
    registrar("a trilha recusa apagar", True)
# Quem tem o banco inteiro desliga a trava: a cadeia ainda denuncia a mudança.
with banco.transaction():
    banco.execute("ALTER TABLE auditoria DISABLE TRIGGER so_acrescenta")
    banco.execute("UPDATE auditoria SET dados = '{\"motivo\": \"nada aconteceu\"}' WHERE organizacao_id = %s AND posicao = 3", (org_a,))
    banco.execute("ALTER TABLE auditoria ENABLE TRIGGER so_acrescenta")
conferencia = api(auditor_a, "GET", "/api/auditoria/conferir").json()
registrar("a cadeia aponta a linha alterada por fora", not conferencia["inteira"] and conferencia["falha"]["posicao"] == 3, conferencia)
conferencia_b = api(admin_b, "GET", "/api/auditoria/conferir").json()
registrar("a cadeia de uma organização não depende da outra", conferencia_b["inteira"], conferencia_b)

print("== entrega")
atrasadas = banco.execute("SELECT count(*) AS n FROM saida WHERE concluida_em IS NULL AND organizacao_id IN (%s, %s)", (org_a, org_b)).fetchone()["n"]
registrar("nada ficou para entregar", esperar(lambda: banco.execute("SELECT count(*) AS n FROM saida WHERE concluida_em IS NULL AND organizacao_id IN (%s, %s)", (org_a, org_b)).fetchone()["n"] == 0), atrasadas)

print(f"\n{sum(resultados)} de {len(resultados)} conferências passaram")
sys.exit(0 if all(resultados) else 1)
