"""Fase 1: integrações (SIEM, webhook, Jira, ServiceNow), contra a instalação de verdade.

    sudo bash infra/laboratorio.sh
    sudo bash testes/rodar.sh testes/fase1/testar_integracoes.py

Os sistemas de fora são os de laboratório (infra/laboratorio_externos.py), que imitam o pedaço das APIs que o Den
usa e guardam o que recebem. Confere a trilha chegando ao SIEM na ordem, sem buraco, com a cadeia conferível e só da
organização; a assinatura do webhook; o chamado conferido no Jira e no ServiceNow antes do pedido; o que acontece com
o acesso escrito no chamado; e a integração com o destino fora do ar esperando, sem atrapalhar as outras.
"""

import hashlib
import hmac
import json
import re
import secrets
import sys
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apoio import RODADA, api, banco, esperar, fim, organizacao, pessoa, registrar  # noqa: E402

LABORATORIO = "/opt/panthera-den/laboratorio.txt"
EXTERNOS = "http://127.0.0.1:18080"
token = re.search(r"Token dos sistemas de fora: (\S+)", open(LABORATORIO).read()).group(1)


def recebidos():
    return httpx.get(f"{EXTERNOS}/_recebidos").json()


n = secrets.randbelow(900000) + 100000
aberto, fechado, inexistente = f"OPS-{n}", f"OPS-{n + 1}", f"OPS-{n + 2}"
mudanca_aberta, mudanca_fechada = f"CHG{n}", f"CHG{n + 1}"
httpx.post(f"{EXTERNOS}/_chamados", json={"jira": {aberto: ["Em andamento", "indeterminate"], fechado: ["Concluído", "done"]},
                                          "servicenow": {mudanca_aberta: "Implement", mudanca_fechada: "Closed"}}).raise_for_status()

print(f"== rodada {RODADA}")
org = organizacao(f"int-{RODADA}")
admin = pessoa(org, "Edu", "administrador")
aprovador = pessoa(org, "Ivo", "aprovador")
membro = pessoa(org, "Gil", "membro")

print("== cadastro")
r = api(membro, "POST", "/api/integracoes", json={"tipo": "webhook", "nome": "x", "config": {"endereco": "https://exemplo.com"}})
registrar("membro não mexe em integração", r.status_code == 403, r.status_code)
r = api(admin, "POST", "/api/integracoes", json={"tipo": "siem_http", "nome": "x", "config": {"endereco": "http://exemplo.com/coletor"}})
registrar("endereço sem HTTPS é recusado", r.status_code == 422, r.text)
r = api(admin, "POST", "/api/integracoes", json={"tipo": "siem_http", "nome": "x", "config": {"endereco": f"{EXTERNOS}/services/collector/event", "formato": "splunk_hec"}})
registrar("o coletor do Splunk precisa de token", r.status_code == 422, r.text)
criadas = {
    "syslog": api(admin, "POST", "/api/integracoes", json={"tipo": "siem_syslog", "nome": "SIEM syslog", "config": {"host": "127.0.0.1", "porta": 11514, "tls": False},
                                                          "desde_o_comeco": True}),
    "json": api(admin, "POST", "/api/integracoes", json={"tipo": "siem_http", "nome": "SIEM JSON", "config": {"endereco": f"{EXTERNOS}/coletor", "formato": "json"},
                                                        "segredo": token, "desde_o_comeco": True}),
    "hec": api(admin, "POST", "/api/integracoes", json={"tipo": "siem_http", "nome": "Splunk", "segredo": token,
                                                       "config": {"endereco": f"{EXTERNOS}/services/collector/event", "formato": "splunk_hec"}}),
    "webhook": api(admin, "POST", "/api/integracoes", json={"tipo": "webhook", "nome": "Alertas", "config": {"endereco": f"{EXTERNOS}/webhook"}}),
    "jira": api(admin, "POST", "/api/integracoes", json={"tipo": "jira", "nome": "Jira", "config": {"endereco": EXTERNOS, "usuario": "den"}, "segredo": token}),
    "fora": api(admin, "POST", "/api/integracoes", json={"tipo": "siem_http", "nome": "Fora do ar", "config": {"endereco": f"{EXTERNOS}/nao-existe"}}),
}
registrar("syslog, JSON, Splunk, webhook, Jira e um destino fora do ar cadastrados", all(r.status_code == 201 for r in criadas.values()),
          {k: r.status_code for k, r in criadas.items()})
segredo_do_webhook = criadas["webhook"].json()["segredo"]
registrar("o segredo do webhook é gerado pelo Den e aparece uma vez", segredo_do_webhook.startswith("den_whk_")
          and "segredo" not in json.dumps(api(admin, "GET", "/api/integracoes").json()["integracoes"]).replace('"segredo"', ""))
r = api(admin, "POST", "/api/integracoes", json={"tipo": "servicenow", "nome": "ServiceNow", "config": {"endereco": EXTERNOS, "usuario": "den"}, "segredo": token})
registrar("um ITSM ligado por organização", r.status_code == 409, r.text)
r = api(admin, "POST", "/api/integracoes/testar-chamado", json={"chamado": aberto})
registrar("testar um chamado mostra que a conexão com o Jira funciona", r.status_code == 200 and r.json()["aberto"], r.text)

print("== chamado no pedido")
r = api(admin, "PUT", "/api/integracoes/politica", json={"chamado_obrigatorio": "privilegiado"})
registrar("a organização passa a exigir chamado no acesso privilegiado", r.status_code == 200, r.text)
recurso = api(admin, "POST", "/api/recursos", json={"tipo": "aplicacao", "nome": f"erp-{RODADA}"}).json()["id"]
admin_erp = api(admin, "POST", f"/api/recursos/{recurso}/direitos", json={"nome": "administrador", "privilegiado": True, "exige_aprovacao": True,
                                                                          "horas_maximas": 4}).json()["id"]
leitura = api(admin, "POST", f"/api/recursos/{recurso}/direitos", json={"nome": "leitura", "exige_aprovacao": True, "horas_maximas": 8}).json()["id"]
r = api(membro, "POST", "/api/pedidos", json={"direito_id": admin_erp, "motivo": "fechamento do mês", "horas": 2})
registrar("privilegiado sem chamado não passa", r.status_code == 422 and "chamado" in r.text, r.text)
r = api(membro, "POST", "/api/pedidos", json={"direito_id": admin_erp, "motivo": "fechamento do mês", "horas": 2, "chamado": inexistente})
registrar("chamado que não existe no Jira não passa", r.status_code == 422 and "não existe" in r.text, r.text)
r = api(membro, "POST", "/api/pedidos", json={"direito_id": admin_erp, "motivo": "fechamento do mês", "horas": 2, "chamado": fechado})
registrar("chamado fechado não passa", r.status_code == 422 and "Concluído" in r.text, r.text)
r = api(membro, "POST", "/api/pedidos", json={"direito_id": admin_erp, "motivo": "fechamento do mês", "horas": 2, "chamado": aberto})
registrar("com o chamado aberto, o pedido entra", r.status_code == 201, r.text)
pedido = r.json()["id"]
conferido = banco.execute("SELECT chamado, chamado_conferido FROM pedidos WHERE id = %s", (pedido,)).fetchone()
registrar("o pedido guarda o chamado e o que o Jira disse dele", conferido["chamado"] == aberto and conferido["chamado_conferido"]["situacao"] == "Em andamento",
          conferido)
r = api(membro, "POST", "/api/pedidos", json={"direito_id": leitura, "motivo": "consulta", "horas": 2})
registrar("acesso comum não precisa de chamado", r.status_code == 201, r.text)

api(aprovador, "POST", f"/api/pedidos/{pedido}/decidir", json={"aprovar": True, "motivo": "ok, conferido com o financeiro"})
concessao = banco.execute("SELECT id FROM concessoes WHERE pedido_id = %s", (pedido,)).fetchone()["id"]
api(admin, "POST", f"/api/concessoes/{concessao}/revogar", json={"motivo": "fechamento concluído"})


def no_jira():
    return [c for c in recebidos()["jira"] if c["chave"] == aberto]


def textos(comentarios):
    return [c["corpo"]["body"]["content"][0]["content"][0]["text"] for c in comentarios]


esperar(lambda: len(no_jira()) >= 4, 30)
escritos = textos(no_jira())
registrar("o chamado recebe o pedido, a aprovação, a concessão e a revogação, na ordem",
          [t.split(" por ")[0] for t in escritos] == ["Pedido de acesso aberto no Panthera Den", "Pedido de acesso aprovado", "Acesso concedido", "Acesso revogado"],
          [t.split(" por ")[0] for t in escritos])
registrar("com quem fez e o motivo", "Ivo" in escritos[1] and "conferido com o financeiro" in escritos[1] and "fechamento concluído" in escritos[3], escritos[1:2])

print("== SIEM")
ultima = banco.execute("SELECT max(posicao) AS p FROM auditoria WHERE organizacao_id = %s", (org,)).fetchone()["p"]
esperar(lambda: any(e["organizacao"] == str(org) and e["posicao"] >= ultima for e in recebidos()["coletor"]), 30)
coletor = [e for e in recebidos()["coletor"] if e["organizacao"] == str(org)]
posicoes = [e["posicao"] for e in coletor]
registrar("o SIEM recebe a trilha inteira desde o começo, na ordem, sem buraco", posicoes == list(range(1, len(posicoes) + 1)) and posicoes[-1] >= ultima,
          posicoes[:5])
registrar("e confere a cadeia: cada evento traz o resumo do anterior",
          all(coletor[i]["hash_anterior"] == coletor[i - 1]["hash"] for i in range(1, len(coletor))))
com_integracao = {str(o["organizacao_id"]) for o in banco.execute("SELECT DISTINCT organizacao_id FROM integracoes").fetchall()}
registrar("cada organização só manda a própria trilha: nada de quem não tem integração chega ao SIEM",
          all(e["organizacao"] in com_integracao for e in recebidos()["coletor"]))
syslog = [m for m in recebidos()["syslog"] if str(org) in m]
registrar("o syslog recebe em CEF, que o SIEM lê sem configurar nada",
          any("CEF:0|Panthera|Den|1.0|pedido.criado|" in m and m.startswith("<110>1 ") for m in syslog), syslog[:1])
esperar(lambda: any(i["event"]["acao"] == "acesso.revogado" and i["event"]["organizacao"] == str(org) for i in recebidos()["hec"]), 30)
hec = [i for i in recebidos()["hec"] if i["event"]["organizacao"] == str(org)]
registrar("o Splunk recebe no formato do coletor dele, só a partir de quando foi ligado",
          hec and hec[0]["sourcetype"] == "panthera:den:auditoria" and hec[0]["event"]["posicao"] > 1, hec[:1])
entregas = [w for w in recebidos()["webhook"] if str(org) in w["corpo"]]
esperado = lambda w: "sha256=" + hmac.new(segredo_do_webhook.encode(), w["corpo"].encode(), hashlib.sha256).hexdigest()  # noqa: E731
registrar("o webhook chega assinado, e a assinatura confere com o segredo", entregas and all(w["assinatura"] == esperado(w) for w in entregas), len(entregas))

fora = next(i for i in api(admin, "GET", "/api/integracoes").json()["integracoes"] if i["nome"] == "Fora do ar")
registrar("o destino fora do ar fica com o erro e a fila à mostra, sem atrapalhar as outras", fora["ultimo_erro"] and fora["atraso"] > 0 and fora["falhas"] >= 1,
          fora)

print("== ServiceNow")
jira = next(i for i in api(admin, "GET", "/api/integracoes").json()["integracoes"] if i["tipo"] == "jira")
api(admin, "POST", f"/api/integracoes/{jira['id']}/ligar", json={"ativa": False})
r = api(membro, "POST", "/api/pedidos", json={"direito_id": admin_erp, "motivo": "ajuste", "horas": 1, "chamado": aberto})
registrar("exigindo chamado e com o ITSM desligado, o pedido não passa sem conferir", r.status_code == 503, r.text)
r = api(admin, "POST", "/api/integracoes", json={"tipo": "servicenow", "nome": "ServiceNow", "config": {"endereco": EXTERNOS, "usuario": "den"}, "segredo": token})
registrar("desligado o Jira, o ServiceNow entra no lugar", r.status_code == 201, r.text)
r = api(membro, "POST", "/api/pedidos", json={"direito_id": admin_erp, "motivo": "ajuste", "horas": 1, "chamado": mudanca_fechada})
registrar("mudança fechada no ServiceNow não passa", r.status_code == 422, r.text)
r = api(membro, "POST", "/api/pedidos", json={"direito_id": admin_erp, "motivo": "ajuste", "horas": 1, "chamado": mudanca_aberta})
registrar("mudança em implementação passa", r.status_code == 201, r.text)
api(aprovador, "POST", f"/api/pedidos/{r.json()['id']}/decidir", json={"aprovar": True, "motivo": "janela de mudança"})
notas = lambda: [x for x in recebidos()["servicenow"] if x["sys_id"] == f"sys{mudanca_aberta.lower()}"]  # noqa: E731
registrar("a mudança recebe as notas de trabalho do que aconteceu", esperar(lambda: len(notas()) >= 3, 30)
          and "Acesso concedido" in notas()[-1]["corpo"]["work_notes"], [n["corpo"]["work_notes"][:40] for n in notas()])

acoes = {l["acao"] for l in api(admin, "GET", "/api/auditoria").json()["itens"]}
registrar("integrações e a regra do chamado ficam na auditoria", {"integracao.criada", "integracao.desligada", "politica_de_chamado.mudada"} <= acoes, acoes)
registrar("o token não aparece em nenhum lugar do Den", banco.execute("SELECT count(*) AS n FROM auditoria WHERE dados::text LIKE %s",
                                                                       (f"%{token}%",)).fetchone()["n"] == 0)
registrar("a cadeia continua inteira", api(admin, "GET", "/api/auditoria/conferir").json()["inteira"])

fim()
