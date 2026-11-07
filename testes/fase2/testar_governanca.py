"""Fase 2: governança, contra a instalação de verdade.

    sudo bash testes/rodar.sh testes/fase2/testar_governanca.py

Confere papéis (manuais e automáticos por área), entrada e mudança de área, segregação de funções (preventiva e
os conflitos que já existiam) e revisões de acesso, com revisor, decisão, encerramento e prazo.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apoio import RODADA, api, banco, esperar, fim, motor, organizacao, pessoa, registrar  # noqa: E402


def entregue(org):
    return esperar(lambda: banco.execute("SELECT count(*) AS n FROM saida WHERE organizacao_id = %s AND concluida_em IS NULL",
                                         (org,)).fetchone()["n"] == 0, 20)


def direitos_de(identidade):
    return {r["nome"] for r in banco.execute("""SELECT d.nome FROM concessoes c JOIN direitos d ON d.id = c.direito_id
                                                  WHERE c.identidade_id = %s AND c.revogada_em IS NULL""", (identidade,))}


print(f"== rodada {RODADA}")
org = organizacao(f"iga-{RODADA}")
admin = pessoa(org, "Olga", "administrador")
gestora = pessoa(org, "Paula", "aprovador")
auditor = pessoa(org, "Quim", "auditor")
membro = pessoa(org, "Rafa", "membro")
id_gestora = api(gestora, "GET", "/api/eu").json()["identidade_id"]

erp = api(admin, "POST", "/api/recursos", json={"tipo": "aplicacao", "nome": "ERP"}).json()["id"]
d = {}
for nome, aprovacao in [("lançar nota", False), ("criar fornecedor", False), ("aprovar pagamento", False), ("pedir compra", False)]:
    d[nome] = api(admin, "POST", f"/api/recursos/{erp}/direitos", json={"nome": nome, "exige_aprovacao": aprovacao}).json()["id"]
d["admin do ERP"] = api(admin, "POST", f"/api/recursos/{erp}/direitos", json={"nome": "admin do ERP", "privilegiado": True,
                                                                            "exige_aprovacao": True, "horas_maximas": 2}).json()["id"]

print("== papéis")
financeiro = api(admin, "POST", "/api/papeis", json={"nome": "Financeiro", "area_automatica": "Financeiro"}).json()["id"]
compras = api(admin, "POST", "/api/papeis", json={"nome": "Compras", "area_automatica": "Compras"}).json()["id"]
auditoria_ = api(admin, "POST", "/api/papeis", json={"nome": "Leitura de auditoria"}).json()["id"]
for papel, direito in [(financeiro, "lançar nota"), (financeiro, "criar fornecedor"), (compras, "pedir compra"), (auditoria_, "lançar nota")]:
    api(admin, "POST", f"/api/papeis/{papel}/direitos", json={"direito_id": d[direito]})
r = api(admin, "POST", f"/api/papeis/{financeiro}/direitos", json={"direito_id": d["admin do ERP"]})
registrar("acesso privilegiado não entra em papel", r.status_code == 422, r.status_code)
r = api(membro, "POST", "/api/papeis", json={"nome": "Meu papel"})
registrar("membro não cria papel", r.status_code == 403, r.status_code)

print("== entrada e mudança de área")
r = api(admin, "POST", "/api/identidades", json={"tipo": "pessoa", "nome": "Bia Financeiro", "email": f"bia-{RODADA}@den.test",
                                                 "departamento": "Financeiro", "cargo": "Analista", "gestor_id": id_gestora})
bia = r.json()["id"]
registrar("quem entra no Financeiro já recebe o papel da área", direitos_de(bia) == {"lançar nota", "criar fornecedor"}, direitos_de(bia))
entregue(org)
registrar("e os acessos chegam ao motor", motor.pode(bia, d["criar fornecedor"]))

r = api(admin, "POST", f"/api/identidades/{bia}/mover", json={"departamento": "Compras", "cargo": "Compradora", "gestor_id": id_gestora})
registrar("mudar de área troca os papéis automáticos", r.status_code == 200 and [p["nome"] for p in r.json()["papeis"]] == ["Compras"], r.text)
registrar("os acessos da área antiga saem e os da nova entram", direitos_de(bia) == {"pedir compra"}, direitos_de(bia))
entregue(org)
registrar("o motor deixa de liberar o que era da área antiga", not motor.pode(bia, d["criar fornecedor"]) and motor.pode(bia, d["pedir compra"]))

atribuicao = api(admin, "POST", f"/api/papeis/{auditoria_}/atribuir", json={"identidade_id": bia}).json()["id"]
registrar("papel manual soma ao da área", direitos_de(bia) == {"pedir compra", "lançar nota"}, direitos_de(bia))
area = banco.execute("SELECT id FROM atribuicoes WHERE identidade_id = %s AND origem = 'area' AND removida_em IS NULL", (bia,)).fetchone()["id"]
r = api(admin, "POST", f"/api/atribuicoes/{area}/remover", json={"motivo": "tentativa"})
registrar("o papel da área não sai na mão: sai quando a pessoa muda de área", r.status_code == 422, r.status_code)
r = api(admin, "POST", f"/api/atribuicoes/{atribuicao}/remover", json={"motivo": "não precisa mais"})
registrar("tirar o papel manual tira só os acessos dele", r.status_code == 200 and direitos_de(bia) == {"pedir compra"}, direitos_de(bia))

print("== segregação de funções")
# Antes da regra: alguém fica com os dois direitos, por pedidos.
eu_membro = api(membro, "GET", "/api/eu").json()["identidade_id"]
api(membro, "POST", "/api/pedidos", json={"direito_id": d["criar fornecedor"], "motivo": "cadastro"})
api(membro, "POST", "/api/pedidos", json={"direito_id": d["aprovar pagamento"], "motivo": "pagamentos"})
r = api(admin, "POST", "/api/segregacao", json={"nome": "Quem cria fornecedor não aprova pagamento", "direito_a": d["criar fornecedor"],
                                                 "direito_b": d["aprovar pagamento"]})
registrar("a regra de segregação é criada", r.status_code == 201, r.text)
violacoes = api(auditor, "GET", "/api/segregacao/violacoes").json()
registrar("o conflito que já existia aparece para resolver", any(v["identidade_id"] == eu_membro for v in violacoes), violacoes)
api(admin, "POST", f"/api/identidades/{bia}/mover", json={"departamento": "Financeiro", "gestor_id": id_gestora})
r = api(admin, "POST", "/api/pedidos", json={"direito_id": d["aprovar pagamento"], "identidade_id": bia, "motivo": "cobrir férias"})
registrar("pedir o direito que entra em conflito é barrado", r.status_code == 409 and "Segregação" in r.json()["detail"], r.text)
api(admin, "POST", f"/api/identidades/{bia}/mover", json={"departamento": "Compras", "gestor_id": id_gestora})

print("== revisões de acesso")
r = api(membro, "POST", "/api/campanhas", json={"nome": "não pode"})
registrar("membro não abre campanha", r.status_code == 403, r.status_code)
campanha = api(admin, "POST", "/api/campanhas", json={"nome": f"Revisão trimestral {RODADA}", "escopo": "todos", "dias": 14,
                                                      "sem_resposta": "revogar"}).json()
registrar("a campanha nasce com um item por acesso vigente", campanha["itens"] >= 3, campanha)
minhas = api(gestora, "GET", "/api/revisoes/minhas").json()
da_bia = [m for m in minhas if m["identidade"] == "Bia Financeiro"]
registrar("quem revisa o acesso da pessoa é o gestor dela", len(da_bia) >= 1 and all(m["direito"] == "pedir compra" for m in da_bia), minhas)
itens = api(admin, "GET", f"/api/campanhas/{campanha['id']}").json()
de_olga = [i for i in itens if i["identidade"] == "Olga"]
registrar("ninguém revisa o próprio acesso", all(i["revisor"] != "Olga" for i in de_olga), de_olga)
r = api(gestora, "POST", f"/api/revisoes/{da_bia[0]['id']}/decidir", json={"decisao": "revogar", "comentario": ""})
registrar("revogar na revisão exige o motivo", r.status_code == 422, r.status_code)
r = api(gestora, "POST", f"/api/revisoes/{da_bia[0]['id']}/decidir", json={"decisao": "revogar", "comentario": "não usa mais"})
registrar("o gestor revoga e o acesso sai", r.status_code == 200 and "pedir compra" not in direitos_de(bia), r.text)
entregue(org)
registrar("e sai do motor", not motor.pode(bia, d["pedir compra"]))
alheio_id = banco.execute("SELECT id FROM revisoes WHERE campanha_id = %s AND decisao IS NULL AND revisor_id IS DISTINCT FROM %s LIMIT 1",
                          (campanha["id"], eu_membro)).fetchone()
r = api(membro, "POST", f"/api/revisoes/{alheio_id['id']}/decidir", json={"decisao": "manter"})
registrar("quem não é o revisor não decide", r.status_code == 403, r.status_code)
registrar("quem audita acompanha as campanhas", api(auditor, "GET", "/api/campanhas").status_code == 200)
registrar("membro não vê as campanhas", api(membro, "GET", "/api/campanhas").status_code == 403)
pendentes = sum(1 for i in api(admin, "GET", f"/api/campanhas/{campanha['id']}").json() if i["decisao"] is None)
r = api(admin, "POST", f"/api/campanhas/{campanha['id']}/encerrar")
registrar("encerrar aplica a regra a quem não respondeu", r.status_code == 200 and r.json()["sem_resposta"] == pendentes, r.text)
registrar("e quem não respondeu perde o acesso", not direitos_de(eu_membro) and esperar(lambda: not motor.pode(eu_membro, d["aprovar pagamento"]), 20),
          direitos_de(eu_membro))

# Campanha que manteria tudo, vencida: o expirador encerra sozinho.
api(admin, "POST", f"/api/papeis/{auditoria_}/atribuir", json={"identidade_id": bia})
segunda = api(admin, "POST", "/api/campanhas", json={"nome": f"Revisão que vence {RODADA}", "escopo": "recurso", "recurso_id": erp,
                                                     "dias": 1, "sem_resposta": "manter"}).json()
banco.execute("UPDATE campanhas SET prazo = now() - interval '1 second' WHERE id = %s", (segunda["id"],))
registrar("no prazo, a campanha se encerra sozinha", esperar(lambda: banco.execute("SELECT estado FROM campanhas WHERE id = %s",
                                                                                    (segunda["id"],)).fetchone()["estado"] == "encerrada", 20))
registrar("e, com a regra de manter, ninguém perde acesso", "lançar nota" in direitos_de(bia), direitos_de(bia))

print("== auditoria")
acoes = {l["acao"] for l in api(auditor, "GET", "/api/auditoria").json()["itens"]}
registrar("papéis, áreas, segregação e revisões ficam registrados",
          {"papel.criado", "papel.atribuido", "papel.removido", "identidade.movida", "segregacao.criada", "campanha.aberta",
           "revisao.revogar", "campanha.encerrada"} <= acoes, acoes)
registrar("a cadeia continua inteira", api(auditor, "GET", "/api/auditoria/conferir").json()["inteira"])
registrar("nada ficou para entregar", entregue(org))

fim()
