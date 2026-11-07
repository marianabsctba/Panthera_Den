"""Demonstração de governança na organização da instalação: papéis por área, segregação de funções e uma revisão aberta.

    sudo /opt/panthera-den/venv-testes/bin/python testes/semear_governanca.py [apelido da organização]

Quem administra a plataforma vira gestora das pessoas de demonstração, então os acessos delas aparecem em
Revisões de acesso > Para eu revisar. Para a máquina de demonstração, não para produção.
"""

import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from apoio import api, banco, pessoa  # noqa: E402

apelido = sys.argv[1] if len(sys.argv) > 1 else banco.execute(
    "SELECT o.apelido FROM organizacoes o JOIN identidades i ON i.organizacao_id = o.id WHERE i.plataforma ORDER BY o.criada_em LIMIT 1").fetchone()["apelido"]
org = banco.execute("SELECT id FROM organizacoes WHERE apelido = %s", (apelido,)).fetchone()["id"]
gestora = banco.execute("SELECT id FROM identidades WHERE organizacao_id = %s AND plataforma ORDER BY criada_em LIMIT 1", (org,)).fetchone()["id"]
marca = secrets.token_hex(3)
admin = pessoa(org, "Governança da demonstração", "administrador", f"governanca-{marca}@demo.den.test")

if not banco.execute("SELECT 1 FROM recursos WHERE organizacao_id = %s AND nome = 'ERP'", (org,)).fetchone():
    erp = api(admin, "POST", "/api/recursos", json={"tipo": "aplicacao", "nome": "ERP"}).json()["id"]
    for nome in ["lançar nota", "criar fornecedor", "aprovar pagamento", "pedir compra", "relatórios"]:
        api(admin, "POST", f"/api/recursos/{erp}/direitos", json={"nome": nome, "exige_aprovacao": nome == "aprovar pagamento"})
erp = banco.execute("SELECT id FROM recursos WHERE organizacao_id = %s AND nome = 'ERP'", (org,)).fetchone()["id"]
d = {r["nome"]: str(r["id"]) for r in banco.execute("SELECT id, nome FROM direitos WHERE recurso_id = %s", (erp,))}

papeis = {r["nome"]: r["id"] for r in banco.execute("SELECT id, nome FROM papeis WHERE organizacao_id = %s", (org,))}
for nome, area, direitos in [("Financeiro", "Financeiro", ["lançar nota", "criar fornecedor", "relatórios"]),
                             ("Compras", "Compras", ["pedir compra", "relatórios"])]:
    if nome not in papeis:
        papel = api(admin, "POST", "/api/papeis", json={"nome": nome, "area_automatica": area,
                                                        "descricao": f"Tudo o que quem é de {area} usa no dia a dia."}).json()["id"]
        for direito in direitos:
            api(admin, "POST", f"/api/papeis/{papel}/direitos", json={"direito_id": d[direito]})

# Um conflito que já existia: alguém com os dois direitos antes da regra.
caio = api(admin, "POST", "/api/identidades", json={"tipo": "pessoa", "nome": f"Caio Tesouraria {marca}", "email": f"caio-{marca}@demo.den.test",
                                                    "departamento": "Financeiro", "cargo": "Tesoureiro", "gestor_id": str(gestora)}).json()["id"]
pedido = api(admin, "POST", "/api/pedidos", json={"direito_id": d["aprovar pagamento"], "identidade_id": caio, "motivo": "Fechamento do mês"}).json()["id"]
aprovadora = pessoa(org, "Aprovação da demonstração", "aprovador", f"aprovacao-{marca}@demo.den.test")
api(aprovadora, "POST", f"/api/pedidos/{pedido}/decidir", json={"aprovar": True, "motivo": "Fechamento"})
if not banco.execute("SELECT 1 FROM regras_de_segregacao WHERE organizacao_id = %s", (org,)).fetchone():
    api(admin, "POST", "/api/segregacao", json={"nome": "Quem cria fornecedor não aprova pagamento", "direito_a": d["criar fornecedor"],
                                                 "direito_b": d["aprovar pagamento"]})

for nome, area, cargo in [("Ana Financeiro", "Financeiro", "Analista"), ("Davi Compras", "Compras", "Comprador")]:
    api(admin, "POST", "/api/identidades", json={"tipo": "pessoa", "nome": f"{nome} {marca}", "email": f"{nome.split()[0].lower()}-{marca}@demo.den.test",
                                                 "departamento": area, "cargo": cargo, "gestor_id": str(gestora)})

r = api(admin, "POST", "/api/campanhas", json={"nome": f"Revisão de demonstração {marca}", "escopo": "recurso", "recurso_id": str(erp),
                                               "dias": 14, "sem_resposta": "manter"}).json()
print(f"Governança semeada em {apelido}: papéis Financeiro e Compras, uma regra de segregação com um conflito para resolver "
      f"e uma revisão com {r['itens']} itens. Veja em Revisões de acesso, Papéis e Segregação de funções.")
