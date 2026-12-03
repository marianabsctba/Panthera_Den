"""Fase 1: segredos para aplicações e CI/CD, contra a instalação de verdade.

    sudo bash testes/rodar.sh testes/fase1/testar_segredos.py

Confere o segredo no cofre (na pasta só de segredos), a credencial de máquina, a leitura que segue o acesso aprovado,
a versão nova do valor, e a federação: o provedor do próprio Den faz o papel do provedor de CI, emitindo um token de
cliente que o Den troca por um token curto dele. No fim, revogação, credencial cancelada e máquina suspensa cortam a
leitura na hora, e o valor do segredo não aparece em lugar nenhum do Den.
"""

import secrets
import sys
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apoio import ADMIN, ADMIN_DO_PROVEDOR, PUBLICO, RODADA, VALORES, api, banco, fim, organizacao, pessoa, registrar  # noqa: E402

COFRE = VALORES["DEN_COFRE_ENDERECO"] + "/v1"
RAIZ = {"X-Vault-Token": VALORES["DEN_COFRE_RAIZ"]}
v1 = httpx.Client(base_url=PUBLICO, verify=False, timeout=20)


def ler(token, nome=None):
    return v1.get("/api/v1/segredos" + (f"/{nome}" if nome else ""), headers={"Authorization": f"Bearer {token}"})


print(f"== rodada {RODADA}")
org = organizacao(f"seg-{RODADA}")
admin = pessoa(org, "Nina", "administrador")
aprovador = pessoa(org, "Otto", "aprovador")
membro = pessoa(org, "Pia", "membro")
eu = api(admin, "GET", "/api/eu").json()

cliente_ci = f"den-ci-{RODADA}"
publico_ci = f"den-ci-{RODADA}"
segredo_valor = "sk_live_" + secrets.token_hex(16)
try:
    print("== segredo")
    pagamentos = api(admin, "POST", "/api/identidades", json={"tipo": "maquina", "nome": f"pagamentos-{RODADA}", "dono_id": eu["identidade_id"]}).json()["id"]
    outra = api(admin, "POST", "/api/identidades", json={"tipo": "maquina", "nome": f"relatorios-{RODADA}", "dono_id": eu["identidade_id"]}).json()["id"]
    r = api(admin, "POST", "/api/recursos", json={"tipo": "segredo", "nome": f"errado-{RODADA}", "alvo_host": "127.0.0.1", "alvo_porta": 22, "alvo_usuario": "x"})
    registrar("segredo de aplicação não fica atrás do bastion", r.status_code == 422, r.text)
    nome = f"pagamentos.chave-{RODADA}"
    r = api(admin, "POST", "/api/recursos", json={"tipo": "segredo", "nome": nome})
    registrar("o segredo entra no catálogo", r.status_code == 201, r.text)
    segredo = r.json()["id"]
    api(admin, "PUT", f"/api/recursos/{segredo}/credencial", json={"senha": segredo_valor})
    na_pasta = httpx.get(f"{COFRE}/den/data/apps/{org}/{segredo}", headers=RAIZ).json()
    fora = httpx.get(f"{COFRE}/den/data/{org}/{segredo}", headers=RAIZ)
    registrar("o valor vai para a pasta de segredos do cofre, longe das senhas de servidor",
              na_pasta["data"]["data"]["senha"] == segredo_valor and fora.status_code == 404)
    direitos = next(x for x in api(admin, "GET", "/api/recursos").json() if x["id"] == segredo)["direitos"]
    registrar("o segredo nasce com o direito de leitura, com aprovação", [d["nome"] for d in direitos] == ["leitura"] and direitos[0]["exige_aprovacao"])

    print("== credencial de máquina")
    r = api(membro, "POST", f"/api/maquinas/{pagamentos}/credenciais", json={"nome": "produção"})
    registrar("membro não cria credencial de máquina", r.status_code == 403, r.status_code)
    r = api(admin, "POST", f"/api/maquinas/{eu['identidade_id']}/credenciais", json={"nome": "x"})
    registrar("pessoa não ganha credencial de máquina", r.status_code == 422, r.status_code)
    credencial = api(admin, "POST", f"/api/maquinas/{pagamentos}/credenciais", json={"nome": "produção", "dias": 30}).json()["credencial"]
    credencial_outra = api(admin, "POST", f"/api/maquinas/{outra}/credenciais", json={"nome": "produção"}).json()["credencial"]
    registrar("a credencial aparece uma vez, e o Den guarda só o resumo", credencial.startswith("den_maq_") and banco.execute(
        "SELECT count(*) AS n FROM credenciais_de_maquina WHERE resumo = %s OR inicio = %s", (credencial, credencial)).fetchone()["n"] == 0)
    registrar("sem credencial, nada", ler("den_maq_inventada").status_code == 401 and v1.get("/api/v1/segredos").status_code == 401)
    r = ler(credencial, nome)
    registrar("sem acesso aprovado, a máquina não lê o segredo", r.status_code == 404, r.status_code)

    print("== leitura aprovada")
    pedido = api(admin, "POST", "/api/pedidos", json={"direito_id": direitos[0]["id"], "identidade_id": pagamentos, "motivo": "cobrança", "horas": 24})
    registrar("a leitura vira um pedido de acesso para a máquina", pedido.status_code == 201, pedido.text)
    api(aprovador, "POST", f"/api/pedidos/{pedido.json()['id']}/decidir", json={"aprovar": True, "motivo": "ok"})
    r = ler(credencial)
    registrar("aprovado, a máquina vê o nome do segredo na lista", r.status_code == 200 and r.json()["segredos"] == [nome], r.text)
    r = ler(credencial, nome)
    registrar("e lê o valor, com a versão", r.status_code == 200 and r.json()["valor"] == segredo_valor and r.json()["versao"] == 1, r.text)
    registrar("outra máquina, sem acesso, não lê", ler(credencial_outra, nome).status_code == 404)
    novo_valor = "sk_live_" + secrets.token_hex(16)
    api(admin, "PUT", f"/api/recursos/{segredo}/credencial", json={"senha": novo_valor})
    r = ler(credencial, nome)
    registrar("valor novo no cofre: a próxima leitura já traz a versão nova", r.json()["valor"] == novo_valor and r.json()["versao"] == 2, r.json().get("versao"))

    print("== federação (CI/CD)")
    # O provedor do Den faz o papel do GitHub Actions: um cliente com conta de serviço, com o público que a federação espera.
    criado = httpx.post(f"{ADMIN_DO_PROVEDOR}/admin/realms/den/clients", headers=ADMIN, json={
        "clientId": cliente_ci, "secret": secrets.token_urlsafe(24), "publicClient": False, "serviceAccountsEnabled": True,
        "standardFlowEnabled": False, "directAccessGrantsEnabled": False,
        "protocolMappers": [{"name": "publico", "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
                             "config": {"included.custom.audience": publico_ci, "access.token.claim": "true", "id.token.claim": "false"}}]})
    criado.raise_for_status()
    id_do_cliente = httpx.get(f"{ADMIN_DO_PROVEDOR}/admin/realms/den/clients", headers=ADMIN, params={"clientId": cliente_ci}).json()[0]["id"]
    segredo_do_cliente = httpx.get(f"{ADMIN_DO_PROVEDOR}/admin/realms/den/clients/{id_do_cliente}/client-secret", headers=ADMIN).json()["value"]

    def token_do_ci():
        r = httpx.post(f"{ADMIN_DO_PROVEDOR}/realms/den/protocol/openid-connect/token",
                       data={"grant_type": "client_credentials", "client_id": cliente_ci, "client_secret": segredo_do_cliente})
        r.raise_for_status()
        return r.json()["access_token"]

    emissor = VALORES["DEN_EMISSOR"]
    r = api(admin, "POST", f"/api/maquinas/{pagamentos}/federacoes", json={"nome": "qualquer", "emissor": emissor, "publico": publico_ci, "regras": {"azp": "*"}})
    registrar("federação sem regra de verdade é recusada", r.status_code == 422, r.text)
    r = api(admin, "POST", f"/api/maquinas/{pagamentos}/federacoes", json={"nome": "deploy", "emissor": emissor, "publico": publico_ci, "regras": {"azp": cliente_ci}})
    registrar("federação criada com a regra do cliente de CI", r.status_code == 201, r.text)
    federacao = r.json()["id"]
    api(admin, "POST", f"/api/maquinas/{outra}/federacoes", json={"nome": "outro", "emissor": emissor, "publico": publico_ci, "regras": {"azp": "nao-bate"}})

    troca = v1.post("/api/v1/maquinas/token", json={"token": token_do_ci()})
    registrar("o token do CI vira um token curto do Den", troca.status_code == 200 and troca.json()["tipo"] == "Bearer", troca.text)
    token_den = troca.json().get("token", "")
    r = ler(token_den, nome)
    registrar("com o token do Den, o pipeline lê o segredo sem guardar senha nenhuma", r.status_code == 200 and r.json()["valor"] == novo_valor, r.status_code)
    adulterado = token_do_ci()[:-4] + "AAAA"
    registrar("token do CI adulterado é recusado", v1.post("/api/v1/maquinas/token", json={"token": adulterado}).status_code == 401)
    adulterado_den = token_den[:-4] + "AAAA"
    registrar("token do Den adulterado é recusado", ler(adulterado_den, nome).status_code == 401)

    api(admin, "POST", f"/api/federacoes/{federacao}/revogar")
    r = v1.post("/api/v1/maquinas/token", json={"token": token_do_ci()})
    registrar("revogada a federação, o token do CI não bate com mais nenhuma regra", r.status_code == 403, r.status_code)

    print("== corte")
    maquinas = {m["id"]: m for m in api(admin, "GET", "/api/maquinas").json()["maquinas"]}
    api(admin, "POST", f"/api/credenciais-de-maquina/{maquinas[pagamentos]['credenciais'][0]['id']}/revogar")
    registrar("credencial revogada não entra", ler(credencial, nome).status_code == 401)
    registrar("o token do Den, até vencer, ainda lê", ler(token_den, nome).status_code == 200)
    concessao = banco.execute("SELECT id FROM concessoes WHERE pedido_id = %s", (pedido.json()["id"],)).fetchone()["id"]
    api(admin, "POST", f"/api/concessoes/{concessao}/revogar", json={"motivo": "fim do projeto"})
    registrar("revogado o acesso, nem o token do Den lê mais", ler(token_den, nome).status_code == 404)
    api(admin, "POST", f"/api/identidades/{pagamentos}/estado", json={"estado": "suspensa", "motivo": "incidente"})
    registrar("máquina suspensa não entra, nem com token válido", ler(token_den).status_code == 401)

    print("== auditoria")
    itens = api(admin, "GET", "/api/auditoria").json()["itens"]
    lidas = [l for l in itens if l["acao"] == "segredo.lido"]
    registrar("cada leitura fica na auditoria, com quem leu e por onde", {l["dados"]["via"] for l in lidas} == {"credencial", "federacao"}
              and all(l["ator"] == f"pagamentos-{RODADA}" for l in lidas), [(l["ator"], l["dados"]) for l in lidas][:3])
    registrar("a troca de token fica na auditoria, com o cliente do CI", any(l["acao"] == "federacao.token" and l["dados"]["token_do_provedor"].get("azp") == cliente_ci
                                                                             for l in itens))
    registrar("o valor do segredo não aparece em nenhum lugar do Den", banco.execute(
        "SELECT count(*) AS n FROM auditoria WHERE dados::text LIKE %s OR dados::text LIKE %s", (f"%{segredo_valor}%", f"%{novo_valor}%")).fetchone()["n"] == 0)
    registrar("a cadeia continua inteira", api(admin, "GET", "/api/auditoria/conferir").json()["inteira"])
finally:
    for c in httpx.get(f"{ADMIN_DO_PROVEDOR}/admin/realms/den/clients", headers=ADMIN, params={"clientId": cliente_ci}).json():
        httpx.delete(f"{ADMIN_DO_PROVEDOR}/admin/realms/den/clients/{c['id']}", headers=ADMIN)

fim()
