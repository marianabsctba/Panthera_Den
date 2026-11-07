"""Fase 1: contas no provedor, MFA, chaves de API e acesso privilegiado pelo bastion, contra a instalação de verdade.

    sudo bash testes/rodar.sh testes/fase1/testar_acesso_privilegiado.py

Confere que a conta nasce no provedor com senha nova e autenticador obrigatórios, que suspender bloqueia a conta
e derruba as sessões, que a pergunta "pode?" só vale com chave da própria organização, e que o acesso privilegiado
a um servidor vira um papel com validade no bastion, sai na revogação e sai no vencimento. Para servidor que só
aceita senha, a senha vai ao cofre, o bastion a busca lá, e ela não aparece em nenhum outro lugar.
"""

import html
import re
import sys
import uuid
from datetime import datetime
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apoio import (ADMIN, ADMIN_DO_PROVEDOR, PUBLICO, RODADA, VALORES, api, banco, conta_do_provedor, esperar, fim, organizacao,  # noqa: E402
                   pessoa, portao, registrar)


def papeis_no_bastion(email):
    pessoa_ = portao._achar("/users", email, "username")
    if not pessoa_:
        return {}
    return {p["name"]: p for p in portao._pedir("GET", f"/users/{pessoa_['id']}/roles").json() if p.get("is_active", True)}


print(f"== rodada {RODADA}")
org_a = organizacao(f"pam-a-{RODADA}")
org_b = organizacao(f"pam-b-{RODADA}")
admin_a = pessoa(org_a, "Gabi", "administrador")
aprovador_a = pessoa(org_a, "Hugo", "aprovador")
admin_b = pessoa(org_b, "Iris", "administrador")

print("== provedor de identidade")
acao = httpx.get(f"{ADMIN_DO_PROVEDOR}/admin/realms/den/authentication/required-actions/CONFIGURE_TOTP", headers=ADMIN).json()
registrar("toda conta nova cadastra o autenticador", acao["enabled"] and acao["defaultAction"], acao)
reino = httpx.get(f"{ADMIN_DO_PROVEDOR}/admin/realms/den", headers=ADMIN).json()
registrar("passkeys liberadas no reino", reino.get("webAuthnPolicyPasswordlessPasskeysEnabled") is True, reino.get("webAuthnPolicyPasswordlessPasskeysEnabled"))
registrar("o reino usa o tema e o idioma do Den", reino.get("loginTheme") == "den" and reino.get("defaultLocale") == "pt-BR")

email_novo = f"joao-{RODADA}@den.test"
r = api(admin_a, "POST", "/api/identidades", json={"tipo": "pessoa", "nome": "João Teste", "email": email_novo, "perfil": "membro"})
criada = r.json()
registrar("criar pessoa abre a conta no provedor e devolve a senha temporária uma vez", r.status_code == 201 and bool(criada.get("senha_temporaria")), r.text)
sujeito = banco.execute("SELECT externo_id FROM identidades WHERE id = %s", (criada["id"],)).fetchone()["externo_id"]
conta = conta_do_provedor(sujeito)
registrar("a conta nova exige senha nova e autenticador", {"UPDATE_PASSWORD", "CONFIGURE_TOTP"} <= set(conta.get("requiredActions", [])), conta.get("requiredActions"))
registrar("a senha temporária não fica no Den", banco.execute("SELECT count(*) AS n FROM auditoria WHERE dados::text LIKE %s",
                                                               (f"%{criada['senha_temporaria']}%",)).fetchone()["n"] == 0)

nav = httpx.Client(verify=False, timeout=20)
pagina = nav.get(f"{PUBLICO}/api/entrar", follow_redirects=True)
acao_do_form = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', pagina.text).group(1)
pagina = nav.post(html.unescape(acao_do_form), data={"username": email_novo, "password": criada["senha_temporaria"], "credentialId": ""},
                  follow_redirects=True)
# O provedor pede o autenticador e a senha nova, nessa ordem, antes de devolver a pessoa ao Den.
registrar("a primeira entrada exige autenticador e senha nova antes de entrar",
          ('id="totp"' in pagina.text or 'id="password-new"' in pagina.text) and "required-action" in str(pagina.url) and "den_sessao" not in str(nav.cookies),
          pagina.url)

r = api(admin_a, "POST", f"/api/identidades/{criada['id']}/estado", json={"estado": "suspensa", "motivo": "teste de bloqueio"})
registrar("suspender bloqueia a conta no provedor", r.status_code == 200 and esperar(lambda: conta_do_provedor(sujeito)["enabled"] is False), r.text)
r = api(admin_a, "POST", f"/api/identidades/{criada['id']}/estado", json={"estado": "ativa", "motivo": "voltou"})
registrar("reativar libera a conta de novo", r.status_code == 200 and esperar(lambda: conta_do_provedor(sujeito)["enabled"] is True), r.text)

# A mesma pessoa em duas organizações: sair de uma não pode trancar a outra.
email_dupla = f"dupla-{RODADA}@den.test"
dupla_a = pessoa(org_a, "Dupla", "membro", email_dupla)
dupla_b = pessoa(org_b, "Dupla", "membro", email_dupla)
sujeito_dupla = banco.execute("SELECT externo_id FROM identidades WHERE email = %s AND organizacao_id = %s", (email_dupla, org_a)).fetchone()["externo_id"]
id_dupla_a = banco.execute("SELECT id FROM identidades WHERE email = %s AND organizacao_id = %s", (email_dupla, org_a)).fetchone()["id"]
r = api(admin_a, "POST", f"/api/identidades/{id_dupla_a}/estado", json={"estado": "desligada", "motivo": "saiu só da A"})
esperar(lambda: banco.execute("SELECT count(*) AS n FROM saida WHERE organizacao_id = %s AND concluida_em IS NULL", (org_a,)).fetchone()["n"] == 0)
registrar("quem sai de uma organização continua entrando na outra", conta_do_provedor(sujeito_dupla)["enabled"] is True)
registrar("e a sessão na outra organização continua valendo", api(dupla_b, "GET", "/api/eu").status_code == 200)

print("== chaves de API")
r = api(dupla_b, "POST", "/api/chaves", json={"nome": "não pode"})
registrar("membro não cria chave", r.status_code == 403, r.status_code)
chave_a = api(admin_a, "POST", "/api/chaves", json={"nome": "ERP"}).json()["chave"]
chave_b = api(admin_b, "POST", "/api/chaves", json={"nome": "Portal"}).json()["chave"]
registrar("a chave só aparece na criação", all("chave" not in c for c in api(admin_a, "GET", "/api/chaves").json()))

recurso = api(admin_a, "POST", "/api/recursos", json={"tipo": "aplicacao", "nome": "ERP"}).json()["id"]
leitura = api(admin_a, "POST", f"/api/recursos/{recurso}/direitos", json={"nome": "leitura", "exige_aprovacao": False}).json()["id"]
eu_admin = api(admin_a, "GET", "/api/eu").json()
api(admin_a, "POST", "/api/pedidos", json={"direito_id": leitura, "motivo": "uso diário"})
esperar(lambda: banco.execute("SELECT count(*) AS n FROM saida WHERE organizacao_id = %s AND concluida_em IS NULL", (org_a,)).fetchone()["n"] == 0)


def perguntar(chave, identidade, direito):
    return httpx.post(f"{PUBLICO}/api/v1/verificar", verify=False, headers={"Authorization": f"Bearer {chave}", "Origin": "https://erp.cliente.test"},
                      json={"identidade": identidade, "direito": direito})


r = perguntar(chave_a, eu_admin["email"], leitura)
registrar("com a chave da organização, o sistema pergunta pelo e-mail e ouve sim", r.status_code == 200 and r.json()["pode"] is True, r.text)
registrar("e pelo id da identidade também", perguntar(chave_a, eu_admin["identidade_id"], leitura).json()["pode"] is True)
registrar("quem não tem o acesso ouve não", perguntar(chave_a, f"hugo-{RODADA}@den.test", leitura).json()["pode"] is False)
registrar("a chave de outra organização não enxerga o direito", perguntar(chave_b, eu_admin["email"], leitura).json()["pode"] is False)
registrar("direito que não existe é não", perguntar(chave_a, eu_admin["email"], str(uuid.uuid4())).json()["pode"] is False)
registrar("sem chave não responde", httpx.post(f"{PUBLICO}/api/v1/verificar", verify=False, json={"identidade": "x", "direito": leitura}).status_code == 401)
id_chave_a = api(admin_a, "GET", "/api/chaves").json()[0]["id"]
api(admin_a, "POST", f"/api/chaves/{id_chave_a}/revogar")
registrar("chave revogada deixa de valer na hora", perguntar(chave_a, eu_admin["email"], leitura).status_code == 401)

print("== bastion")
r = api(admin_a, "POST", "/api/recursos", json={"tipo": "banco", "nome": "Banco X", "alvo_host": "10.0.0.5", "alvo_porta": 22, "alvo_usuario": "root"})
registrar("só servidor fica atrás do bastion", r.status_code == 422, r.status_code)
servidor = api(admin_a, "POST", "/api/recursos", json={"tipo": "servidor", "nome": f"web-{RODADA}", "alvo_host": "127.0.0.1", "alvo_porta": 22,
                                                        "alvo_usuario": "deploy"}).json()["id"]
root = api(admin_a, "POST", f"/api/recursos/{servidor}/direitos", json={"nome": "root", "privilegiado": True, "exige_aprovacao": True,
                                                                         "horas_maximas": 2}).json()["id"]
pedido = api(admin_a, "POST", "/api/pedidos", json={"direito_id": root, "motivo": "deploy de emergência", "horas": 1}).json()["id"]
registrar("antes da aprovação, nada no bastion", f"den-{root}" not in papeis_no_bastion(eu_admin["email"]))
r = api(aprovador_a, "POST", f"/api/pedidos/{pedido}/decidir", json={"aprovar": True, "motivo": "ok"})
registrar("aprovado, a pessoa ganha o papel do servidor no bastion", r.status_code == 200 and esperar(lambda: f"den-{root}" in papeis_no_bastion(eu_admin["email"]), 20), r.text)
papel = papeis_no_bastion(eu_admin["email"]).get(f"den-{root}", {})
concessao = banco.execute("SELECT id, expira_em FROM concessoes WHERE pedido_id = %s", (pedido,)).fetchone()
vence_no_bastion = datetime.fromisoformat(papel["expires_at"].replace("Z", "+00:00")) if papel.get("expires_at") else None
registrar("o papel no bastion vence junto com a concessão", vence_no_bastion is not None and abs((vence_no_bastion - concessao["expira_em"]).total_seconds()) < 2,
          (papel.get("expires_at"), concessao["expira_em"]))
alvo = portao._achar("/targets", f"den-{servidor}")
registrar("o servidor vira alvo do bastion, entrando por chave", alvo is not None and alvo["options"]["auth"]["kind"] == "PublicKey", alvo)
usuario_bastion = portao._achar("/users", eu_admin["email"], "username")
politica = portao._pedir("GET", f"/users/{usuario_bastion['id']}").json().get("credential_policy", {})
registrar("SSH no bastion só abre com aprovação no navegador, depois do login com MFA", politica.get("ssh") == ["WebUserApproval"], politica)
registrar("as sessões dos servidores aparecem na console", api(admin_a, "GET", "/api/sessoes").status_code == 200)
registrar("membro não vê as sessões", api(dupla_b, "GET", "/api/sessoes").status_code == 403)

r = api(admin_a, "POST", f"/api/concessoes/{concessao['id']}/revogar", json={"motivo": "deploy concluído"})
registrar("revogar tira o papel no bastion", r.status_code == 200 and esperar(lambda: f"den-{root}" not in papeis_no_bastion(eu_admin["email"]), 20), r.text)

pedido = api(admin_a, "POST", "/api/pedidos", json={"direito_id": root, "motivo": "outra janela", "horas": 1}).json()["id"]
api(aprovador_a, "POST", f"/api/pedidos/{pedido}/decidir", json={"aprovar": True, "motivo": "ok"})
esperar(lambda: f"den-{root}" in papeis_no_bastion(eu_admin["email"]), 20)
banco.execute("UPDATE concessoes SET inicio = now() - interval '2 hours', expira_em = now() - interval '1 second' WHERE pedido_id = %s", (pedido,))
registrar("no vencimento, o expirador tira o papel do bastion", esperar(lambda: f"den-{root}" not in papeis_no_bastion(eu_admin["email"]), 30))


print("== cofre")
COFRE = VALORES["DEN_COFRE_ENDERECO"] + "/v1"
RAIZ = {"X-Vault-Token": VALORES["DEN_COFRE_RAIZ"]}
senha_do_servidor = f"Senha-do-servidor-{RODADA}-x9"
legado = api(admin_a, "POST", "/api/recursos", json={"tipo": "servidor", "nome": f"legado-{RODADA}", "alvo_host": "127.0.0.1", "alvo_porta": 22,
                                                      "alvo_usuario": "operador", "alvo_autenticacao": "senha"}).json()["id"]
r = api(admin_a, "PUT", f"/api/recursos/{servidor}/credencial", json={"senha": "x"})
registrar("servidor que entra por chave não aceita senha", r.status_code == 422, r.status_code)
r = api(dupla_b, "PUT", f"/api/recursos/{legado}/credencial", json={"senha": "x"})
registrar("membro não grava senha no cofre", r.status_code == 403, r.status_code)
r = api(admin_b, "PUT", f"/api/recursos/{legado}/credencial", json={"senha": "x"})
registrar("outra organização não acha o servidor", r.status_code == 404, r.status_code)
r = api(admin_a, "PUT", f"/api/recursos/{legado}/credencial", json={"senha": senha_do_servidor})
registrar("a senha vai para o cofre", r.status_code == 204, r.text)
lido = httpx.get(f"{COFRE}/den/data/{org_a}/{legado}", headers=RAIZ).json()
registrar("e está lá, na pasta da organização", lido["data"]["data"]["senha"] == senha_do_servidor)
recurso_lido = next(x for x in api(admin_a, "GET", "/api/recursos").json() if x["id"] == legado)
registrar("a console sabe que existe, mas não recebe a senha", recurso_lido["credencial_gravada_em"] and senha_do_servidor not in str(recurso_lido))
registrar("a senha não fica no banco do Den", banco.execute(
    "SELECT (SELECT count(*) FROM auditoria WHERE dados::text LIKE %s) + (SELECT count(*) FROM saida WHERE dados::text LIKE %s) AS n",
    (f"%{senha_do_servidor}%", f"%{senha_do_servidor}%")).fetchone()["n"] == 0)
login_do_den = httpx.post(f"{COFRE}/auth/approle/login", json={"role_id": VALORES["DEN_COFRE_API_PAPEL"], "secret_id": VALORES["DEN_COFRE_API_SEGREDO"]}).json()
r = httpx.get(f"{COFRE}/den/data/{org_a}/{legado}", headers={"X-Vault-Token": login_do_den["auth"]["client_token"]})
registrar("o login do Den grava, mas não lê de volta", r.status_code == 403, r.status_code)

admin_legado = api(admin_a, "POST", f"/api/recursos/{legado}/direitos", json={"nome": "operador", "privilegiado": True, "exige_aprovacao": True,
                                                                               "horas_maximas": 1}).json()["id"]
pedido = api(admin_a, "POST", "/api/pedidos", json={"direito_id": admin_legado, "motivo": "manutenção do legado", "horas": 1}).json()["id"]
api(aprovador_a, "POST", f"/api/pedidos/{pedido}/decidir", json={"aprovar": True, "motivo": "ok"})
registrar("aprovado, a pessoa ganha o papel no servidor legado", esperar(lambda: f"den-{admin_legado}" in papeis_no_bastion(eu_admin["email"]), 20))
alvo_legado = portao._achar("/targets", f"den-{legado}")
referencia = alvo_legado["options"]["auth"].get("password", "") if alvo_legado else ""
registrar("o bastion entra por senha, com só a referência ao cofre", alvo_legado and alvo_legado["options"]["auth"]["kind"] == "Password"
          and referencia == f"secret://den-cofre/den/{org_a}/{legado}#senha", referencia)
r = portao._pedir("POST", "/secret-backends/resolve-test", aceitos=(204, 400, 403, 404, 500), json={"reference": referencia})
registrar("o bastion consegue ler a senha no cofre", r.status_code == 204, (r.status_code, r.text[:200]))
r = portao._pedir("POST", "/secret-backends/resolve-test", aceitos=(204, 400, 403, 404, 500), json={"reference": "secret://den-cofre/sys/policies#x"})
registrar("e não consegue ler nada fora da pasta do Den", r.status_code != 204, r.status_code)
r = api(admin_a, "DELETE", f"/api/recursos/{legado}/credencial")
registrar("apagar tira a senha do cofre, com o histórico", r.status_code == 204 and httpx.get(f"{COFRE}/den/data/{org_a}/{legado}", headers=RAIZ).status_code == 404)

print("== auditoria")
acoes = {l["acao"] for l in api(admin_a, "GET", "/api/auditoria").json()["itens"]}
registrar("chaves e acessos ao servidor ficam registrados", {"chave.criada", "chave.revogada", "acesso.concedido", "acesso.revogado", "acesso.vencido", "credencial.gravada", "credencial.apagada"} <= acoes, acoes)
registrar("a cadeia continua inteira", api(admin_a, "GET", "/api/auditoria/conferir").json()["inteira"])
pendentes = lambda: banco.execute("SELECT count(*) AS n FROM saida WHERE organizacao_id IN (%s, %s) AND concluida_em IS NULL", (org_a, org_b)).fetchone()["n"]  # noqa: E731
registrar("nada ficou para entregar", esperar(lambda: pendentes() == 0, 20), banco.execute(
    "SELECT tipo, erro FROM saida WHERE organizacao_id IN (%s, %s) AND concluida_em IS NULL", (org_a, org_b)).fetchall())

fim()
