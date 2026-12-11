"""Deixa o reino do Den no provedor como o Den precisa, a cada subida. Só biblioteca padrão: roda antes do venv existir.

    python3.12 infra/configurar_provedor.py /opt/panthera-den/.env

- Aparência e idioma: tema do Den, português.
- Autenticador obrigatório para toda conta nova, e passkeys liberadas.
- Usuário técnico do Den, no reino master, que só gerencia as pessoas do reino do Den.
- Cliente do bastion, para o login nele ser o mesmo do Den.

O reino é importado uma vez só; tudo aqui se reaplica, para instalações antigas acompanharem.
"""

import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

INTERNO = "http://127.0.0.1:8180/identidade"
PAPEIS_DA_CONTA_DE_SERVICO = ["manage-users", "view-users", "query-users"]


def ler_env(caminho):
    with open(caminho, encoding="utf-8") as f:
        return dict(l.strip().split("=", 1) for l in f if "=" in l and not l.startswith("#"))


class Admin:
    def __init__(self, senha):
        corpo = urllib.parse.urlencode({"grant_type": "password", "client_id": "admin-cli", "username": "den-instalacao", "password": senha}).encode()
        # Logo depois de subir (numa restauração, com o banco recém-voltado), o provedor diz que está de pé e ainda
        # responde 503 por alguns segundos.
        for tentativa in range(30):
            try:
                with urllib.request.urlopen(f"{INTERNO}/realms/master/protocol/openid-connect/token", corpo) as r:
                    self.token = json.load(r)["access_token"]
                return
            except urllib.error.HTTPError as erro:
                if erro.code != 503 or tentativa == 29:
                    raise SystemExit(f"o provedor recusou a entrada da instalação: {erro.code}") from None
                time.sleep(2)

    def pedir(self, metodo, rota, dados=None, reino="den"):
        r = urllib.request.Request(f"{INTERNO}/admin/realms/{reino}{rota}", method=metodo,
                                   data=None if dados is None else json.dumps(dados).encode(),
                                   headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(r) as resposta:
                texto = resposta.read()
                return json.loads(texto) if texto else None
        except urllib.error.HTTPError as erro:
            raise SystemExit(f"provedor recusou {metodo} {rota}: {erro.code} {erro.read()[:300]!r}") from None

    def cliente(self, cliente_id, dados):
        """Cria ou atualiza o cliente, sempre com o segredo do .env. Devolve o id interno."""
        achados = self.pedir("GET", f"/clients?clientId={cliente_id}")
        if achados:
            self.pedir("PUT", f"/clients/{achados[0]['id']}", {**achados[0], **dados})
            return achados[0]["id"]
        self.pedir("POST", "/clients", {"clientId": cliente_id, **dados})
        return self.pedir("GET", f"/clients?clientId={cliente_id}")[0]["id"]


def main():
    valores = ler_env(sys.argv[1])
    publico = valores["DEN_ENDERECO_PUBLICO"]
    admin = Admin(valores["KEYCLOAK_ADMIN_SENHA"])
    ociosa = min(max(int(valores.get("DEN_SESSAO_OCIOSA_MINUTOS", "15") or 15), 1), 480)

    admin.pedir("PUT", "", {
        "displayName": "Panthera Den", "loginTheme": "den",
        "internationalizationEnabled": True, "supportedLocales": ["pt-BR"], "defaultLocale": "pt-BR",
        # Passkey aparece como opção de entrada, ao lado da senha com autenticador.
        "webAuthnPolicyPasswordlessPasskeysEnabled": True,
        "webAuthnPolicyPasswordlessRpEntityName": "Panthera Den",
        "webAuthnPolicyPasswordlessUserVerificationRequirement": "required",
        # Senha (PCI DSS 8.3.6 e 8.3.7): 12 caracteres, com letra e número, diferente das 5 últimas.
        "passwordPolicy": "length(12) and digits(1) and lowerCase(1) and upperCase(1) and notUsername and notEmail and passwordHistory(5)",
        # Bloqueio (8.3.4): depois de 10 senhas erradas, 30 minutos sem entrar.
        "bruteForceProtected": True, "permanentLockout": False, "failureFactor": 10,
        "waitIncrementSeconds": 1800, "maxFailureWaitSeconds": 1800, "maxDeltaTimeSeconds": 43200,
        # Sessão ociosa (8.2.8): a do provedor cai junto com a da console.
        "ssoSessionIdleTimeout": ociosa * 60,
        # As entradas e as mudanças de administração ficam um ano (10.5.1); a trilha do Den, para sempre.
        "eventsEnabled": True, "eventsExpiration": 365 * 86400, "adminEventsEnabled": True, "adminEventsDetailsEnabled": True,
        "attributes": {**(admin.pedir("GET", "").get("attributes") or {}), "adminEventsExpiration": str(365 * 86400)},
    })

    # Toda conta nova cadastra o autenticador na primeira entrada, venha de onde vier.
    acao = admin.pedir("GET", "/authentication/required-actions/CONFIGURE_TOTP")
    if not (acao["enabled"] and acao["defaultAction"]):
        admin.pedir("PUT", "/authentication/required-actions/CONFIGURE_TOTP", {**acao, "enabled": True, "defaultAction": True})

    # O usuário técnico mora no master, porque a API de administração só aceita token de lá. Os papéis são os do
    # cliente "den-realm" do master: valem só para as pessoas do reino do Den, sem tocar em configuração nenhuma.
    achado = admin.pedir("GET", "/users?username=den-contas&exact=true", reino="master")
    if not achado:
        admin.pedir("POST", "/users", {"username": "den-contas", "enabled": True, "firstName": "Panthera Den", "lastName": "contas",
                                       "email": "den-contas@den.invalid", "emailVerified": True}, reino="master")
        achado = admin.pedir("GET", "/users?username=den-contas&exact=true", reino="master")
    usuario = achado[0]["id"]
    admin.pedir("PUT", f"/users/{usuario}/reset-password", {"type": "password", "value": valores["DEN_PROVEDOR_SEGREDO"], "temporary": False}, reino="master")
    gestao = admin.pedir("GET", "/clients?clientId=den-realm", reino="master")[0]["id"]
    papeis = [admin.pedir("GET", f"/clients/{gestao}/roles/{nome}", reino="master") for nome in PAPEIS_DA_CONTA_DE_SERVICO]
    admin.pedir("POST", f"/users/{usuario}/role-mappings/clients/{gestao}", papeis, reino="master")
    antigo = admin.pedir("GET", "/clients?clientId=den-provisionamento")
    if antigo:
        admin.pedir("DELETE", f"/clients/{antigo[0]['id']}")

    bastion = valores["DEN_BASTION_PUBLICO"]
    admin.cliente("den-bastion", {
        "name": "Panthera Den: bastion", "enabled": True, "protocol": "openid-connect", "publicClient": False,
        "clientAuthenticatorType": "client-secret", "secret": valores["DEN_BASTION_SSO_SEGREDO"],
        "standardFlowEnabled": True, "directAccessGrantsEnabled": False, "implicitFlowEnabled": False,
        "redirectUris": [f"{bastion}/@warpgate/api/sso/return"], "webOrigins": [bastion],
        "attributes": {"pkce.code.challenge.method": "S256", "post.logout.redirect.uris": f"{bastion}/"},
    })
    # A console continua com o endereço público certo, mesmo que o domínio tenha mudado.
    admin.cliente("den-console", {
        "redirectUris": [f"{publico}/api/entrar/retorno"], "webOrigins": [publico],
        "attributes": {"pkce.code.challenge.method": "S256", "post.logout.redirect.uris": f"{publico}/"},
    })
    print("provedor configurado")


if __name__ == "__main__":
    main()
