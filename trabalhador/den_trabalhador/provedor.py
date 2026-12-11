"""Cliente de administração do provedor de identidade (Keycloak), com o usuário técnico do Den.

O usuário técnico mora no reino master, mas só tem os papéis de gerenciar pessoas do reino do Den:
não muda configuração nem enxerga outro reino.
"""

import secrets
import string
import time

import httpx

ACOES_DA_PRIMEIRA_ENTRADA = ["UPDATE_PASSWORD", "CONFIGURE_TOTP"]


def senha_temporaria(tamanho=20):
    letras = string.ascii_letters + string.digits
    while True:
        senha = "".join(secrets.choice(letras) for _ in range(tamanho))
        if any(c.isdigit() for c in senha) and any(c.islower() for c in senha) and any(c.isupper() for c in senha):
            return senha


class Provedor:
    def __init__(self, base, usuario, senha, tempo=10.0):
        # base é o endereço interno do provedor, como http://127.0.0.1:8180/identidade
        self.token_url = f"{base}/realms/master/protocol/openid-connect/token"
        self.usuario, self.senha = usuario, senha
        self.http = httpx.Client(base_url=f"{base}/admin/realms/den", timeout=tempo)
        self._token, self._vence = None, 0.0

    @classmethod
    def do_env(cls, valores):
        return cls(valores["DEN_PROVEDOR_ADMIN"], "den-contas", valores["DEN_PROVEDOR_SEGREDO"])

    def _cabecalho(self):
        if not self._token or time.monotonic() > self._vence:
            r = httpx.post(self.token_url, data={"grant_type": "password", "client_id": "admin-cli", "username": self.usuario,
                                                 "password": self.senha}, timeout=10)
            r.raise_for_status()
            dados = r.json()
            self._token, self._vence = dados["access_token"], time.monotonic() + dados.get("expires_in", 60) - 30
        return {"Authorization": f"Bearer {self._token}"}

    def _pedir(self, metodo, rota, aceitos=(200, 201, 204), **kwargs):
        r = self.http.request(metodo, rota, headers=self._cabecalho(), **kwargs)
        if r.status_code not in aceitos:
            raise RuntimeError(f"provedor respondeu {r.status_code} em {metodo} {rota}: {r.text[:300]}")
        return r

    def criar_conta(self, email, nome):
        """Devolve (sujeito, senha temporária). Se a pessoa já tem conta, devolve a senha como None: ela entra com a que já usa."""
        existente = self._pedir("GET", "/users", params={"email": email, "exact": "true"}).json()
        if existente:
            return existente[0]["id"], None
        primeiro, _, resto = nome.strip().partition(" ")
        senha = senha_temporaria()
        r = self._pedir("POST", "/users", aceitos=(201,), json={
            "username": email, "email": email, "emailVerified": True, "enabled": True,
            "firstName": primeiro or nome, "lastName": resto or "-",
            "credentials": [{"type": "password", "value": senha, "temporary": True}],
            "requiredActions": ACOES_DA_PRIMEIRA_ENTRADA,
        })
        return r.headers["location"].rstrip("/").rsplit("/", 1)[-1], senha

    def _ligar(self, sujeito, ligada):
        # A conta vai inteira de volta: mandar só um campo pode apagar os outros no perfil do provedor.
        r = self._pedir("GET", f"/users/{sujeito}", aceitos=(200, 404))
        if r.status_code == 404:
            return False
        conta = r.json()
        conta["enabled"] = ligada
        self._pedir("PUT", f"/users/{sujeito}", json=conta)
        return True

    def bloquear(self, sujeito):
        """Desliga a conta e derruba todas as sessões dela: quem sai não continua logado em lugar nenhum."""
        if self._ligar(sujeito, False):
            self._pedir("POST", f"/users/{sujeito}/logout", aceitos=(204, 404))

    def liberar(self, sujeito):
        self._ligar(sujeito, True)

    def segundo_fator(self, sujeito):
        """A conta tem segundo fator (autenticador ou passkey)? None se ela não existe mais no provedor."""
        r = self._pedir("GET", f"/users/{sujeito}/credentials", aceitos=(200, 404))
        if r.status_code == 404:
            return None
        return any(c.get("type") in ("otp", "webauthn", "webauthn-passwordless") for c in r.json())
