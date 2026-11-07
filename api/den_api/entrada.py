"""Entrada na console pelo provedor de identidade da instalação (OIDC, fluxo de código com PKCE).

O pedido em andamento não fica no banco: vai cifrado num cookie de 10 minutos, então uma onda de logins
não escreve nada até alguém voltar do provedor com um código válido. Na volta, tudo é conferido antes de
virar sessão: estado, assinatura pelas chaves do provedor, emissor, audiência, validade e nonce.
"""

import base64
import hashlib
import json
import secrets
import time

import httpx
import jwt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MINUTOS_DO_PEDIDO = 10
SEGUNDOS_DA_DESCOBERTA = 3600
ALGORITMOS = ["RS256", "PS256", "ES256", "EdDSA"]


class EntradaRecusada(Exception):
    """A mensagem aparece para quem tentou entrar: diz o que fazer, sem revelar detalhe interno."""


class Provedor:
    def __init__(self, valores):
        self.emissor = valores["DEN_EMISSOR"]
        # A API fala com o provedor pela rede interna; o navegador, pelo endereço público. O emissor é sempre o público.
        self.interno = valores.get("DEN_PROVEDOR_INTERNO", self.emissor)
        self.cliente_id = valores["DEN_CLIENTE_ID"]
        self.segredo = valores["DEN_CLIENTE_SEGREDO"]
        self.retorno = valores["DEN_ENDERECO_PUBLICO"].rstrip("/") + "/api/entrar/retorno"
        self.cifra = AESGCM(bytes.fromhex(valores["DEN_CHAVE_DE_ENTRADA"]))
        self.http = httpx.Client(timeout=5.0, follow_redirects=False)
        self._descoberta = None
        self._descoberta_em = 0.0
        self._chaves = None

    def descoberta(self):
        if not self._descoberta or time.monotonic() - self._descoberta_em > SEGUNDOS_DA_DESCOBERTA:
            r = self.http.get(self.interno.rstrip("/") + "/.well-known/openid-configuration")
            r.raise_for_status()
            dados = r.json()
            if dados.get("issuer") != self.emissor:
                raise EntradaRecusada("O provedor de identidade está com o endereço errado. Avise quem administra a instalação.")
            self._descoberta, self._descoberta_em = dados, time.monotonic()
            self._chaves = jwt.PyJWKClient(dados["jwks_uri"], cache_keys=True, lifespan=SEGUNDOS_DA_DESCOBERTA, timeout=5)
        return self._descoberta

    # ------------------------------------------------------------------ ida

    def iniciar(self, organizacao=None):
        """Devolve o endereço do provedor e o cookie que guarda o pedido."""
        d = self.descoberta()
        estado, nonce, verificador = secrets.token_urlsafe(32), secrets.token_urlsafe(32), secrets.token_urlsafe(48)
        desafio = base64.urlsafe_b64encode(hashlib.sha256(verificador.encode()).digest()).rstrip(b"=").decode()
        parametros = {
            "response_type": "code", "client_id": self.cliente_id, "redirect_uri": self.retorno, "scope": "openid email profile",
            "state": estado, "nonce": nonce, "code_challenge": desafio, "code_challenge_method": "S256",
        }
        endereco = str(httpx.URL(d["authorization_endpoint"], params=parametros))
        pedido = {"e": estado, "n": nonce, "v": verificador, "o": organizacao, "t": int(time.time())}
        return endereco, self._cifrar(pedido)

    def _cifrar(self, dados):
        iv = secrets.token_bytes(12)
        return base64.urlsafe_b64encode(iv + self.cifra.encrypt(iv, json.dumps(dados).encode(), b"den-entrada")).decode()

    def _decifrar(self, texto):
        try:
            bruto = base64.urlsafe_b64decode(texto.encode())
            return json.loads(self.cifra.decrypt(bruto[:12], bruto[12:], b"den-entrada"))
        except Exception:
            return None

    # ------------------------------------------------------------------ volta

    def concluir(self, cookie, codigo, estado):
        """Devolve (sujeito, e-mail verificado ou None, organização pedida) ou recusa."""
        pedido = self._decifrar(cookie or "")
        if not pedido or not secrets.compare_digest(str(pedido.get("e", "")), estado or ""):
            raise EntradaRecusada("O pedido de entrada não confere. Comece de novo.")
        if time.time() - pedido["t"] > MINUTOS_DO_PEDIDO * 60:
            raise EntradaRecusada("O pedido de entrada venceu. Comece de novo.")
        d = self.descoberta()
        r = self.http.post(d["token_endpoint"], data={
            "grant_type": "authorization_code", "code": codigo, "redirect_uri": self.retorno, "code_verifier": pedido["v"],
        }, auth=(self.cliente_id, self.segredo))
        if r.status_code != 200:
            raise EntradaRecusada("O provedor de identidade recusou o código. Comece de novo.")
        token = r.json().get("id_token")
        if not token:
            raise EntradaRecusada("O provedor de identidade não mandou a identificação.")
        try:
            chave = self._chaves.get_signing_key_from_jwt(token)
            dados = jwt.decode(token, chave.key, algorithms=ALGORITMOS, audience=self.cliente_id, issuer=self.emissor,
                               options={"require": ["exp", "iat", "sub", "nonce"]}, leeway=30)
        except jwt.PyJWTError:
            raise EntradaRecusada("A identificação do provedor não confere.") from None
        if not secrets.compare_digest(str(dados["nonce"]), pedido["n"]):
            raise EntradaRecusada("A identificação do provedor não confere.")
        email = dados.get("email") if dados.get("email_verified") is True else None
        return dados["sub"], email, pedido.get("o")
