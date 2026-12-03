"""Cliente do cofre (OpenBao). O Den só grava e apaga credenciais; quem lê é o bastion, na hora de abrir a sessão.

Cada credencial mora em den/<organização>/<recurso>, e o bastion a referencia como secret://den-cofre/den/...#senha.
"""

import time

import httpx

MONTAGEM = "den"
BACKEND_NO_BASTION = "den-cofre"


def caminho(organizacao_id, recurso_id):
    return f"{organizacao_id}/{recurso_id}"


def referencia(organizacao_id, recurso_id, campo="senha"):
    return f"secret://{BACKEND_NO_BASTION}/{MONTAGEM}/{caminho(organizacao_id, recurso_id)}#{campo}"


class Cofre:
    def __init__(self, endereco, papel, segredo, tempo=10.0):
        self.http = httpx.Client(base_url=endereco.rstrip("/") + "/v1", timeout=tempo)
        self.papel, self.segredo = papel, segredo
        self._token, self._vence = None, 0.0

    @classmethod
    def do_env(cls, valores):
        return cls(valores["DEN_COFRE_ENDERECO"], valores["DEN_COFRE_API_PAPEL"], valores["DEN_COFRE_API_SEGREDO"])

    @classmethod
    def da_rotacao(cls, valores):
        """O login do rotacionador: o único que lê a senha atual e grava a nova."""
        return cls(valores["DEN_COFRE_ENDERECO"], valores["DEN_COFRE_ROTACAO_PAPEL"], valores["DEN_COFRE_ROTACAO_SEGREDO"])

    @classmethod
    def da_descoberta(cls, valores):
        """O login do descobridor: só lê, para entrar nos destinos e listar as contas de lá."""
        return cls(valores["DEN_COFRE_ENDERECO"], valores["DEN_COFRE_DESCOBERTA_PAPEL"], valores["DEN_COFRE_DESCOBERTA_SEGREDO"])

    @classmethod
    def da_retirada(cls, valores):
        """O login da retirada de senha com controle duplo: só lê, e só a API o usa, na hora de mostrar a senha aprovada."""
        return cls(valores["DEN_COFRE_ENDERECO"], valores["DEN_COFRE_RETIRADA_PAPEL"], valores["DEN_COFRE_RETIRADA_SEGREDO"])

    def _cabecalho(self):
        if not self._token or time.monotonic() > self._vence:
            r = self.http.post("/auth/approle/login", json={"role_id": self.papel, "secret_id": self.segredo})
            r.raise_for_status()
            auth = r.json()["auth"]
            self._token, self._vence = auth["client_token"], time.monotonic() + auth["lease_duration"] - 60
        return {"X-Vault-Token": self._token}

    def guardar(self, organizacao_id, recurso_id, senha, **outros):
        r = self.http.post(f"/{MONTAGEM}/data/{caminho(organizacao_id, recurso_id)}", headers=self._cabecalho(),
                           json={"data": {"senha": senha, **outros}})
        r.raise_for_status()

    def ler(self, organizacao_id, recurso_id):
        r = self.http.get(f"/{MONTAGEM}/data/{caminho(organizacao_id, recurso_id)}", headers=self._cabecalho())
        if r.status_code == 404:
            return None
        r.raise_for_status()
        return r.json()["data"]["data"]

    def apagar(self, organizacao_id, recurso_id):
        """Apaga todas as versões: credencial removida não volta pelo histórico."""
        r = self.http.delete(f"/{MONTAGEM}/metadata/{caminho(organizacao_id, recurso_id)}", headers=self._cabecalho())
        if r.status_code not in (204, 404):
            r.raise_for_status()
