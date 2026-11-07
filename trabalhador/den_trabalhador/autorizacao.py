"""Cliente do motor de autorização (OpenFGA). Só o que o Den usa: gravar, retirar e conferir.

Cada direito é um objeto, e quem o tem é titular dele. Acesso com prazo vai com a condição "ate":
o próprio motor recusa depois do vencimento, mesmo que a retirada ainda não tenha chegado.
"""

from datetime import datetime, timezone

import httpx

RELACAO = "titular"


def tupla(identidade_id, direito_id, expira_em=None):
    t = {"user": f"identidade:{identidade_id}", "relation": RELACAO, "object": f"direito:{direito_id}"}
    if expira_em:
        t["condition"] = {"name": "ate", "context": {"expira_em": expira_em}}
    return t


def agora():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class Motor:
    def __init__(self, endereco, loja, modelo, chave, tempo=5.0):
        self.base = f"{endereco.rstrip('/')}/stores/{loja}"
        self.modelo = modelo
        self.http = httpx.Client(timeout=tempo, headers={"Authorization": f"Bearer {chave}"})

    @classmethod
    def do_env(cls, valores):
        return cls(valores["DEN_FGA_ENDERECO"], valores["DEN_FGA_LOJA"], valores["DEN_FGA_MODELO"], valores["DEN_FGA_CHAVE"])

    def gravar(self, conceder=(), retirar=()):
        """Tudo ou nada. Gravar o que já existe e retirar o que já saiu não é erro: a entrega pode se repetir."""
        corpo = {"authorization_model_id": self.modelo}
        if conceder:
            corpo["writes"] = {"tuple_keys": list(conceder), "on_duplicate": "ignore"}
        if retirar:
            corpo["deletes"] = {"tuple_keys": list(retirar), "on_missing": "ignore"}
        r = self.http.post(f"{self.base}/write", json=corpo)
        if r.status_code != 200:
            raise RuntimeError(f"motor de autorização respondeu {r.status_code}: {r.text[:300]}")

    def pode(self, identidade_id, direito_id):
        r = self.http.post(f"{self.base}/check", json={
            "authorization_model_id": self.modelo,
            "tuple_key": {"user": f"identidade:{identidade_id}", "relation": RELACAO, "object": f"direito:{direito_id}"},
            "context": {"agora": agora()},
        })
        r.raise_for_status()
        return bool(r.json().get("allowed"))
