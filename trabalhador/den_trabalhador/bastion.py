"""Cliente do bastion (Warpgate). Só o que o Den usa: alvos, papéis com validade, pessoas e sessões.

Cada recurso do Den com servidor ou banco vira um alvo "den-<id do recurso>", e cada direito privilegiado vira um papel
"den-<id do direito>" ligado a ele. Conceder é dar o papel à pessoa com a data de vencimento: o próprio bastion
corta o acesso quando ela chega. Tudo é procurado pelo nome, então repetir a entrega não duplica nada.
"""

import base64
import json
from datetime import datetime

import httpx

from den_trabalhador import cofre

PROVEDOR = "den"


class Bastion:
    def __init__(self, endereco, chave, tempo=10.0):
        # O bastion responde só em 127.0.0.1, com certificado próprio: a confiança vem de ser a mesma máquina.
        if not endereco.startswith(("https://127.0.0.1:", "https://localhost:")):
            raise ValueError("o bastion precisa estar nesta máquina")
        self.http = httpx.Client(base_url=endereco.rstrip("/") + "/@warpgate/admin/api", timeout=tempo, verify=False,
                                 headers={"X-Warpgate-Token": chave})

    @classmethod
    def do_env(cls, valores):
        return cls(valores["DEN_BASTION_ENDERECO"], valores["DEN_BASTION_CHAVE"])

    def _pedir(self, metodo, rota, aceitos=(200, 201), **kwargs):
        r = self.http.request(metodo, rota, **kwargs)
        if r.status_code not in aceitos:
            raise RuntimeError(f"bastion respondeu {r.status_code} em {metodo} {rota}: {r.text[:300]}")
        return r

    def _achar(self, rota, nome, campo="name"):
        for item in self._pedir("GET", rota, params={"search": nome}).json():
            if item[campo] == nome:
                return item
        return None

    # ------------------------------------------------------------------ cadastro

    def garantir_pessoa(self, email):
        """A pessoa entra no bastion pelo mesmo provedor do Den, e o SSH só abre depois de ela aprovar no navegador."""
        pessoa = self._achar("/users", email, "username")
        if pessoa:
            return pessoa["id"]
        pessoa = self._pedir("POST", "/users", json={"username": email, "description": "Panthera Den"}).json()
        self._pedir("PUT", f"/users/{pessoa['id']}", json={
            "username": email, "description": "Panthera Den",
            "credential_policy": {"http": ["Sso"], "ssh": ["WebUserApproval"], "postgres": ["WebUserApproval"], "mysql": ["WebUserApproval"]},
        })
        self._pedir("POST", f"/users/{pessoa['id']}/credentials/sso", json={"email": email, "provider": PROVEDOR})
        return pessoa["id"]

    def garantir_alvo(self, recurso):
        # Por chave, o bastion usa a chave própria. Por senha, ele a busca no cofre na hora de entrar: aqui vai só a referência.
        if recurso.get("autenticacao") == "senha":
            autenticacao = {"kind": "Password", "password": cofre.referencia(recurso["organizacao_id"], recurso["id"])}
        else:
            autenticacao = {"kind": "PublicKey"}
        comum = {"host": recurso["host"], "port": recurso["porta"], "username": recurso["usuario"], "auth": autenticacao}
        protocolo = recurso.get("protocolo") or "ssh"
        if protocolo == "ssh":
            opcoes = {"kind": "Ssh", **comum, "allow_insecure_algos": False}
        else:
            # Banco: TLS quando o servidor oferece, conferindo o certificado, a não ser que o cadastro diga o contrário.
            opcoes = {"kind": "Postgres" if protocolo == "postgres" else "MySql", **comum,
                      "tls": {"mode": "Preferred", "verify": recurso.get("conferir_certificado", True)}}
            if protocolo == "postgres":
                opcoes["protocol_version"] = "3.0"
        dados = {
            "name": f"den-{recurso['id']}", "description": recurso["nome"],
            "options": opcoes,
            # Pedido e aprovação acontecem no Den, nunca direto no bastion.
            "ticket_requests_disabled": True, "ticket_require_approval": False, "require_approval": False,
        }
        alvo = self._achar("/targets", dados["name"])
        if alvo:
            self._pedir("PUT", f"/targets/{alvo['id']}", json=dados)
            return alvo["id"]
        return self._pedir("POST", "/targets", json=dados).json()["id"]

    def garantir_papel(self, direito_id, nome, alvo_id):
        papel = self._achar("/roles", f"den-{direito_id}")
        if not papel:
            papel = self._pedir("POST", "/roles", json={"name": f"den-{direito_id}", "description": nome}).json()
        self._pedir("POST", f"/targets/{alvo_id}/roles/{papel['id']}", aceitos=(201, 409))
        return papel["id"]

    # ------------------------------------------------------------------ acesso

    def conceder(self, email, recurso, direito, expira_em):
        pessoa = self.garantir_pessoa(email)
        alvo = self.garantir_alvo(recurso)
        papel = self.garantir_papel(direito["id"], direito["nome"], alvo)
        r = self._pedir("POST", f"/users/{pessoa}/roles/{papel}", aceitos=(201, 409), json={"expires_at": expira_em})
        if r.status_code == 409:
            # Já tinha o papel: vale o prazo desta concessão.
            self._pedir("PUT", f"/users/{pessoa}/roles/{papel}", json={"expires_at": expira_em})

    def retirar(self, email, recurso_id, direito_id):
        """Tira o papel e derruba as sessões abertas naquele alvo: revogar não espera a pessoa sair."""
        pessoa = self._achar("/users", email, "username")
        papel = self._achar("/roles", f"den-{direito_id}")
        if pessoa and papel:
            self._pedir("DELETE", f"/users/{pessoa['id']}/roles/{papel['id']}", aceitos=(200, 204, 404))
        alvo = self._achar("/targets", f"den-{recurso_id}")
        if pessoa and alvo:
            # Bilhete de entrada ainda não usado também deixa de valer.
            for bilhete in self._pedir("GET", "/tickets").json():
                if bilhete.get("user_id") == pessoa["id"] and bilhete.get("target_id") == alvo["id"]:
                    self._pedir("DELETE", f"/tickets/{bilhete['id']}", aceitos=(200, 204, 404))
            for sessao in self.sessoes(email, so_ativas=True):
                if any(t.get("target_id") == alvo["id"] for t in sessao.get("target_sessions", [])):
                    self._pedir("POST", f"/sessions/{sessao['id']}/close", aceitos=(200, 201, 404))

    def emitir_bilhete(self, email, recurso_id, vence_em, usos, descricao):
        """Um bilhete de entrada num alvo, que vale até `vence_em` e por `usos` conexões. Serve aos clientes que não
        mostram o aviso de aprovação (MySQL, ferramentas gráficas). O segredo volta uma vez só."""
        alvo = self._achar("/targets", f"den-{recurso_id}")
        if not alvo:
            raise LookupError("o bastion ainda não conhece este alvo")
        r = self._pedir("POST", "/tickets", json={"username": email, "target_name": alvo["name"], "expiry": vence_em,
                                                   "number_of_uses": usos, "description": descricao})
        return r.json()["secret"]

    def consultas_da_sessao(self, sessao_id, inicio):
        """A gravação de uma sessão de banco: as consultas, na ordem, com os segundos desde o início, uma por linha em JSON.

        O registro do bastion vem em páginas, das mais novas para trás.
        """
        registros, antes = [], None
        while True:
            pagina = self._pedir("POST", "/logs", json={"session_id": sessao_id, "limit": 1000, **({"before": antes} if antes else {})}).json()
            registros += pagina
            if len(pagina) < 1000:
                break
            antes = pagina[-1]["timestamp"]
        comeco = datetime.fromisoformat(inicio)
        linhas = []
        for item in reversed(registros):
            consulta = (item.get("values") or {}).get("query")
            # O PostgreSQL registra como "Query", o MySQL como "SQL".
            if item.get("text") in ("Query", "SQL") and consulta is not None:
                segundos = (datetime.fromisoformat(item["timestamp"]) - comeco).total_seconds()
                linhas.append(json.dumps({"t": round(max(segundos, 0), 3), "consulta": consulta}, ensure_ascii=False) + "\n")
        return "".join(linhas)

    def sessoes(self, email=None, so_ativas=False, limite=100):
        parametros = {"limit": limite, "active_only": so_ativas}
        if email:
            parametros["username"] = email
        return self._pedir("GET", "/sessions", params=parametros).json()["items"]

    def encerrar(self, sessao_id):
        self._pedir("POST", f"/sessions/{sessao_id}/close", aceitos=(200, 201, 404))

    def gravacoes(self, sessao_id):
        return self._pedir("GET", f"/sessions/{sessao_id}/recordings").json()

    def gravacao_em_asciicast(self, gravacao_id, largura=120, altura=32):
        """A gravação de terminal no formato do asciinema (v2), que qualquer player aberto toca.

        Vai só o que o servidor mostrou na tela. O que a pessoa digitou fica de fora: senha digitada num sudo não
        aparece na tela, mas apareceria na entrada.
        """
        r = self._pedir("GET", f"/recordings/{gravacao_id}/data")
        eventos = []
        for linha in r.text.splitlines():
            if not linha.strip():
                continue
            item = json.loads(linha)
            if "cols" in item:
                largura, altura = (item["cols"], item["rows"]) if not eventos else (largura, altura)
                eventos.append([item["time"], "r", f"{item['cols']}x{item['rows']}"])
            elif "data" in item and str(item.get("stream", "Output")).lower() in ("output", "error", "1", "2"):
                eventos.append([item["time"], "o", base64.b64decode(item["data"]).decode("utf-8", "replace")])
        cabecalho = {"version": 2, "width": largura, "height": altura}
        return "\n".join([json.dumps(cabecalho)] + [json.dumps(e, ensure_ascii=False) for e in eventos]) + "\n"
