"""Cliente do bastion (Warpgate). Só o que o Den usa: alvos, papéis com validade, pessoas e sessões.

Cada recurso do Den com servidor ou banco vira um alvo "den-<id do recurso>", e cada direito privilegiado vira um papel
"den-<id do direito>" ligado a ele. Conceder é dar o papel à pessoa com a data de vencimento: o próprio bastion
corta o acesso quando ela chega. Tudo é procurado pelo nome, então repetir a entrega não duplica nada.
"""

import base64
import json
import secrets
from datetime import datetime
from urllib.parse import urlsplit

import httpx

from den_trabalhador import cofre

PROVEDOR = "den"


class Bastion:
    def __init__(self, endereco, chave, tempo=10.0):
        # O bastion responde só em 127.0.0.1, com certificado próprio: a confiança vem de ser a mesma máquina. Em várias
        # máquinas, o endereço é a borda daqui (http://127.0.0.1:8292), que leva ao bastion da máquina que tem a vez
        # conferindo o certificado dele pela autoridade da célula (infra/cluster/subir.sh).
        if not endereco.startswith(("https://127.0.0.1:", "https://localhost:")) and endereco.rstrip("/") != "http://127.0.0.1:8292":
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

    def _chave_do_recurso(self, organizacao_id, recurso_id):
        rotulo = f"den-{recurso_id}"
        return [k for k in self._pedir("GET", "/ssh/own-keys").json() if k["label"] == rotulo or k["label"].startswith(rotulo + ":")]

    def _importar_chave(self, organizacao_id, recurso_id):
        """A chave privada da conta, que fica no cofre: o bastion recebe a referência e a lê de lá."""
        return self._pedir("POST", "/ssh/own-keys/reference", json={
            "label": f"den-{recurso_id}:{secrets.token_hex(4)}", "reference": cofre.referencia(organizacao_id, recurso_id), "is_default": False,
        }).json()["id"]

    def renovar_chave(self, organizacao_id, recurso_id):
        """Depois que a chave do cofre muda: importa de novo, passa o alvo para ela e tira as antigas."""
        antigas = self._chave_do_recurso(organizacao_id, recurso_id)
        try:
            nova = self._importar_chave(organizacao_id, recurso_id)
        except RuntimeError as erro:
            # A mesma chave já está importada: o cofre não mudou desde a última leitura.
            if " 409 " not in str(erro) or not antigas:
                raise
            return antigas[0]["id"]
        alvo = self._achar("/targets", f"den-{recurso_id}")
        if alvo:
            dados = self._pedir("GET", f"/targets/{alvo['id']}").json()
            dados["options"]["auth"] = {"kind": "PublicKey", "key_id": nova}
            self._pedir("PUT", f"/targets/{alvo['id']}", json={k: dados.get(k) for k in (
                "name", "description", "options", "ticket_requests_disabled", "ticket_require_approval", "require_approval")})
        for k in antigas:
            self._pedir("DELETE", f"/ssh/own-keys/{k['id']}", aceitos=(200, 204, 404))
        return nova

    def garantir_alvo(self, recurso):
        # Por chave, o bastion usa a chave própria. Por senha, ele a busca no cofre na hora de entrar: aqui vai só a referência.
        # Com a chave da própria conta no cofre, o bastion entra com ela.
        if recurso.get("credencial") == "chave_ssh":
            existentes = self._chave_do_recurso(recurso["organizacao_id"], recurso["id"])
            chave = existentes[0]["id"] if existentes else self._importar_chave(recurso["organizacao_id"], recurso["id"])
            autenticacao = {"kind": "PublicKey", "key_id": chave}
        elif recurso.get("autenticacao") == "senha":
            autenticacao = {"kind": "Password", "password": cofre.referencia(recurso["organizacao_id"], recurso["id"])}
        else:
            autenticacao = {"kind": "PublicKey"}
        comum = {"host": recurso["host"], "port": recurso["porta"], "username": recurso["usuario"], "auth": autenticacao}
        protocolo = recurso.get("protocolo") or "ssh"
        conferir = recurso.get("conferir_certificado", True)
        if protocolo in ("ssh", "ios"):
            # Equipamento de rede também é SSH: a sessão no console dele fica gravada como a de um servidor.
            opcoes = {"kind": "Ssh", **comum, "allow_insecure_algos": False}
        elif protocolo == "rdp":
            # Área de trabalho remota: o bastion entra com a senha do cofre, já logado. Servidor RDP costuma ter
            # certificado próprio; a conferência segue o cadastro.
            opcoes = {"kind": "Rdp", **comum, "verify_tls": conferir, "compression": "remotefx", "tls_security": "Tls12",
                      "interactive_logon": False}
        elif protocolo == "web":
            # Aplicação web: o bastion mostra a aplicação a quem tem o papel e entra nela com o login (Basic) que o Den
            # põe aqui. A versão do bastion não resolve referência ao cofre em cabeçalho: o valor vem do cofre na entrega
            # do acesso e sai quando ninguém mais tem o acesso.
            opcoes = {"kind": "Http", "url": recurso["url"], "headers": {"Authorization": recurso["cabecalho"]} if recurso.get("cabecalho") else {},
                      "tls": {"mode": "Required" if recurso["url"].startswith("https://") else "Disabled", "verify": conferir}}
        elif protocolo == "kubernetes":
            # O cluster: o bastion fala com a API dele usando o token da conta de serviço, guardado no cofre.
            opcoes = {"kind": "Kubernetes", "cluster_url": f"https://{recurso['host']}:{recurso['porta']}",
                      "tls": {"mode": "Required", "verify": conferir},
                      "auth": {"kind": "Token", "token": cofre.referencia(recurso["organizacao_id"], recurso["id"])}}
        else:
            # Banco: TLS quando o servidor oferece, conferindo o certificado, a não ser que o cadastro diga o contrário.
            opcoes = {"kind": "Postgres" if protocolo == "postgres" else "MySql", **comum,
                      "tls": {"mode": "Preferred", "verify": conferir}}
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
            # E o certificado do kubeconfig daquele cluster.
            rota = f"/users/{pessoa['id']}/credentials/certificates"
            for credencial in self._pedir("GET", rota).json():
                if credencial.get("label") == f"den-{recurso_id}":
                    self._pedir("DELETE", f"{rota}/{credencial['id']}", aceitos=(200, 204, 404))
            for sessao in self.sessoes(email, so_ativas=True):
                if any(t.get("target_id") == alvo["id"] for t in sessao.get("target_sessions", [])):
                    self._pedir("POST", f"/sessions/{sessao['id']}/close", aceitos=(200, 201, 404))
        if alvo:
            self._esquecer_login_sem_uso(alvo["id"])

    def trocar_login_web(self, recurso_id, cabecalho):
        """Senha nova da aplicação web: vale já para quem está com o acesso (sem ninguém, nada fica no bastion)."""
        alvo = self._achar("/targets", f"den-{recurso_id}")
        if not alvo:
            return
        dados = self._pedir("GET", f"/targets/{alvo['id']}").json()
        if dados["options"].get("kind") != "Http" or not dados["options"].get("headers"):
            return
        dados["options"]["headers"] = {"Authorization": cabecalho}
        self._pedir("PUT", f"/targets/{alvo['id']}", json={k: dados.get(k) for k in (
            "name", "description", "options", "ticket_requests_disabled", "ticket_require_approval", "require_approval")})

    def _esquecer_login_sem_uso(self, alvo_id):
        """Aplicação web sem ninguém com acesso: o login dela sai da configuração do bastion."""
        dados = self._pedir("GET", f"/targets/{alvo_id}").json()
        if dados["options"].get("kind") != "Http" or not dados["options"].get("headers"):
            return
        for papel in self._pedir("GET", f"/targets/{alvo_id}/roles").json():
            if self._pedir("GET", f"/role/{papel['id']}/users").json():
                return
        dados["options"]["headers"] = {}
        self._pedir("PUT", f"/targets/{alvo_id}", json={k: dados.get(k) for k in (
            "name", "description", "options", "ticket_requests_disabled", "ticket_require_approval", "require_approval")})

    def emitir_bilhete(self, email, recurso_id, vence_em, usos, descricao):
        """Um bilhete de entrada num alvo, que vale até `vence_em` e por `usos` conexões. Serve aos clientes que não
        mostram o aviso de aprovação (MySQL, ferramentas gráficas). O segredo volta uma vez só."""
        alvo = self._achar("/targets", f"den-{recurso_id}")
        if not alvo:
            raise LookupError("o bastion ainda não conhece este alvo")
        r = self._pedir("POST", "/tickets", json={"username": email, "target_name": alvo["name"], "expiry": vence_em,
                                                   "number_of_uses": usos, "description": descricao})
        return r.json()["secret"]

    def emitir_certificado(self, email, recurso_id, chave_publica_pem):
        """Assina, com a autoridade do bastion, o certificado que a pessoa usa no kubectl para aquele cluster.

        A chave privada não passa pelo bastion. O certificado leva o nome do cluster no rótulo e é revogado quando
        o acesso cai; enquanto isso, o papel com validade é o que deixa entrar.
        """
        pessoa = self.garantir_pessoa(email)
        r = self._pedir("POST", f"/users/{pessoa}/credentials/certificates",
                        json={"label": f"den-{recurso_id}", "public_key_pem": chave_publica_pem})
        return r.json()["certificate_pem"]

    def gravacao_da_sessao(self, sessao):
        """(formato, conteúdo) da gravação de uma sessão do bastion, ou None se ela não tem gravação."""
        protocolo = sessao.get("protocol")
        if protocolo in ("PostgreSQL", "MySQL"):
            return "consultas-v1", self.consultas_da_sessao(sessao["id"], sessao["started"]).encode()
        gravacoes = self.gravacoes(sessao["id"])
        if protocolo == "Kubernetes":
            return "kubernetes-v1", self.chamadas_ao_cluster(gravacoes, sessao["started"]).encode()
        telas = [g for g in gravacoes if g["kind"] == "Desktop"]
        if telas:
            return "tela-v1", self.gravacao_de_tela(telas[0]["id"]).encode()
        terminais = [g for g in gravacoes if g["kind"] == "Terminal"]
        if terminais:
            return "asciicast-v2", self.gravacao_em_asciicast(terminais[0]["id"]).encode()
        return None

    def gravacao_de_tela(self, gravacao_id):
        """A gravação de área de trabalho: os quadros da tela (PNG, com a posição e o tempo), um por linha em JSON.

        Como no terminal, vai só o que apareceu na tela: teclas e cliques da pessoa ficam de fora.
        """
        r = self._pedir("GET", f"/recordings/{gravacao_id}/data")
        linhas = [l for l in r.text.splitlines() if l.strip() and '_input"' not in l[:40]]
        return "".join(l + "\n" for l in linhas)

    def chamadas_ao_cluster(self, gravacoes, inicio):
        """A gravação de uma sessão de cluster: cada chamada à API (método, caminho e resposta), na ordem.

        Os corpos ficam de fora: a resposta de um `kubectl get secret` traz o segredo.
        """
        comeco = datetime.fromisoformat(inicio)
        chamadas = []
        for g in gravacoes:
            if g["kind"] != "Kubernetes":
                continue
            for linha in self._pedir("GET", f"/recordings/{g['id']}/data").text.splitlines():
                if not linha.strip():
                    continue
                item = json.loads(linha)
                # O bastion grava o endereço inteiro do cluster; para quem lê, basta o caminho da API.
                endereco = urlsplit(item.get("request_path", ""))
                caminho = endereco.path + (f"?{endereco.query}" if endereco.query else "")
                chamadas.append({"t": round(max((datetime.fromisoformat(item["timestamp"]) - comeco).total_seconds(), 0), 3),
                                 "metodo": item.get("request_method"), "caminho": caminho, "status": item.get("response_status")})
        chamadas.sort(key=lambda c: c["t"])
        return "".join(json.dumps(c, ensure_ascii=False) + "\n" for c in chamadas)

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
