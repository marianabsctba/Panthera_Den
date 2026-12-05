"""Clientes do ITSM (Jira e ServiceNow): conferir se um chamado existe e está aberto, e escrever nele.

Só o que o Den usa, pela API REST de cada um, com usuário e token (no Jira, o token de API da conta; no ServiceNow,
a senha de uma conta de integração). Na dúvida, o chamado não serve: sem resposta do ITSM, o pedido não passa.
"""

import httpx

from den_trabalhador import destinos

# Situações do ServiceNow que querem dizer "acabou" (com os nomes que a tabela devolve em display_value).
FECHADOS_NO_SERVICENOW = {"closed", "canceled", "cancelled", "resolved", "closed complete", "closed incomplete", "closed skipped", "review"}


def endereco_valido(endereco):
    """HTTPS para fora, nunca para dentro desta máquina ou da rede interna (den_trabalhador.destinos)."""
    return destinos.conferir_url(endereco) is None


class Jira:
    def __init__(self, endereco, usuario, token, tempo=10):
        self.http = httpx.Client(base_url=endereco.rstrip("/"), auth=(usuario, token), timeout=tempo, headers={"Accept": "application/json"})

    def conferir(self, chave):
        r = self.http.get(f"/rest/api/3/issue/{chave}", params={"fields": "summary,status"})
        if r.status_code == 404:
            return {"existe": False, "aberto": False}
        r.raise_for_status()
        campos = r.json()["fields"]
        situacao = campos["status"]["name"]
        return {"existe": True, "aberto": campos["status"]["statusCategory"]["key"] != "done", "titulo": campos.get("summary"), "situacao": situacao}

    def comentar(self, chave, texto):
        # O Jira Cloud (v3) recebe o comentário no formato de documento dele.
        corpo = {"body": {"type": "doc", "version": 1, "content": [{"type": "paragraph", "content": [{"type": "text", "text": texto}]}]}}
        self.http.post(f"/rest/api/3/issue/{chave}/comment", json=corpo).raise_for_status()


class ServiceNow:
    def __init__(self, endereco, usuario, senha, tabela="change_request", tempo=10):
        self.http = httpx.Client(base_url=endereco.rstrip("/"), auth=(usuario, senha), timeout=tempo, headers={"Accept": "application/json"})
        self.tabela = tabela

    def _achar(self, numero):
        r = self.http.get(f"/api/now/table/{self.tabela}", params={
            "sysparm_query": f"number={numero}", "sysparm_display_value": "true", "sysparm_limit": "1",
            "sysparm_fields": "number,sys_id,state,short_description"})
        r.raise_for_status()
        resultado = r.json().get("result") or []
        return resultado[0] if resultado else None

    def conferir(self, numero):
        item = self._achar(numero)
        if not item:
            return {"existe": False, "aberto": False}
        estado = str(item.get("state", ""))
        return {"existe": True, "aberto": estado.lower() not in FECHADOS_NO_SERVICENOW, "titulo": item.get("short_description"), "situacao": estado}

    def comentar(self, numero, texto):
        item = self._achar(numero)
        if not item:
            raise LookupError(f"o chamado {numero} não existe mais no ServiceNow")
        # Nota de trabalho: fica no histórico do chamado, visível para quem atende, não para quem abriu.
        self.http.patch(f"/api/now/table/{self.tabela}/{item['sys_id']}", json={"work_notes": texto}).raise_for_status()


def cliente(integracao, segredo):
    config = integracao["config"]
    # Conferido de novo a cada uso: o nome pode passar a resolver para dentro depois de aceito.
    motivo = destinos.conferir_url(config["endereco"])
    if motivo:
        raise PermissionError(motivo)
    if integracao["tipo"] == "jira":
        return Jira(config["endereco"], config["usuario"], segredo)
    return ServiceNow(config["endereco"], config["usuario"], segredo, config.get("tabela", "change_request"))
