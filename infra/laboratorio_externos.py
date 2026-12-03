"""Sistemas de fora, de laboratório: Jira, ServiceNow, o coletor HTTP do Splunk, um webhook e um receptor de syslog.

Só o pedaço das APIs que o Den usa, para testar as integrações sem conta em nenhum deles. Guarda em memória tudo o
que recebe; GET /_recebidos mostra, e POST /_chamados cria chamados para o teste. Só biblioteca padrão.

    python3 laboratorio_externos.py      (HTTP na 8080, syslog TCP na 1514; credenciais nas variáveis de ambiente)
"""

import base64
import json
import os
import re
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USUARIO = os.environ.get("LAB_USUARIO", "den")
TOKEN = os.environ.get("LAB_TOKEN", "token")
BASICA = "Basic " + base64.b64encode(f"{USUARIO}:{TOKEN}".encode()).decode()
trava = threading.Lock()
recebidos = {"jira": [], "servicenow": [], "hec": [], "coletor": [], "webhook": [], "syslog": []}
# Jira: chave -> (situação, categoria); ServiceNow: número -> (sys_id, estado)
jira = {}
servicenow = {}


def guardar(onde, item):
    with trava:
        recebidos[onde].append(item)


class Http(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def _responder(self, codigo, corpo=None):
        dados = json.dumps(corpo if corpo is not None else {}).encode()
        self.send_response(codigo)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(dados)))
        self.end_headers()
        self.wfile.write(dados)

    def _corpo(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def do_GET(self):
        if self.path == "/_recebidos":
            with trava:
                return self._responder(200, recebidos)
        m = re.fullmatch(r"/rest/api/3/issue/([A-Z][A-Z0-9]*-\d+)(\?.*)?", self.path)
        if m:
            if self.headers.get("Authorization") != BASICA:
                return self._responder(401, {"errorMessages": ["sem autorização"]})
            if m.group(1) not in jira:
                return self._responder(404, {"errorMessages": ["Issue does not exist"]})
            situacao, categoria = jira[m.group(1)]
            return self._responder(200, {"key": m.group(1), "fields": {"summary": f"Chamado {m.group(1)}",
                                                                       "status": {"name": situacao, "statusCategory": {"key": categoria}}}})
        m = re.fullmatch(r"/api/now/table/(change_request|incident)\?(.*)", self.path)
        if m:
            if self.headers.get("Authorization") != BASICA:
                return self._responder(401, {"error": {"message": "User Not Authenticated"}})
            numero = re.search(r"number%3D([A-Z0-9]+)|number=([A-Z0-9]+)", m.group(2))
            numero = numero and (numero.group(1) or numero.group(2))
            if numero in servicenow:
                sys_id, estado = servicenow[numero]
                return self._responder(200, {"result": [{"number": numero, "sys_id": sys_id, "state": estado,
                                                         "short_description": f"Mudança {numero}"}]})
            return self._responder(200, {"result": []})
        self._responder(404)

    def do_POST(self):
        corpo = self._corpo()
        if self.path == "/_chamados":
            dados = json.loads(corpo)
            for chave, (situacao, categoria) in dados.get("jira", {}).items():
                jira[chave] = (situacao, categoria)
            for numero, estado in dados.get("servicenow", {}).items():
                servicenow[numero] = (f"sys{numero.lower()}", estado)
            return self._responder(201)
        m = re.fullmatch(r"/rest/api/3/issue/([A-Z][A-Z0-9]*-\d+)/comment", self.path)
        if m:
            if self.headers.get("Authorization") != BASICA:
                return self._responder(401)
            guardar("jira", {"chave": m.group(1), "corpo": json.loads(corpo)})
            return self._responder(201, {"id": str(len(recebidos["jira"]))})
        if self.path == "/services/collector/event":
            if self.headers.get("Authorization") != f"Splunk {TOKEN}":
                return self._responder(403, {"text": "Invalid token", "code": 4})
            texto = corpo.decode()
            decodificador, i = json.JSONDecoder(), 0
            while i < len(texto):
                while i < len(texto) and texto[i].isspace():
                    i += 1
                if i >= len(texto):
                    break
                item, i = decodificador.raw_decode(texto, i)
                guardar("hec", item)
            return self._responder(200, {"text": "Success", "code": 0})
        if self.path == "/coletor":
            if self.headers.get("Authorization") != f"Bearer {TOKEN}":
                return self._responder(401)
            for item in json.loads(corpo):
                guardar("coletor", item)
            return self._responder(200)
        if self.path == "/webhook":
            guardar("webhook", {"assinatura": self.headers.get("X-Den-Assinatura"), "corpo": corpo.decode()})
            return self._responder(200)
        self._responder(404)

    def do_PATCH(self):
        corpo = self._corpo()
        m = re.fullmatch(r"/api/now/table/(change_request|incident)/(\w+)", self.path)
        if m:
            if self.headers.get("Authorization") != BASICA:
                return self._responder(401)
            guardar("servicenow", {"tabela": m.group(1), "sys_id": m.group(2), "corpo": json.loads(corpo)})
            return self._responder(200, {"result": {"sys_id": m.group(2)}})
        self._responder(404)


class Syslog(socketserver.StreamRequestHandler):
    """Syslog por TCP, com o tamanho antes de cada mensagem (RFC 6587)."""

    def handle(self):
        while True:
            tamanho = b""
            while (c := self.rfile.read(1)) not in (b" ", b""):
                tamanho += c
            if not tamanho:
                return
            guardar("syslog", self.rfile.read(int(tamanho)).decode("utf-8", "replace"))


class SyslogTCP(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    threading.Thread(target=SyslogTCP(("0.0.0.0", 1514), Syslog).serve_forever, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", 8080), Http).serve_forever()
