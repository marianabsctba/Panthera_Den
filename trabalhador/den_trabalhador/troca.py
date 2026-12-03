"""Troca a senha de uma conta num servidor Linux, por SSH, com a própria senha atual. Sem root e sem agente.

A chave do servidor é conferida contra a que o bastion já conhece: o rotacionador não entra num servidor
que o bastion não reconheceria. A senha nunca vai na linha de comando: o `passwd` a recebe pelo terminal.
"""

import re
import secrets
import string
import time

import paramiko

ALFABETO = string.ascii_letters + string.digits + "-_.,+=@%"
PROMPT = re.compile(r"(?i)(current|old|new|retype|re-enter|again|\(current\)).{0,40}password[^:]*:\s*$|password:\s*$")
FALHA = re.compile(r"(?i)(authentication token manipulation error|bad password|incorrect|failure|too similar|too short|unchanged)")


class ServidorDesconhecido(Exception):
    pass


def nova_senha(tamanho=32):
    while True:
        senha = "".join(secrets.choice(ALFABETO) for _ in range(tamanho))
        if (any(c.islower() for c in senha) and any(c.isupper() for c in senha) and any(c.isdigit() for c in senha)
                and any(not c.isalnum() for c in senha)):
            return senha


class _ConfereChave(paramiko.MissingHostKeyPolicy):
    def __init__(self, conhecidas):
        self.conhecidas = conhecidas

    def missing_host_key(self, cliente, nome, chave):
        if (chave.get_name(), chave.get_base64()) not in self.conhecidas:
            raise ServidorDesconhecido(f"a chave do servidor {nome} não é a que o bastion conhece")


def entrar(host, porta, usuario, senha, conhecidas, tempo=15, tentativas=3):
    """Servidor ocupado às vezes derruba a conexão antes do aperto de mão (o limite de conexões novas do sshd): isso
    se tenta de novo na hora, algumas vezes. Senha recusada ou chave estranha, não: é falha de verdade."""
    for tentativa in range(1, tentativas + 1):
        cliente = paramiko.SSHClient()
        cliente.set_missing_host_key_policy(_ConfereChave(conhecidas))
        try:
            cliente.connect(host, porta, usuario, senha, allow_agent=False, look_for_keys=False, timeout=tempo, auth_timeout=tempo,
                            banner_timeout=tempo)
            return cliente
        except (paramiko.AuthenticationException, ServidorDesconhecido):
            cliente.close()
            raise
        except (paramiko.SSHException, EOFError, ConnectionResetError):
            cliente.close()
            if tentativa == tentativas:
                raise
            time.sleep(tentativa * 2)


def _esperar_prompt(canal, lido, desde, tempo=30):
    """Lê até aparecer um pedido de senha depois da posição `desde`. Devolve (texto lido, onde o prompt terminou)."""
    limite = time.monotonic() + tempo
    while time.monotonic() < limite:
        if canal.recv_ready():
            lido += canal.recv(4096).decode("utf-8", "replace")
            if PROMPT.search(lido[desde:]):
                return lido, len(lido)
        elif canal.exit_status_ready():
            break
        else:
            time.sleep(0.05)
    raise RuntimeError(f"o servidor não pediu a senha como esperado: {lido[-120:]!r}")


def trocar(host, porta, usuario, atual, nova, conhecidas):
    """Troca e confere entrando com a nova. Qualquer coisa fora do esperado é falha, e a senha atual continua valendo."""
    with entrar(host, porta, usuario, atual, conhecidas) as cliente:
        canal = cliente.get_transport().open_session()
        canal.set_combine_stderr(True)
        canal.get_pty()
        canal.exec_command("LC_ALL=C passwd")
        lido, onde = "", 0
        for resposta in (atual, nova, nova):
            lido, onde = _esperar_prompt(canal, lido, onde)
            canal.send(resposta + "\n")
        limite = time.monotonic() + 30
        while not canal.exit_status_ready() and time.monotonic() < limite:
            if canal.recv_ready():
                lido += canal.recv(4096).decode("utf-8", "replace")
            time.sleep(0.05)
        while canal.recv_ready():
            lido += canal.recv(4096).decode("utf-8", "replace")
        status = canal.recv_exit_status() if canal.exit_status_ready() else None
        if status != 0 or FALHA.search(lido):
            raise RuntimeError(f"o servidor recusou a senha nova (saída {status}): {lido[-160:]!r}")
    # Só vale se a senha nova abre o servidor.
    with entrar(host, porta, usuario, nova, conhecidas):
        pass


def chaves_conhecidas(lista_do_bastion, host, porta):
    return {(k["key_type"], k["key_base64"]) for k in lista_do_bastion if k["host"] == host and int(k["port"]) == int(porta)}

