"""Troca a senha de uma conta num servidor Linux, por SSH, com a própria senha atual. Sem root e sem agente.

A chave do servidor é conferida contra a que o bastion já conhece: o rotacionador não entra num servidor
que o bastion não reconheceria. A senha nunca vai na linha de comando: o `passwd` a recebe pelo terminal.
"""

import base64
import hashlib
import io
import re
import secrets
import string
import time

import paramiko
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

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


def e_chave(credencial):
    return credencial.lstrip().startswith("-----BEGIN ")


def carregar_chave(texto):
    """A chave privada (OpenSSH ou PEM, sem frase) como o paramiko a usa. Chave com frase ou de outro formato é recusada."""
    for tipo in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            return tipo.from_private_key(io.StringIO(texto.strip() + "\n"))
        except paramiko.PasswordRequiredException:
            raise ValueError("a chave tem frase: grave a chave sem frase (o cofre já a protege)") from None
        except (paramiko.SSHException, ValueError):
            continue
    raise ValueError("não é uma chave privada SSH em formato OpenSSH ou PEM")


def chave_publica(texto, comentario=None):
    """A linha do authorized_keys da chave privada."""
    chave = carregar_chave(texto)
    return f"{chave.get_name()} {chave.get_base64()}" + (f" {comentario}" if comentario else "")


def impressao(linha):
    """A impressão digital SHA256 de uma linha de chave pública, como o ssh-keygen -l mostra."""
    corpo = base64.b64decode(linha.split()[1])
    return "SHA256:" + base64.b64encode(hashlib.sha256(corpo).digest()).decode().rstrip("=")


def nova_chave():
    """Um par Ed25519 novo: a chave privada no formato OpenSSH."""
    privada = ed25519.Ed25519PrivateKey.generate()
    return privada.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()).decode()


def entrar(host, porta, usuario, senha, conhecidas, tempo=15, tentativas=3):
    """Servidor ocupado às vezes derruba a conexão antes do aperto de mão (o limite de conexões novas do sshd): isso
    se tenta de novo na hora, algumas vezes. Senha recusada ou chave estranha, não: é falha de verdade.

    A credencial do cofre é a senha ou a chave privada da conta (quando começa por "-----BEGIN")."""
    chave = carregar_chave(senha) if e_chave(senha) else None
    for tentativa in range(1, tentativas + 1):
        cliente = paramiko.SSHClient()
        cliente.set_missing_host_key_policy(_ConfereChave(conhecidas))
        try:
            cliente.connect(host, porta, usuario, None if chave else senha, pkey=chave, allow_agent=False, look_for_keys=False,
                            timeout=tempo, auth_timeout=tempo, banner_timeout=tempo)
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


def _rodar_sem_segredo(cliente, script):
    """Roda um script de shell que não leva segredo (só chaves públicas) e falha se ele não sair com 0."""
    _, saida, erro = cliente.exec_command(script, timeout=30)
    status = saida.channel.recv_exit_status()
    if status != 0:
        raise RuntimeError(f"o servidor recusou a mudança no authorized_keys (saída {status}): {erro.read().decode('utf-8', 'replace')[-200:]!r}")


def trocar_chave(host, porta, usuario, atual, nova, conhecidas, comentario="panthera-den"):
    """Troca a chave da conta no authorized_keys: põe a nova, confere entrando com ela, e só então tira a antiga, entrando
    com a nova. As outras chaves do arquivo ficam como estão. O arquivo é reescrito no lugar (mesmo dono e permissões)."""
    linha_nova = chave_publica(nova, comentario)
    corpo_nova = linha_nova.split()[1]
    corpo_atual = chave_publica(atual).split()[1]
    poe = ('set -e; umask 077; d="$HOME/.ssh"; f="$d/authorized_keys"; mkdir -p "$d"; touch "$f"; '
           f"grep -qF '{corpo_nova}' \"$f\" || printf '%s\\n' '{linha_nova}' >> \"$f\"")
    tira = ('set -e; umask 077; f="$HOME/.ssh/authorized_keys"; '
            f"grep -qF '{corpo_nova}' \"$f\"; "
            't="$(mktemp "$f.den.XXXXXX")"; '
            f"grep -vF '{corpo_atual}' \"$f\" > \"$t\" || true; "
            'cat "$t" > "$f"; rm -f "$t"')
    with entrar(host, porta, usuario, atual, conhecidas) as cliente:
        _rodar_sem_segredo(cliente, poe)
    with entrar(host, porta, usuario, nova, conhecidas) as cliente:
        _rodar_sem_segredo(cliente, tira)
    # A antiga não pode mais entrar.
    try:
        with entrar(host, porta, usuario, atual, conhecidas, tentativas=1):
            pass
    except paramiko.AuthenticationException:
        return linha_nova
    raise RuntimeError("a chave antiga ainda entra: confira se ela está em outro arquivo de chaves do servidor")


def chaves_conhecidas(lista_do_bastion, host, porta):
    return {(k["key_type"], k["key_base64"]) for k in lista_do_bastion if k["host"] == host and int(k["port"]) == int(porta)}

