"""Equipamento de rede com Cisco IOS ou IOS-XE: troca da senha local de uma conta e descoberta das contas, por SSH.

O Den entra com a própria conta do equipamento (a do cofre), pela sessão interativa como uma pessoa faria, e só segue
com a chave do equipamento que o bastion conhece. A conta precisa entrar já no modo privilegiado (privilege 15): o Den
não guarda o enable secret.

A troca mantém o nível de privilégio da conta: lê a linha dela na configuração em uso, grava a mesma linha com a senha
nova (secret, que o equipamento cifra), grava a configuração (write memory) e só então confere que a senha nova entra e a
antiga não. Senha com caractere que o IOS trata de outro jeito (? ou espaço) não é usada: a senha sai só de letras e números.
"""

import re
import secrets
import string
import time

import paramiko

from den_trabalhador import troca

PROMPT = re.compile(r"(?m)^[A-Za-z0-9._-]+(\(config[^)]*\))?[>#] ?$")
INVALIDO = re.compile(r"% ?(Invalid input|Incomplete command|Ambiguous command|Access denied)")
ALFABETO = string.ascii_letters + string.digits


def nova_senha(tamanho=32):
    while True:
        senha = "".join(secrets.choice(ALFABETO) for _ in range(tamanho))
        if any(c.islower() for c in senha) and any(c.isupper() for c in senha) and any(c.isdigit() for c in senha):
            return senha


class Console:
    """A sessão interativa no equipamento, de prompt em prompt."""

    def __init__(self, cliente, tempo=20):
        self.cliente, self.tempo = cliente, tempo
        self.canal = cliente.invoke_shell(width=200, height=1000)
        self.ultimo_prompt = self._ler()[1]
        self.comando("terminal length 0")

    def _ler(self):
        limite, lido = time.monotonic() + self.tempo, ""
        while time.monotonic() < limite:
            if self.canal.recv_ready():
                lido += self.canal.recv(65536).decode(errors="replace")
                achado = None
                for achado in PROMPT.finditer(lido):
                    pass
                if achado and achado.end() >= len(lido.rstrip("\r\n")):
                    return lido[:achado.start()], achado.group(0).strip()
            elif self.canal.exit_status_ready():
                break
            else:
                time.sleep(0.05)
        raise TimeoutError("o equipamento não devolveu o prompt")

    def comando(self, linha):
        self.canal.sendall((linha + "\r").encode())
        texto, self.ultimo_prompt = self._ler()
        # A primeira linha é o eco do próprio comando.
        texto = texto.replace("\r", "").split("\n", 1)[1] if "\n" in texto else ""
        if INVALIDO.search(texto):
            raise RuntimeError(f"o equipamento recusou o comando: {linha.split(' secret ')[0]}")
        return texto

    @property
    def privilegiado(self):
        return self.ultimo_prompt.endswith("#")

    def fechar(self):
        try:
            self.canal.sendall(b"end\rexit\r")
        except OSError:
            pass
        self.cliente.close()


def entrar(host, porta, usuario, senha, conhecidas):
    return Console(troca.entrar(host, porta, usuario, senha, conhecidas))


def _linha_da_conta(console, usuario):
    for linha in console.comando(f"show running-config | include ^username {re.escape(usuario)} ").splitlines():
        partes = linha.split()
        if len(partes) > 2 and partes[0] == "username" and partes[1] == usuario:
            return partes
    return None


def trocar(host, porta, usuario, atual, nova, conhecidas):
    if not re.fullmatch(r"[A-Za-z0-9]+", nova):
        raise ValueError("a senha nova do equipamento tem de ser só de letras e números")
    console = entrar(host, porta, usuario, atual, conhecidas)
    try:
        if not console.privilegiado:
            raise RuntimeError("a conta do Den entra no equipamento sem privilege 15: dê a ela privilege 15 para a troca")
        partes = _linha_da_conta(console, usuario)
        if not partes:
            raise RuntimeError("a conta do Den não é uma conta local do equipamento (username na configuração)")
        privilegio = partes[partes.index("privilege") + 1] if "privilege" in partes else "1"
        console.comando("configure terminal")
        console.comando(f"username {usuario} privilege {privilegio} secret {nova}")
        console.comando("end")
        gravado = console.comando("write memory")
        if "[OK]" not in gravado:
            raise RuntimeError("o equipamento não confirmou a gravação da configuração (write memory)")
    finally:
        console.fechar()
    entrar(host, porta, usuario, nova, conhecidas).fechar()
    try:
        entrar(host, porta, usuario, atual, conhecidas).fechar()
    except paramiko.AuthenticationException:
        return
    raise RuntimeError("a senha antiga ainda entra no equipamento depois da troca")


def contas(host, porta, usuario, senha, conhecidas):
    """As contas locais do equipamento: privilege 15 é administração; o enable secret também aparece."""
    console = entrar(host, porta, usuario, senha, conhecidas)
    try:
        if not console.privilegiado:
            raise RuntimeError("a conta do Den entra no equipamento sem privilege 15: ela não lê a configuração")
        texto = console.comando("show running-config | include ^username |^enable ")
    finally:
        console.fechar()
    encontradas = []
    for linha in texto.splitlines():
        partes = linha.split()
        if len(partes) > 1 and partes[0] == "username":
            nivel = int(partes[partes.index("privilege") + 1]) if "privilege" in partes else 1
            motivos = ["privilege 15 (administração do equipamento)"] if nivel >= 15 else []
            encontradas.append({"nome": partes[1], "login": partes[1], "tipo": "usuario", "privilegiada": bool(motivos), "motivos": motivos,
                                "detalhes": {"privilegio": nivel, "cifra": "secret" if "secret" in partes else "password"}})
        elif partes[:2] == ["enable", "secret"] or partes[:2] == ["enable", "password"]:
            encontradas.append({"nome": "enable", "login": "enable", "tipo": "segredo", "privilegiada": True,
                                "motivos": ["enable secret: leva qualquer conta ao modo privilegiado"], "detalhes": {"cifra": partes[1]}})
    return encontradas
