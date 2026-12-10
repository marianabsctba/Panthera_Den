"""Simulador de equipamento com o dialeto do Cisco IOS / IOS-XE, só para o laboratório do Panthera Den.

Não é o IOS. Imita o que o Den usa de um roteador ou switch: login por senha no SSH, modo usuário (>) e privilegiado
(#), enable, terminal length, show version, show running-config (com | include), configure terminal, username ...
privilege N secret, no username, enable secret, hostname, end e write memory. As senhas ficam cifradas como no tipo 9
do IOS (scrypt), a configuração em uso fica na memória e a gravada (startup-config) em /dados.

Na primeira partida, ou quando o laboratório põe um /dados/recomecar.json, a configuração gravada é a desse arquivo.
"""

import base64
import hashlib
import json
import os
import re
import secrets
import socket
import threading

import paramiko

DADOS = "/dados"
GRAVADA = f"{DADOS}/startup-config.json"
RECOMECAR = f"{DADOS}/recomecar.json"
CHAVE = f"{DADOS}/chave_ssh"
TRAVA = threading.Lock()
INVALIDO = "% Invalid input detected at '^' marker."
PALAVRAS = ["enable", "disable", "configure", "terminal", "show", "running-config", "startup-config", "version", "write", "memory",
            "copy", "length", "exit", "end", "logout", "quit", "username", "privilege", "secret", "password", "no", "hostname", "include"]
ARGUMENTO_DEPOIS = {"username", "secret", "password", "hostname", "include", "privilege", "length"}


def _b64(dados):
    return base64.b64encode(dados, b"./").decode().rstrip("=")


def cifrar(senha):
    sal = secrets.token_bytes(10)
    return f"$9${_b64(sal)}${_b64(hashlib.scrypt(senha.encode(), salt=sal, n=16384, r=1, p=1, dklen=32))}"


def confere(senha, cifrada):
    try:
        _, _, sal, valor = cifrada.split("$")
        sal = base64.b64decode(sal + "=" * (-len(sal) % 4), b"./")
        return secrets.compare_digest(_b64(hashlib.scrypt(senha.encode(), salt=sal, n=16384, r=1, p=1, dklen=32)), valor)
    except ValueError:
        return False


def _carregar():
    if os.path.exists(RECOMECAR):
        with open(RECOMECAR) as arquivo:
            inicial = json.load(arquivo)
        config = {"hostname": inicial.get("hostname", "den-lab-rtr1"), "enable": cifrar(inicial["enable"]),
                  "usuarios": {nome: {"privilegio": c["privilegio"], "secret": cifrar(c["senha"])} for nome, c in inicial["usuarios"].items()}}
        _gravar(config)
        os.remove(RECOMECAR)
        return config
    with open(GRAVADA) as arquivo:
        return json.load(arquivo)


def _gravar(config):
    with open(GRAVADA + ".novo", "w") as arquivo:
        json.dump(config, arquivo)
    os.replace(GRAVADA + ".novo", GRAVADA)


EM_USO = _carregar()


def _texto(config):
    linhas = ["!", "version 17.9", "service password-encryption", f"hostname {config['hostname']}", "!",
              f"enable secret 9 {config['enable']}", "!"]
    linhas += [f"username {nome} privilege {c['privilegio']} secret 9 {c['secret']}" for nome, c in sorted(config["usuarios"].items())]
    linhas += ["!", "line vty 0 4", " login local", " transport input ssh", "!", "end"]
    corpo = "\r\n".join(linhas)
    return f"Building configuration...\r\n\r\nCurrent configuration : {len(corpo)} bytes\r\n{corpo}"


def _expandir(palavras):
    """As abreviações do IOS (conf t, sh run, wr mem): cada palavra de comando que começa um só comando conhecido."""
    saida, anterior = [], None
    for palavra in palavras:
        if anterior not in ARGUMENTO_DEPOIS and palavra.lower() not in PALAVRAS:
            candidatos = [p for p in PALAVRAS if p.startswith(palavra.lower())]
            if len(candidatos) == 1:
                palavra = candidatos[0]
        saida.append(palavra)
        anterior = palavra.lower()
    return saida


class Sessao:
    def __init__(self, canal, usuario, privilegio, interativa):
        self.canal, self.usuario, self.privilegio, self.interativa = canal, usuario, privilegio, interativa
        self.configurando = False
        self.depois_do_cr = False

    def prompt(self):
        nome = EM_USO["hostname"]
        return f"{nome}(config)#" if self.configurando else f"{nome}{'#' if self.privilegio >= 15 else '>'}"

    def escrever(self, texto):
        if texto:
            self.canal.sendall(texto.replace("\r\n", "\n").replace("\n", "\r\n").encode())

    def ler_linha(self, eco=True):
        linha = b""
        while True:
            dado = self.canal.recv(1)
            if not dado:
                raise EOFError
            if dado == b"\n" and self.depois_do_cr and not linha:
                # O \n que vem logo depois do \r não é outra linha.
                self.depois_do_cr = False
                continue
            if dado in (b"\r", b"\n"):
                self.depois_do_cr = dado == b"\r"
                if self.interativa:
                    self.escrever("\r\n")
                return linha.decode(errors="replace")
            self.depois_do_cr = False
            if dado in (b"\x7f", b"\x08"):
                if linha:
                    linha = linha[:-1]
                    if eco and self.interativa:
                        self.escrever("\b \b")
                continue
            if dado == b"\x1a":  # Ctrl-Z
                return "end"
            linha += dado
            if eco and self.interativa:
                self.canal.sendall(dado)

    def executar(self, linha):
        """Devolve o texto da resposta, ou None para encerrar."""
        comando, _, filtro = linha.partition(" | ")
        palavras = _expandir(comando.split())
        if not palavras:
            return ""
        texto = self.no_config(palavras) if self.configurando else self.no_exec(palavras)
        if texto and filtro:
            partes = _expandir(filtro.split())
            if partes[0] == "include" and len(partes) > 1:
                try:
                    padrao = re.compile(" ".join(partes[1:]))
                except re.error:
                    return INVALIDO
                texto = "\r\n".join(l for l in texto.split("\r\n") if padrao.search(l))
        return texto

    def no_exec(self, p):
        if p[0] in ("exit", "logout", "quit"):
            return None
        if p == ["terminal", "length"] or (p[:2] == ["terminal", "length"] and len(p) == 3):
            return ""
        if p[:2] == ["show", "version"]:
            return ("Cisco IOS XE Software, Version 17.09.04a (dialeto simulado)\r\n"
                    "Panthera Den - simulador de laboratorio, NAO e um equipamento Cisco\r\n"
                    f"{EM_USO['hostname']} uptime is 1 day\r\n")
        if p == ["enable"]:
            if self.privilegio >= 15:
                return ""
            self.escrever("Password: ")
            senha = self.ler_linha(eco=False)
            with TRAVA:
                certa = confere(senha, EM_USO["enable"])
            if certa:
                self.privilegio = 15
                return ""
            return "% Access denied"
        if p == ["disable"]:
            self.privilegio = 1
            return ""
        if self.privilegio < 15:
            return INVALIDO
        if p[:2] == ["show", "running-config"]:
            with TRAVA:
                return _texto(EM_USO)
        if p[:2] == ["show", "startup-config"]:
            with TRAVA, open(GRAVADA) as arquivo:
                return _texto(json.load(arquivo))
        if p == ["configure", "terminal"]:
            self.configurando = True
            return "Enter configuration commands, one per line.  End with CNTL/Z."
        if p in (["write"], ["write", "memory"], ["copy", "running-config", "startup-config"]):
            with TRAVA:
                _gravar(EM_USO)
            return "Building configuration...\r\n[OK]"
        return INVALIDO

    def no_config(self, p):
        if p[0] in ("end", "exit"):
            self.configurando = False
            return ""
        with TRAVA:
            if p[0] == "hostname" and len(p) == 2:
                EM_USO["hostname"] = p[1]
                return ""
            if p[:2] == ["no", "username"] and len(p) == 3:
                EM_USO["usuarios"].pop(p[2], None)
                return ""
            if p[:2] == ["enable", "secret"] and len(p) in (3, 4):
                EM_USO["enable"] = self._segredo(p[2:])
                return "" if EM_USO["enable"] else INVALIDO
            if p[0] == "username" and len(p) >= 4:
                nome, resto, privilegio = p[1], p[2:], 1
                if resto[0] == "privilege":
                    if len(resto) < 4 or not resto[1].isdigit() or not 0 <= int(resto[1]) <= 15:
                        return INVALIDO
                    privilegio, resto = int(resto[1]), resto[2:]
                if resto[0] not in ("secret", "password"):
                    return INVALIDO
                cifrada = self._segredo(resto[1:])
                if not cifrada:
                    return INVALIDO
                EM_USO["usuarios"][nome] = {"privilegio": privilegio, "secret": cifrada}
                return ""
        return INVALIDO

    @staticmethod
    def _segredo(resto):
        if len(resto) == 2 and resto[0] == "9" and resto[1].startswith("$9$"):
            return resto[1]
        if len(resto) == 2 and resto[0] == "0":
            return cifrar(resto[1])
        if len(resto) == 1 and resto[0] not in ("0", "9"):
            return cifrar(resto[0])
        return None

    def rodar(self, comando=None):
        if comando is not None:
            texto = self.executar(comando)
            self.escrever((texto or "") + "\r\n")
            return
        self.escrever("\r\n")
        while True:
            self.escrever(self.prompt())
            texto = self.executar(self.ler_linha())
            if texto is None:
                return
            if texto:
                self.escrever(texto + "\r\n")


class Servidor(paramiko.ServerInterface):
    def __init__(self):
        self.pronto = threading.Event()
        self.usuario = self.privilegio = self.comando = None
        self.interativa = False

    def check_channel_request(self, tipo, canal_id):
        return paramiko.OPEN_SUCCEEDED if tipo == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def get_allowed_auths(self, usuario):
        return "password"

    def check_auth_password(self, usuario, senha):
        with TRAVA:
            conta = EM_USO["usuarios"].get(usuario)
        if conta and confere(senha, conta["secret"]):
            self.usuario, self.privilegio = usuario, conta["privilegio"]
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_channel_pty_request(self, *args):
        self.interativa = True
        return True

    def check_channel_shell_request(self, canal):
        self.pronto.set()
        return True

    def check_channel_exec_request(self, canal, comando):
        self.comando = comando.decode(errors="replace")
        self.pronto.set()
        return True

    def check_channel_env_request(self, *args):
        return True

    def check_channel_window_change_request(self, *args):
        return True


def atender(conexao, chave):
    transporte = paramiko.Transport(conexao)
    transporte.local_version = "SSH-2.0-Cisco-1.25"
    transporte.add_server_key(chave)
    servidor = Servidor()
    try:
        transporte.start_server(server=servidor)
        canal = transporte.accept(30)
        if canal is None or not servidor.pronto.wait(30):
            return
        try:
            Sessao(canal, servidor.usuario, servidor.privilegio, servidor.interativa).rodar(servidor.comando)
        except (EOFError, OSError):
            pass
        canal.send_exit_status(0)
        canal.close()
    except (paramiko.SSHException, EOFError, OSError):
        pass
    finally:
        transporte.close()


def main():
    if not os.path.exists(CHAVE):
        paramiko.RSAKey.generate(3072).write_private_key_file(CHAVE)
    chave = paramiko.RSAKey.from_private_key_file(CHAVE)
    escuta = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    escuta.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    escuta.bind(("0.0.0.0", 22))
    escuta.listen(50)
    print(f"simulador IOS de laboratório pronto ({EM_USO['hostname']})", flush=True)
    while True:
        conexao, _ = escuta.accept()
        threading.Thread(target=atender, args=(conexao, chave), daemon=True).start()


if __name__ == "__main__":
    main()
