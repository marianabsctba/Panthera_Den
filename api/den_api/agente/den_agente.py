#!/usr/bin/env python3
"""Agente do Panthera Den: privilégio mínimo na máquina Linux ou macOS (EPM). O Windows tem o seu: den-agente.ps1.

    den-agente instalar --den https://den.empresa --chave den_inst_...   registra a máquina e liga o agente
    den-agente rodar                                                     o serviço (o systemd chama este)
    den-agente estado                                                    o que o agente sabe agora
    den-agente desinstalar                                               devolve o sudo de quem ele tirou e sai
    den-elevar -m "motivo" comando [argumentos]                          pede ao Den para rodar um comando como root

A cada volta, o agente busca no Den a política da máquina e escreve o sudo a partir dela (conferido pelo visudo antes de
entrar). No modo aplicar, tira dos grupos sudo, wheel e admin quem não é exceção, e guarda de quem tirou para devolver.
Cada uso do sudo, permitido ou negado, vai para o Den, que guarda e põe na auditoria.

No macOS: o grupo de administrador é o admin (mudado pelo dseditgroup), o serviço é do launchd e quem pede é lido do
socket pelo LOCAL_PEERCRED. O sudo do macOS lê o /etc/sudoers.d e precisa gravar o log em JSON (sudo 1.9.4 ou mais novo).
Escrito pela documentação da Apple e do sudo, ainda sem teste numa máquina macOS de verdade.

Só usa a biblioteca padrão do Python 3.9 ou mais novo. Pede um sudo que grave o log em JSON (testado no 1.9.16, do Debian 13); se o visudo recusar, o erro aparece na console.
"""

import argparse
import fnmatch
import grp
import hashlib
import json
import os
import pwd
import re
import shutil
import socket
import ssl
import stat
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

VERSAO = "1.1"
MACOS = sys.platform == "darwin"
CONFIG = "/etc/den-agente/agente.json"
ESTADO = "/var/lib/den-agente/estado.json"
LOG_DO_SUDO = "/var/log/den-agente/sudo.log"
SUDOERS = "/etc/sudoers.d/zz-den-agente"
SOCKET = "/var/run/den-agente.sock" if MACOS else "/run/den-agente.sock"
INSTALADO = "/usr/local/sbin/den-agente"
ELEVAR = "/usr/local/bin/den-elevar"
UNIDADE = "/etc/systemd/system/den-agente.service"
# No macOS, o wheel só tem o root; quem administra a máquina está no admin.
GRUPOS_DE_ADMINISTRADOR = ("admin",) if MACOS else ("sudo", "wheel", "admin")
LAUNCHD = "/Library/LaunchDaemons/com.pantheraden.agente.plist"

# As mesmas conferências do Den, de novo aqui: o que entra no sudo passa pelas duas.
USUARIO = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")
CAMINHO = re.compile(r"^/[A-Za-z0-9._+/-]{1,200}$")
ARGUMENTO = re.compile(r"^[A-Za-z0-9._/@%+*?-]{1,200}$")
DATA_DO_SUDO = re.compile(r"^\d{14}Z$")
UUID = re.compile(r"^[0-9a-f-]{36}$")
BLOCO = re.compile(r'^    "(accept|reject)": \{$(.*?)^    \}', re.M | re.S)


def escrever(caminho, conteudo, modo=0o600):
    os.makedirs(os.path.dirname(caminho), exist_ok=True)
    novo = caminho + ".novo"
    with open(os.open(novo, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, modo), "w", encoding="utf-8") as f:
        f.write(conteudo)
    os.chmod(novo, modo)
    os.replace(novo, caminho)


def ler_json(caminho, padrao):
    try:
        with open(caminho, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return padrao


def sistema():
    if MACOS:
        try:
            nome = subprocess.run(["sw_vers", "-productName"], capture_output=True, text=True).stdout.strip()
            versao = subprocess.run(["sw_vers", "-productVersion"], capture_output=True, text=True).stdout.strip()
            return f"{nome or 'macOS'} {versao}".strip()[:200]
        except OSError:
            return "macOS"
    dados = {}
    try:
        with open("/etc/os-release", encoding="utf-8") as f:
            dados = dict(linha.rstrip().split("=", 1) for linha in f if "=" in linha)
    except OSError:
        pass
    return dados.get("PRETTY_NAME", "Linux").strip('"')[:200]


# ------------------------------------------------------------------ conversa com o Den

class Den:
    def __init__(self, config):
        self.endereco = config["den"].rstrip("/")
        self.credencial = config.get("credencial")
        self.contexto = ssl.create_default_context(cafile=config.get("ca") or None)

    def chamar(self, metodo, rota, corpo=None, autenticado=True):
        cabecalhos = {"Content-Type": "application/json", "User-Agent": f"den-agente/{VERSAO}"}
        if autenticado:
            cabecalhos["Authorization"] = f"Bearer {self.credencial}"
        pedido = urllib.request.Request(self.endereco + rota, method=metodo, headers=cabecalhos,
                                        data=None if corpo is None else json.dumps(corpo).encode())
        try:
            with urllib.request.urlopen(pedido, timeout=15, context=self.contexto) as r:
                return r.status, json.loads(r.read() or b"null")
        except urllib.error.HTTPError as erro:
            try:
                detalhe = json.loads(erro.read()).get("detail")
            except Exception:
                detalhe = None
            return erro.code, {"detail": detalhe if isinstance(detalhe, str) else f"o Den respondeu {erro.code}"}


# ------------------------------------------------------------------ o sudo

def programa_seguro(caminho):
    """O caminho real do programa, se só o root pode trocá-lo: o arquivo e cada pasta acima dele são do root e ninguém
    mais escreve neles. Senão, None: um programa que a própria pessoa pode trocar, aprovado, vira root na mão dela."""
    real = os.path.realpath(caminho)
    try:
        partes = [real] + [str(p) for p in Path(real).parents]
        for item in partes:
            info = os.stat(item)
            if info.st_uid != 0 or info.st_mode & 0o022:
                return None
        info = os.stat(real)
        if not stat.S_ISREG(info.st_mode):
            return None
    except OSError:
        return None
    return real


def resumo_do_programa(caminho):
    h = hashlib.sha256()
    with open(caminho, "rb") as f:
        for bloco in iter(lambda: f.read(1 << 20), b""):
            h.update(bloco)
    return h.hexdigest()


def linha_de_sudo(usuarios, comando, subprocessos, ate=None):
    """Uma linha do sudoers, ou None se algo não passar na conferência. O programa vai pelo caminho real e com o resumo
    dele: trocado o arquivo, a linha deixa de valer."""
    quem = []
    for u in usuarios:
        if u == "*":
            quem.append("ALL")
        elif USUARIO.match(u.removeprefix("%")):
            quem.append(u)
        else:
            return None
    partes = comando.split()
    if not partes or not CAMINHO.match(partes[0]) or not all(ARGUMENTO.match(a) for a in partes[1:]):
        return None
    real = programa_seguro(partes[0])
    if not real or not CAMINHO.match(real):
        return None
    partes[0] = f"sha256:{resumo_do_programa(real)} {real}"
    if len(partes) == 1:
        partes.append('""')  # sem argumentos quer dizer sem argumentos
    opcoes = ""
    if ate:
        if not DATA_DO_SUDO.match(ate):
            return None
        opcoes = f"NOTAFTER={ate} "
    etiquetas = "NOPASSWD:" + ("" if subprocessos else "NOEXEC:")
    return f"{', '.join(quem)} ALL=(root) {opcoes}{etiquetas} {' '.join(partes)}"


def sem_quebra(texto):
    return re.sub(r"[^\w .,()-]", "", texto)[:100]


def montar_sudoers(politica, removidos=()):
    linhas = ["# Escrito pelo agente do Panthera Den. Não edite: o agente reescreve a cada volta.",
              f"Defaults logfile={LOG_DO_SUDO}, log_format=json"]
    # No sudo vale a última linha que bate, e este arquivo vem depois dos outros. No modo aplicar, a negação geral vem
    # antes das regras do Den: o sudo de outra origem (grupo, cloud-init, conta direta, sessão aberta com o grupo antigo)
    # deixa de valer para todos, menos o root e as contas de exceção.
    if politica.get("modo") == "aplicar":
        fora = ["root"] + sorted(u for u in politica.get("excecoes", []) if USUARIO.match(u))
        linhas += ["ALL, " + ", ".join(f"!{u}" for u in fora) + " ALL=(ALL:ALL) !ALL"]
    else:
        for usuario in sorted({item.split(":", 1)[0] for item in removidos}):
            if USUARIO.match(usuario):
                linhas += [f"{usuario} ALL=(ALL:ALL) !ALL"]
    for r in politica.get("regras", []):
        linha = linha_de_sudo(r.get("usuarios", []), r.get("comando", ""), bool(r.get("subprocessos")))
        if linha:
            linhas += [f"# regra {sem_quebra(r.get('nome', ''))}", linha]
    for c in politica.get("concessoes", []):
        linha = linha_de_sudo([c.get("usuario", "")], c.get("comando", ""), False, c.get("ate", ""))
        if linha:
            linhas += [f"# pedido {sem_quebra(c.get('id', ''))}", linha]
    return "\n".join(linhas) + "\n"


def aplicar_sudoers(texto):
    """Escreve só se mudou, e só o que o visudo aceita. Devolve o resumo do que está valendo."""
    resumo = hashlib.sha256(texto.encode()).hexdigest()[:16]
    try:
        with open(SUDOERS, encoding="utf-8") as f:
            if f.read() == texto:
                return resumo
    except OSError:
        pass
    os.makedirs(os.path.dirname(LOG_DO_SUDO), mode=0o700, exist_ok=True)
    # Com ponto no nome, o sudo ignora o arquivo enquanto ele é conferido.
    provisorio = os.path.join(os.path.dirname(SUDOERS), ".den-agente.novo")
    with open(os.open(provisorio, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o440), "w", encoding="utf-8") as f:
        f.write(texto)
    conferencia = subprocess.run(["visudo", "-cf", provisorio], capture_output=True, text=True)
    if conferencia.returncode != 0:
        os.unlink(provisorio)
        raise RuntimeError("o visudo recusou a regra: " + (conferencia.stderr or conferencia.stdout).strip()[:300])
    os.chmod(provisorio, 0o440)
    os.replace(provisorio, SUDOERS)
    return resumo


def administradores():
    """Quem tem sudo permanente: os grupos de administrador e as contas com uid 0 além do root."""
    achados = set()
    for nome in GRUPOS_DE_ADMINISTRADOR:
        try:
            achados |= {f"{m}:{nome}" for m in grp.getgrnam(nome).gr_mem}
        except KeyError:
            pass
    achados |= {f"{p.pw_name}:uid0" for p in pwd.getpwall() if p.pw_uid == 0 and p.pw_name != "root"}
    return sorted(achados)


def mudar_grupo(usuario, grupo, entrar):
    if MACOS:
        comando = ["dseditgroup", "-o", "edit", "-a" if entrar else "-d", usuario, "-t", "user", grupo]
        return subprocess.run(comando, capture_output=True).returncode == 0
    comando = ["gpasswd", "-a" if entrar else "-d", usuario, grupo]
    if not shutil.which("gpasswd"):
        comando = ["adduser", usuario, grupo] if entrar else ["deluser", usuario, grupo]
    return subprocess.run(comando, capture_output=True).returncode == 0


def acertar_administradores(modo, excecoes, estado):
    """Modo aplicar: tira do grupo quem não é exceção. Modo observar (ou exceção nova): devolve o que tinha tirado."""
    removidos = set(estado.get("removidos", []))
    for item in sorted(removidos):
        usuario, grupo = item.split(":", 1)
        if modo != "aplicar" or usuario in excecoes:
            if mudar_grupo(usuario, grupo, True):
                removidos.discard(item)
    if modo == "aplicar":
        for item in administradores():
            usuario, grupo = item.split(":", 1)
            if grupo == "uid0" or usuario in excecoes or usuario == "root":
                continue
            if mudar_grupo(usuario, grupo, False):
                removidos.add(item)
    estado["removidos"] = sorted(removidos)


def devolver_tudo(estado):
    for item in estado.get("removidos", []):
        usuario, grupo = item.split(":", 1)
        mudar_grupo(usuario, grupo, True)
    estado["removidos"] = []
    for caminho in (SUDOERS,):
        try:
            os.unlink(caminho)
        except FileNotFoundError:
            pass


# ------------------------------------------------------------------ o log do sudo

def fim_do_ultimo_bloco():
    """Onde termina o último evento já escrito. Não é o fim do arquivo: o sudo apaga o fecho dele ao escrever o próximo."""
    try:
        tamanho = os.path.getsize(LOG_DO_SUDO)
        with open(LOG_DO_SUDO, "rb") as f:
            inicio = max(0, tamanho - 1024 * 1024)
            f.seek(inicio)
            fim = f.read().rfind(b"\n    }")
        return {"posicao": inicio + fim + len(b"\n    }") if fim >= 0 else 0, "inode": os.stat(LOG_DO_SUDO).st_ino}
    except FileNotFoundError:
        return {"posicao": 0, "inode": None}


def novos_eventos(estado):
    """Os usos do sudo desde a última leitura. O sudo reescreve o fim do arquivo a cada evento: lê de onde terminou o
    último bloco completo."""
    try:
        info = os.stat(LOG_DO_SUDO)
    except FileNotFoundError:
        return []
    posicao = estado.get("posicao", 0)
    if estado.get("inode") != info.st_ino or info.st_size < posicao:
        posicao = 0
    with open(LOG_DO_SUDO, "rb") as f:
        f.seek(posicao)
        texto = f.read(4 * 1024 * 1024).decode("utf-8", "replace")
    eventos, fim = [], 0
    for achado in BLOCO.finditer(texto):
        fim = achado.end()
        try:
            dados = json.loads("{" + achado.group(2) + "}")
        except ValueError:
            continue
        argumentos = dados.get("runargv") or []
        comando = " ".join([dados.get("command", "?")] + [str(a) for a in argumentos[1:]])
        eventos.append({"chave": str(dados.get("uuid", ""))[:80] or hashlib.sha256(achado.group(0).encode()).hexdigest()[:40],
                        "momento": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(dados.get("submit_time", {}).get("seconds", time.time()))),
                        "usuario": str(dados.get("submituser", "?"))[:64], "comando": comando[:2000],
                        "resultado": "permitido" if achado.group(1) == "accept" else "negado",
                        "motivo": dados.get("reason"), "fonte": dados.get("source", "")})
    estado["inode"], estado["posicao"] = info.st_ino, posicao + len(texto[:fim].encode("utf-8"))
    return eventos


def de_onde(evento, politica):
    """Qual regra ou pedido do Den liberou o comando. Uso liberado por outra linha do sudo é exceção ou é de fora."""
    if evento["resultado"] != "permitido":
        return None, None
    if not evento.get("fonte", "").startswith(SUDOERS + ":"):
        return ("excecao" if evento["usuario"] in politica.get("excecoes", []) else "fora"), None
    for c in politica.get("concessoes", []):
        if c.get("usuario") == evento["usuario"] and c.get("comando") == evento["comando"]:
            return "pedido", c.get("id")
    for r in politica.get("regras", []):
        if any(u in ("*", evento["usuario"]) or u.startswith("%") for u in r.get("usuarios", [])) and fnmatch.fnmatchcase(evento["comando"], r.get("comando", "")):
            return "regra", r.get("id")
    return "regra", None


# ------------------------------------------------------------------ den-elevar, pelo soquete local

class Agente:
    def __init__(self, config):
        self.config = config
        self.den = Den(config)
        self.estado = ler_json(ESTADO, {})
        self.politica = self.estado.get("politica") or {}
        self.acordar = threading.Event()
        self.pedidos_por_conta = {}
        self.trava = threading.Lock()

    def atender(self, conexao):
        """Quem pede é a conta que abriu a conexão (SO_PEERCRED), não o que ela escreve."""
        with conexao:
            conexao.settimeout(30)
            uid, gid = conta_do_outro_lado(conexao)
            dados = b""
            while not dados.endswith(b"\n") and len(dados) < 16384:
                parte = conexao.recv(4096)
                if not parte:
                    break
                dados += parte
            try:
                pedido = json.loads(dados)
                usuario = pwd.getpwuid(uid).pw_name
                grupos = sorted({grp.getgrgid(g).gr_name for g in os.getgrouplist(usuario, gid) if _existe_grupo(g)})
                resposta = self.responder(pedido, usuario, grupos)
            except Exception as erro:
                resposta = {"erro": f"o agente não entendeu o pedido ({type(erro).__name__})"}
            conexao.sendall(json.dumps(resposta).encode() + b"\n")

    def responder(self, pedido, usuario, grupos):
        if pedido.get("acao") == "pedir":
            # No máximo dez pedidos por minuto de cada conta: o soquete é aberto a todas.
            agora = time.monotonic()
            recentes = [t for t in self.pedidos_por_conta.get(usuario, []) if agora - t < 60]
            if len(recentes) >= 10:
                return {"erro": "Pedidos demais em pouco tempo. Espere um minuto."}
            self.pedidos_por_conta[usuario] = recentes + [agora]
            codigo, corpo = self.den.chamar("POST", "/api/v1/epm/pedidos", {"usuario": usuario, "grupos": grupos,
                                                                           "comando": str(pedido.get("comando", ""))[:400],
                                                                           "motivo": str(pedido.get("motivo", ""))[:1000]})
            if codigo == 409:
                return {"liberado": True, "mensagem": corpo.get("detail")}
            if codigo != 200:
                return {"erro": corpo.get("detail") or f"o Den respondeu {codigo}"}
            return self.pronto(corpo)
        if pedido.get("acao") == "ver" and UUID.match(str(pedido.get("id", ""))):
            codigo, corpo = self.den.chamar("GET", f"/api/v1/epm/pedidos/{pedido['id']}")
            if codigo != 200 or corpo.get("usuario") != usuario:
                return {"erro": "pedido não encontrado"}
            return self.pronto(corpo)
        return {"erro": "pedido inválido"}

    def pronto(self, pedido):
        """Aprovado no Den só serve quando já está escrito no sudo desta máquina: espera a volta que escreve."""
        if pedido.get("estado") == "aprovado":
            for _ in range(30):
                if any(c.get("id") == str(pedido["id"]) for c in self.politica.get("concessoes", [])) and self.estado.get("erro") is None:
                    return {**pedido, "pronto": True}
                self.acordar.set()
                time.sleep(0.5)
        return {**pedido, "pronto": False}

    def ouvir(self):
        try:
            os.unlink(SOCKET)
        except FileNotFoundError:
            pass
        servidor = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        servidor.bind(SOCKET)
        os.chmod(SOCKET, 0o666)
        servidor.listen(16)
        vagas = threading.BoundedSemaphore(16)

        def atender_com_vaga(conexao):
            try:
                self.atender(conexao)
            finally:
                vagas.release()

        while True:
            conexao, _ = servidor.accept()
            if not vagas.acquire(blocking=False):
                conexao.close()
                continue
            threading.Thread(target=atender_com_vaga, args=(conexao,), daemon=True).start()

    # -------------------------------------------------------------- a volta

    def volta(self):
        erro = None
        if not os.path.exists(CONFIG):
            # Desinstalado com o agente rodando: quem desinstalou já devolveu o que precisava.
            sys.exit(0)
        # Reinstalado com o agente rodando: passa a usar o registro novo.
        config = ler_json(CONFIG, self.config)
        if config.get("credencial") != self.config.get("credencial"):
            # O que estava na fila era do registro antigo; a leitura do log recomeça de onde a instalação marcou.
            self.config, self.den, self.estado = config, Den(config), ler_json(ESTADO, {})
        codigo, politica = self.den.chamar("GET", "/api/v1/epm/politica")
        if codigo == 410 and ler_json(CONFIG, {}).get("credencial") == self.config.get("credencial"):
            devolver_tudo(self.estado)
            self.guardar()
            print("O Den desligou esta máquina: o sudo de antes foi devolvido e o agente para.", flush=True)
            os.unlink(CONFIG)
            sys.exit(0)
        if codigo == 200:
            try:
                acertar_administradores(politica.get("modo"), set(politica.get("excecoes", [])), self.estado)
                self.estado["aplicada"] = aplicar_sudoers(montar_sudoers(politica, self.estado.get("removidos", [])))
                with self.trava:
                    self.politica = self.estado["politica"] = politica
            except Exception as falha:
                erro = str(falha)[:1000]
        else:
            # Sem o Den, a última regra continua valendo; o prazo de cada elevação está escrito no próprio sudo.
            erro = f"sem resposta do Den: {politica.get('detail') if isinstance(politica, dict) else codigo}"
        self.estado["erro"] = erro
        fila = self.estado.get("fila", [])
        for evento in novos_eventos(self.estado):
            evento["origem"], evento["origem_id"] = de_onde(evento, self.politica)
            fila.append(evento)
        fila = fila[-5000:]
        enviados = fila[:500]
        relato = {"sistema": sistema(), "versao": VERSAO, "aplicada": self.estado.get("aplicada"), "erro": erro,
                  "administradores": administradores(), "removidos": self.estado.get("removidos", []),
                  "eventos": [{k: v for k, v in e.items() if k != "fonte"} for e in enviados]}
        if self.den.chamar("POST", "/api/v1/epm/relato", relato)[0] == 200:
            fila = fila[len(enviados):]
        self.estado["fila"] = fila
        self.guardar()
        return politica.get("intervalo", 10) if codigo == 200 else 10

    def guardar(self):
        escrever(ESTADO, json.dumps(self.estado))

    def rodar(self):
        threading.Thread(target=self.ouvir, daemon=True).start()
        while True:
            try:
                intervalo = self.volta()
            except SystemExit:
                raise
            except Exception as falha:
                print(f"falha na volta: {falha}", file=sys.stderr, flush=True)
                intervalo = 10
            self.acordar.wait(max(2, min(int(intervalo), 300)))
            self.acordar.clear()


def conta_do_outro_lado(conexao):
    """A conta (uid, gid) do processo que abriu a conexão, dita pelo sistema."""
    if MACOS:
        # struct xucred: versão, uid, quantos grupos (short) e os grupos; o primeiro é o grupo principal.
        # SOL_LOCAL = 0 e LOCAL_PEERCRED = 1, de <sys/un.h>.
        formato = "IIh2x16I"
        dados = conexao.getsockopt(0, 1, struct.calcsize(formato))
        _, uid, _, gid, *_ = struct.unpack(formato, dados)
        return uid, gid
    _, uid, gid = struct.unpack("3i", conexao.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
    return uid, gid


def _existe_grupo(gid):
    try:
        grp.getgrgid(gid)
        return True
    except KeyError:
        return False


# ------------------------------------------------------------------ comandos

def instalar(args):
    if os.geteuid() != 0:
        sys.exit("Rode como root.")
    if not shutil.which("visudo"):
        sys.exit("Esta máquina não tem sudo instalado.")
    if not args.den.startswith("https://"):
        sys.exit("O endereço do Den precisa ser HTTPS: a política dele vira regra do sudo desta máquina.")
    config = {"den": args.den, "ca": args.ca}
    nome = args.nome or socket.gethostname().split(".")[0]
    # Reinstalar na mesma máquina: a credencial de agora prova que é ela, e o Den troca o registro sem recusar o nome.
    atual = ler_json(CONFIG, {}).get("credencial")
    codigo, corpo = Den(config).chamar("POST", "/api/v1/epm/registrar", {"chave": args.chave, "nome": nome, "sistema": sistema(), "versao": VERSAO,
                                                                        "credencial_atual": atual, "plataforma": "macos" if MACOS else "linux"},
                                       autenticado=False)
    if codigo != 201:
        sys.exit(f"O Den recusou o registro: {corpo.get('detail')}")
    config.update(credencial=corpo["credencial"], estacao_id=corpo["estacao_id"], nome=nome)
    escrever(CONFIG, json.dumps(config))
    # Registro novo, leitura do log desde agora: o que veio antes era de outro registro.
    estado = ler_json(ESTADO, {})
    estado.update(fila=[], **fim_do_ultimo_bloco())
    escrever(ESTADO, json.dumps(estado))
    proprio = os.path.realpath(__file__)
    os.makedirs(os.path.dirname(INSTALADO), exist_ok=True)
    os.makedirs(os.path.dirname(ELEVAR), exist_ok=True)
    if proprio != INSTALADO:
        shutil.copyfile(proprio, INSTALADO)
    os.chmod(INSTALADO, 0o755)
    if os.path.lexists(ELEVAR):
        os.unlink(ELEVAR)
    os.symlink(INSTALADO, ELEVAR)
    if not args.sem_servico and MACOS:
        escrever(LAUNCHD, f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.pantheraden.agente</string>
  <key>ProgramArguments</key><array><string>{sys.executable}</string><string>{INSTALADO}</string><string>rodar</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>/var/log/den-agente/agente.log</string>
</dict>
</plist>
""", 0o644)
        os.makedirs("/var/log/den-agente", mode=0o700, exist_ok=True)
        subprocess.run(["launchctl", "bootout", "system/com.pantheraden.agente"], capture_output=True)
        subprocess.run(["launchctl", "bootstrap", "system", LAUNCHD], check=True)
    elif not args.sem_servico and os.path.isdir("/run/systemd/system"):
        escrever(UNIDADE, f"""[Unit]
Description=Agente do Panthera Den (privilégio mínimo)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart={sys.executable} {INSTALADO} rodar
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
""", 0o644)
        subprocess.run(["systemctl", "daemon-reload"], check=True)
        subprocess.run(["systemctl", "enable", "--now", "den-agente"], check=True)
        subprocess.run(["systemctl", "restart", "den-agente"], check=True)
    print(f"Máquina {nome} registrada no Den. Os usuários pedem elevação com: den-elevar -m \"motivo\" comando")


def desinstalar(_):
    if os.geteuid() != 0:
        sys.exit("Rode como root.")
    estado = ler_json(ESTADO, {})
    devolver_tudo(estado)
    escrever(ESTADO, json.dumps(estado))
    if os.path.exists(UNIDADE):
        subprocess.run(["systemctl", "disable", "--now", "den-agente"])
        os.unlink(UNIDADE)
    if os.path.exists(LAUNCHD):
        subprocess.run(["launchctl", "bootout", "system/com.pantheraden.agente"], capture_output=True)
        os.unlink(LAUNCHD)
    for caminho in (CONFIG, ELEVAR):
        if os.path.lexists(caminho):
            os.unlink(caminho)
    print("Agente removido: o sudo de quem ele tinha tirado foi devolvido.")


def mostrar_estado(_):
    config, estado = ler_json(CONFIG, {}), ler_json(ESTADO, {})
    politica = estado.get("politica", {})
    print(json.dumps({"den": config.get("den"), "maquina": config.get("nome"), "modo": politica.get("modo"), "erro": estado.get("erro"),
                      "regras": len(politica.get("regras", [])), "elevacoes_aprovadas": len(politica.get("concessoes", [])),
                      "sudo_retirado_de": estado.get("removidos", []), "eventos_na_fila": len(estado.get("fila", []))},
                     ensure_ascii=False, indent=2))


def rodar(_):
    if os.geteuid() != 0:
        sys.exit("Rode como root.")
    while not os.path.exists(CONFIG):
        # Instalado sem registro (uma imagem pronta, por exemplo): espera o registro.
        time.sleep(5)
    Agente(ler_json(CONFIG, {})).rodar()


def conversar(pedido):
    cliente = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    cliente.settimeout(60)
    try:
        cliente.connect(SOCKET)
    except OSError:
        sys.exit("O agente do Den não está rodando nesta máquina.")
    with cliente:
        cliente.sendall(json.dumps(pedido).encode() + b"\n")
        dados = b""
        while not dados.endswith(b"\n"):
            parte = cliente.recv(4096)
            if not parte:
                break
            dados += parte
    return json.loads(dados or b"{}")


def elevar(argv):
    parser = argparse.ArgumentParser(prog="den-elevar", description="Pede ao Den para rodar um comando como root.")
    parser.add_argument("-m", "--motivo", help="por que você precisa (vai para quem aprova)")
    parser.add_argument("--sem-esperar", action="store_true", help="só faz o pedido e volta")
    parser.add_argument("--esperar", type=int, default=10, help="minutos esperando a aprovação (padrão 10)")
    parser.add_argument("comando", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    if not args.comando:
        parser.error("diga o comando")
    caminho = args.comando[0] if args.comando[0].startswith("/") else shutil.which(args.comando[0])
    if not caminho:
        sys.exit(f"Comando não encontrado: {args.comando[0]}")
    comando = " ".join([caminho] + args.comando[1:])
    motivo = args.motivo
    if not motivo and sys.stdin.isatty():
        motivo = input("Motivo: ").strip()
    if not motivo or len(motivo) < 3:
        sys.exit("Diga o motivo com -m (vai para quem aprova).")
    resposta = conversar({"acao": "pedir", "comando": comando, "motivo": motivo})
    if resposta.get("liberado"):
        os.execvp("sudo", ["sudo", "-n", caminho] + args.comando[1:])
    fim = time.monotonic() + args.esperar * 60
    avisou = False
    while True:
        if resposta.get("erro"):
            sys.exit(resposta["erro"])
        estado = resposta.get("estado")
        if estado == "aprovado" and resposta.get("pronto"):
            os.execvp("sudo", ["sudo", "-n", caminho] + args.comando[1:])
        if estado in ("negado", "vencido", "encerrado", "cancelado"):
            motivo_da_decisao = resposta.get("motivo_da_decisao")
            sys.exit(f"Pedido {estado}" + (f" por {resposta['decidido_por']}" if resposta.get("decidido_por") else "")
                     + (f": {motivo_da_decisao}" if motivo_da_decisao else "."))
        if args.sem_esperar or time.monotonic() > fim:
            print(f"Pedido {resposta.get('id')} {estado}. Quando for aprovado, rode o mesmo den-elevar de novo.")
            return
        if not avisou:
            print("Pedido enviado ao Den. Esperando a aprovação (Ctrl+C para de esperar; o pedido continua)...", flush=True)
            avisou = True
        time.sleep(3)
        resposta = conversar({"acao": "ver", "id": resposta.get("id")})


def principal():
    if os.path.basename(sys.argv[0]) == "den-elevar":
        return elevar(sys.argv[1:])
    parser = argparse.ArgumentParser(prog="den-agente", description="Agente do Panthera Den (privilégio mínimo).")
    sub = parser.add_subparsers(dest="acao", required=True)
    p = sub.add_parser("instalar", help="registra esta máquina no Den e liga o agente")
    p.add_argument("--den", required=True, help="endereço do Den, como https://den.empresa")
    p.add_argument("--chave", required=True, help="chave de instalação, criada na console")
    p.add_argument("--nome", help="nome da máquina no Den (padrão: o hostname)")
    p.add_argument("--ca", help="certificado da autoridade que assina o Den, se não for uma pública")
    p.add_argument("--sem-servico", action="store_true", help="não cria o serviço (systemd ou launchd)")
    p.set_defaults(funcao=instalar)
    sub.add_parser("rodar", help="o serviço").set_defaults(funcao=rodar)
    sub.add_parser("estado", help="o que o agente sabe agora").set_defaults(funcao=mostrar_estado)
    sub.add_parser("desinstalar", help="devolve o sudo de antes e remove o agente").set_defaults(funcao=desinstalar)
    p = sub.add_parser("elevar", help="o mesmo que den-elevar")
    p.add_argument("resto", nargs=argparse.REMAINDER)
    p.set_defaults(funcao=lambda a: elevar(a.resto))
    args = parser.parse_args()
    args.funcao(args)


if __name__ == "__main__":
    principal()
