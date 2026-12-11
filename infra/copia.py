#!/usr/bin/env python3
"""Cópia de segurança, ensaio e restauração de uma célula do Panthera Den.

    sudo /opt/panthera-den/venv/bin/python infra/copia.py chave                       gera o par de chaves (uma vez)
    sudo /opt/panthera-den/venv/bin/python infra/copia.py fazer                       faz uma cópia agora
    sudo /opt/panthera-den/venv/bin/python infra/copia.py conferir ARQUIVO --chave CHAVE
    sudo /opt/panthera-den/venv/bin/python infra/copia.py ensaiar ARQUIVO --chave CHAVE
    sudo /opt/panthera-den/venv/bin/python infra/copia.py restaurar ARQUIVO --chave CHAVE --confirmar

A cópia leva tudo o que a célula precisa para voltar: os bancos (Den, provedor e motor), o cofre (o retrato do Raft e, se
o cofre abre por chave estática, ela; com o HSM, a chave fica nele e a restauração precisa alcançar o mesmo HSM), o bastion (configuração, banco e gravações), a autoridade da borda e a configuração da instalação.
Sai cifrada para uma chave pública: a máquina consegue fazer a cópia, mas não abri-la. A chave privada fica fora dela,
com quem responde pela instalação, e só entra na hora de conferir, ensaiar ou restaurar.

O ensaio restaura a cópia em contêineres de lado, sem tocar na instalação, e confere: a trilha de cada organização
inteira e com a mesma cabeça de quando a cópia foi feita, as contagens, o cofre abrindo com a chave da cópia e
lendo uma senha, e o banco do bastion íntegro. A restauração faz o mesmo nesta máquina, no lugar da instalação.

Formato do arquivo: "DENCOPIA1", a chave pública efêmera (X25519) e pedaços de 1 MiB cifrados com AES-256-GCM, cada um
com o número dele no nonce e a marca de último pedaço autenticada: trocar a ordem, tirar ou cortar o fim não passa.
"""

import argparse
import base64
import contextlib
import datetime
import hashlib
import io
import json
import os
import secrets
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path

import psycopg
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

DESTINO = Path(os.getenv("DEN_DESTINO", "/opt/panthera-den"))
INFRA = Path(__file__).resolve().parent
MAGICA = b"DENCOPIA1\n"
PEDACO = 1 << 20
PROJETO = "panthera-den"
CONFIGURACAO = [".env", "Caddyfile", "docker-compose.yml", "keycloak", "bastion-kubernetes.crt", "cofre-recuperacao.json"]
TABELAS_CONTADAS = ["organizacoes", "identidades", "recursos", "concessoes", "auditoria", "gravacoes", "eventos_de_sessao", "eventos_de_elevacao"]


@contextlib.contextmanager
def ambiente_secreto(valores):
    """Um arquivo de ambiente só do root, para o docker --env-file: segredo em linha de comando aparece no ps para
    qualquer conta da máquina."""
    descritor, caminho = tempfile.mkstemp(prefix="den-amb-", dir="/run" if os.path.isdir("/run") else None)
    try:
        with os.fdopen(descritor, "w", encoding="utf-8") as f:
            f.write("".join(f"{k}={v}\n" for k, v in valores.items()))
        yield caminho
    finally:
        os.unlink(caminho)


def ler_env():
    with open(DESTINO / ".env", encoding="utf-8") as f:
        return dict(linha.rstrip("\n").split("=", 1) for linha in f if "=" in linha and not linha.startswith("#"))


def rodar(*comando, entrada=None, saida=None, aceitar_erro=False):
    r = subprocess.run(comando, input=entrada, stdout=saida if saida else subprocess.PIPE, stderr=subprocess.PIPE)
    if r.returncode and not aceitar_erro:
        raise RuntimeError(f"{' '.join(comando[:4])}: {r.stderr.decode(errors='replace').strip()[-500:]}")
    return r


def agora():
    return datetime.datetime.now(datetime.UTC)


def aviso(texto):
    print(texto, flush=True)


# ------------------------------------------------------------------ cifra

def _chave_simetrica(compartilhado, efemera, destinatario):
    return HKDF(hashes.SHA256(), 32, salt=efemera + destinatario, info=b"panthera-den copia 1").derive(compartilhado)


def _publica_bruta(chave):
    return chave.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class Cifrador:
    """Escreve no arquivo em pedaços cifrados. Só o fim() fecha: sem ele, a cópia não abre."""

    def __init__(self, arquivo, publica):
        destinatario = X25519PublicKey.from_public_bytes(publica)
        efemera = X25519PrivateKey.generate()
        efemera_publica = _publica_bruta(efemera.public_key())
        self.aead = AESGCM(_chave_simetrica(efemera.exchange(destinatario), efemera_publica, publica))
        self.arquivo, self.buffer, self.numero = arquivo, bytearray(), 0
        arquivo.write(MAGICA + efemera_publica)

    def _pedaco(self, dados, ultimo):
        marca = b"\x01" if ultimo else b"\x00"
        cifrado = self.aead.encrypt(self.numero.to_bytes(12, "big"), bytes(dados), marca)
        self.arquivo.write(marca + struct.pack(">I", len(cifrado)) + cifrado)
        self.numero += 1

    def write(self, dados):
        self.buffer += dados
        while len(self.buffer) >= PEDACO:
            self._pedaco(self.buffer[:PEDACO], False)
            del self.buffer[:PEDACO]
        return len(dados)

    def fim(self):
        self._pedaco(self.buffer, True)
        self.buffer = bytearray()


class Decifrador(io.RawIOBase):
    def __init__(self, arquivo, privada):
        if arquivo.read(len(MAGICA)) != MAGICA:
            raise ValueError("este arquivo não é uma cópia do Den")
        efemera = arquivo.read(32)
        chave = X25519PrivateKey.from_private_bytes(privada)
        self.aead = AESGCM(_chave_simetrica(chave.exchange(X25519PublicKey.from_public_bytes(efemera)), efemera, _publica_bruta(chave.public_key())))
        self.arquivo, self.buffer, self.numero, self.acabou = arquivo, b"", 0, False

    def readable(self):
        return True

    def _proximo(self):
        cabecalho = self.arquivo.read(5)
        if len(cabecalho) < 5:
            raise ValueError("a cópia está cortada: falta o fim")
        marca, tamanho = cabecalho[:1], struct.unpack(">I", cabecalho[1:])[0]
        cifrado = self.arquivo.read(tamanho)
        try:
            claro = self.aead.decrypt(self.numero.to_bytes(12, "big"), cifrado, marca)
        except Exception:
            raise ValueError("a cópia não confere com esta chave, ou foi alterada") from None
        self.numero += 1
        if marca == b"\x01":
            self.acabou = True
            if self.arquivo.read(1):
                raise ValueError("há dados depois do fim da cópia")
        return claro

    def readinto(self, destino):
        while not self.buffer and not self.acabou:
            self.buffer = self._proximo()
        n = min(len(destino), len(self.buffer))
        destino[:n] = self.buffer[:n]
        self.buffer = self.buffer[n:]
        return n


def ler_privada(caminho):
    for linha in Path(caminho).read_text(encoding="utf-8").splitlines():
        if linha.startswith("DEN-COPIA-PRIVADA-"):
            return base64.b64decode(linha.split("-", 3)[3])
    raise ValueError("arquivo de chave privada inválido")


# ------------------------------------------------------------------ assinatura
# A cifra usa a chave pública, que qualquer um pode ter: quem grava na pasta das cópias montaria uma cópia falsa, e a
# restauração a poria no lugar da instalação, como root. Então cada cópia sai assinada (Ed25519) com uma chave que só o
# root da máquina tem, e quem abre confere com a parte pública, que vai junto da chave privada, fora da máquina.
ASSINATURA = DESTINO / "copia-assinatura.key"


def _assinatura_publica(caminho_da_chave):
    for linha in Path(caminho_da_chave).read_text(encoding="utf-8").splitlines():
        if linha.startswith("DEN-COPIA-ASSINATURA-PUBLICA-"):
            return Ed25519PublicKey.from_public_bytes(base64.b64decode(linha.split("-", 4)[4]))
    return None


def assinar(arquivo):
    chave = Ed25519PrivateKey.from_private_bytes(base64.b64decode(ASSINATURA.read_text(encoding="utf-8").strip()))
    with open(os.open(f"{arquivo}.assinatura", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
        f.write(base64.b64encode(chave.sign(bytes.fromhex(_resumo(arquivo)))).decode() + "\n")


def conferir_assinatura(arquivo, caminho_da_chave, sem_assinatura=False):
    publica = _assinatura_publica(caminho_da_chave)
    if sem_assinatura:
        aviso("Atenção: abrindo sem conferir a assinatura (cópia de antes das assinaturas, ou chave sem a parte de assinatura).")
        return
    if not publica:
        raise ValueError("o arquivo da chave não tem a parte pública da assinatura (rode copia.py assinatura); para uma cópia antiga, use --sem-assinatura")
    try:
        assinatura = base64.b64decode(Path(f"{arquivo}.assinatura").read_text(encoding="utf-8").strip())
        publica.verify(assinatura, bytes.fromhex(_resumo(arquivo)))
    except FileNotFoundError:
        raise ValueError("a cópia não tem assinatura (o arquivo .assinatura ao lado dela)") from None
    except Exception:
        raise ValueError("a assinatura da cópia não confere: ela não foi feita por esta instalação, ou foi trocada") from None


def gerar_assinatura(args):
    """Gera a chave de assinatura (uma vez) e põe a parte pública no arquivo da chave privada indicado."""
    if not ASSINATURA.exists():
        chave = Ed25519PrivateKey.generate()
        with open(os.open(ASSINATURA, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
            f.write(base64.b64encode(chave.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                                         serialization.NoEncryption())).decode() + "\n")
    chave = Ed25519PrivateKey.from_private_bytes(base64.b64decode(ASSINATURA.read_text(encoding="utf-8").strip()))
    publica = base64.b64encode(chave.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
    if args.chave:
        texto = Path(args.chave).read_text(encoding="utf-8")
        if "DEN-COPIA-ASSINATURA-PUBLICA-" not in texto:
            Path(args.chave).write_text(texto.rstrip("\n") + f"\nDEN-COPIA-ASSINATURA-PUBLICA-{publica}\n", encoding="utf-8")
    aviso(f"Chave de assinatura pronta. A parte pública (vai junto da chave privada, fora da máquina): DEN-COPIA-ASSINATURA-PUBLICA-{publica}")


# ------------------------------------------------------------------ fazer

def _resumo(caminho):
    h = hashlib.sha256()
    with open(caminho, "rb") as f:
        for bloco in iter(lambda: f.read(1 << 20), b""):
            h.update(bloco)
    return h.hexdigest()


def _banco_admin(valores):
    opcoes = f"?{valores['DEN_BANCO_OPCOES']}" if valores.get("DEN_BANCO_OPCOES") else ""
    return psycopg.connect(f"postgresql://den_admin:{valores['BANCO_SENHA']}@{valores['DEN_BANCO_ENDERECO']}/den{opcoes}", autocommit=True)


def retrato_do_banco(con):
    """O que a restauração precisa reencontrar igual: a cabeça da trilha de cada organização, se ela está inteira (e onde
    quebra, se já estava quebrada: a cópia guarda a instalação como ela é, inclusive uma alteração que a cadeia pegou) e
    as contagens."""
    trilhas = {str(org): {"posicao": pos, "hash": h.hex(), "quebra": quebra or None} for org, pos, h, quebra in con.execute(
        """SELECT DISTINCT ON (organizacao_id) organizacao_id, posicao, hash,
                  (SELECT c.posicao || ' ' || c.motivo FROM den_conferir_auditoria(organizacao_id) c)
             FROM auditoria ORDER BY organizacao_id, posicao DESC""")}
    contagens = {t: con.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in TABELAS_CONTADAS}
    # Quem pode conectar em cada banco: a permissão é do banco, não das tabelas, e é a primeira que se perde numa restauração.
    for base, acl in con.execute("""SELECT datname, coalesce(datacl::text, '') FROM pg_database
                                     WHERE datname IN ('den', 'keycloak', 'openfga') ORDER BY datname"""):
        contagens[f"acesso ao banco {base}"] = ",".join(sorted(acl.strip("{}").split(",")))
    migracoes = [m for (m,) in con.execute("SELECT nome FROM migracoes ORDER BY nome")]
    return trilhas, contagens, migracoes


def _vault(endereco, metodo, rota, token, corpo=None):
    pedido = urllib.request.Request(f"{endereco}/v1/{rota}", method=metodo, data=corpo, headers={"X-Vault-Token": token})
    with urllib.request.urlopen(pedido, timeout=120) as r:
        return r.read()


def juntar(pasta, valores):
    """Tira as partes da instalação viva para a pasta (que só o root lê)."""
    (pasta / "banco").mkdir()
    primario = valores.get("DEN_BANCO_CONTEINER", "den-banco")
    rodar("docker", "exec", primario, "pg_dumpall", "-U", "den_admin", "--globals-only", saida=open(pasta / "banco/globais.sql", "wb"))
    for base in ("den", "keycloak", "openfga"):
        rodar("docker", "exec", primario, "pg_dump", "-U", "den_admin", "-Fc", "--create", "-d", base, saida=open(pasta / f"banco/{base}.dump", "wb"))
    (pasta / "cofre").mkdir()
    (pasta / "cofre/retrato.snap").write_bytes(_vault(valores["DEN_COFRE_ENDERECO"], "GET", "sys/storage/raft/snapshot", valores["DEN_COFRE_RAIZ"]))
    # Com o HSM, a chave do cofre não sai dele: a cópia leva só o retrato, que só abre com o mesmo HSM.
    if (DESTINO / "cofre/chave/abertura").exists():
        shutil.copy2(DESTINO / "cofre/chave/abertura", pasta / "cofre/abertura")
    # O bastion: a pasta inteira, com o banco dele copiado pela própria SQLite (consistente mesmo com ele rodando).
    shutil.copytree(DESTINO / "bastion", pasta / "bastion", ignore=shutil.ignore_patterns("*.sqlite3*", "db"))
    (pasta / "bastion/db").mkdir()
    for banco in (DESTINO / "bastion/db").glob("*.sqlite3"):
        origem, copia = sqlite3.connect(f"file:{banco}?mode=ro", uri=True), sqlite3.connect(pasta / "bastion/db" / banco.name)
        with copia:
            origem.backup(copia)
        origem.close()
        copia.close()
    (pasta / "borda").mkdir()
    rodar("docker", "cp", "den-borda:/data", "-", saida=open(pasta / "borda/dados.tar", "wb"))
    (pasta / "configuracao").mkdir()
    for nome in CONFIGURACAO:
        origem = DESTINO / nome
        if origem.is_dir():
            shutil.copytree(origem, pasta / "configuracao" / nome)
        elif origem.exists():
            (pasta / "configuracao" / nome).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(origem, pasta / "configuracao" / nome)


def fazer(args):
    valores = ler_env()
    publica = valores.get("DEN_COPIA_CHAVE_PUBLICA")
    if not publica:
        sys.exit("Gere a chave antes: copia.py chave")
    destino = Path(valores.get("DEN_COPIA_DESTINO", "/var/backups/panthera-den"))
    manter = int(valores.get("DEN_COPIA_MANTER", "14"))
    comecou = agora()
    destino.mkdir(parents=True, exist_ok=True)
    os.chmod(destino, 0o700)
    arquivo = destino / f"den-copia-{comecou:%Y%m%d-%H%M%S}.den"
    parcial = arquivo.with_suffix(".parcial")
    try:
        with tempfile.TemporaryDirectory(prefix="den-copia-", dir="/var/tmp") as temporaria:
            pasta = Path(temporaria)
            with _banco_admin(valores) as con:
                trilhas, contagens, migracoes = retrato_do_banco(con)
            juntar(pasta, valores)
            partes = {str(p.relative_to(pasta)): {"sha256": _resumo(p), "bytes": p.stat().st_size}
                      for p in sorted(pasta.rglob("*")) if p.is_file()}
            manifesto = {"formato": 1, "feita_em": comecou.isoformat(), "maquina": socket.gethostname(),
                         "versoes": {k: v for k, v in valores.items() if k.endswith("_VERSAO")}, "migracoes": migracoes,
                         "trilhas": trilhas, "contagens": contagens, "partes": partes,
                         "gravacoes_no_bastion": len(list((pasta / "bastion/recordings").glob("*"))),
                         "selo_do_cofre": "estatica" if (pasta / "cofre/abertura").exists() else "hsm"}
            (pasta / "manifesto.json").write_text(json.dumps(manifesto, indent=1), encoding="utf-8")
            with open(os.open(parcial, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as saida:
                cifrador = Cifrador(saida, base64.b64decode(publica))
                with tarfile.open(fileobj=cifrador, mode="w|gz") as tar:
                    tar.add(pasta / "manifesto.json", "manifesto.json")
                    for nome in sorted(partes):
                        tar.add(pasta / nome, nome)
                cifrador.fim()
                saida.flush()
                os.fsync(saida.fileno())
        os.replace(parcial, arquivo)
        if ASSINATURA.exists():
            assinar(arquivo)
        resumo = _resumo(arquivo)
        # Retenção: as mais novas ficam; as antigas saem só depois de a nova estar inteira no disco.
        for velha in sorted(destino.glob("den-copia-*.den"))[:-manter]:
            velha.unlink()
            Path(f"{velha}.assinatura").unlink(missing_ok=True)
        registrar(valores, "copia", comecou, True, str(arquivo), arquivo.stat().st_size, resumo,
                  {"organizacoes": len(trilhas), "contagens": contagens, "partes": len(partes)})
        aviso(f"Cópia feita: {arquivo} ({arquivo.stat().st_size // 1024} KiB), SHA-256 {resumo}")
    except Exception as erro:
        parcial.unlink(missing_ok=True)
        registrar(valores, "copia", comecou, False, None, None, None, {}, str(erro)[:1000])
        sys.exit(f"A cópia falhou: {erro}")


def registrar(valores, tipo, comecou, ok, arquivo, tamanho, resumo, detalhes, erro=None):
    try:
        with _banco_admin(valores) as con:
            con.execute("""INSERT INTO copias (tipo, comecou_em, ok, arquivo, tamanho, resumo, detalhes, erro)
                           VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
                        (tipo, comecou, ok, arquivo, tamanho, resumo, json.dumps(detalhes), erro))
    except Exception as falha:
        aviso(f"(não deu para registrar no banco: {falha})")


# ------------------------------------------------------------------ abrir e conferir

def abrir(arquivo, chave, pasta, sem_assinatura=False):
    """Confere a assinatura, decifra para a pasta e confere cada parte contra o manifesto. Devolve o manifesto."""
    conferir_assinatura(arquivo, chave, sem_assinatura)
    with open(arquivo, "rb") as f, tarfile.open(fileobj=io.BufferedReader(Decifrador(f, ler_privada(chave))), mode="r|gz") as tar:
        tar.extractall(pasta, filter="data")
    manifesto = json.loads((pasta / "manifesto.json").read_text(encoding="utf-8"))
    for nome, esperado in manifesto["partes"].items():
        caminho = pasta / nome
        if not caminho.is_file() or _resumo(caminho) != esperado["sha256"]:
            raise ValueError(f"a parte {nome} não confere com o manifesto")
    return manifesto


def conferir(args):
    with tempfile.TemporaryDirectory(prefix="den-conferir-", dir="/var/tmp") as temporaria:
        manifesto = abrir(args.arquivo, args.chave, Path(temporaria), args.sem_assinatura)
    aviso(f"Cópia íntegra: feita em {manifesto['feita_em']} na máquina {manifesto['maquina']}, {len(manifesto['partes'])} partes, "
          f"{len(manifesto['trilhas'])} organizações, {manifesto['contagens']['auditoria']} registros de auditoria.")


# ------------------------------------------------------------------ ensaio e restauração

def esperar(condicao, segundos, oque):
    fim = time.monotonic() + segundos
    while time.monotonic() < fim:
        try:
            if condicao():
                return
        except Exception:
            pass
        time.sleep(1)
    raise RuntimeError(f"{oque} não respondeu a tempo")


def restaurar_bancos(conteiner, pasta):
    executar = lambda *c, **k: rodar("docker", "exec", "-i", conteiner, *c, **k)  # noqa: E731
    # Os papéis com as senhas da cópia. O den_admin já existe (nasceu com o contêiner): o erro dele não importa.
    executar("psql", "-q", "-U", "den_admin", "-d", "postgres", entrada=(pasta / "banco/globais.sql").read_bytes(), aceitar_erro=True)
    for base in ("den", "keycloak", "openfga"):
        # O banco vem inteiro da cópia, com as permissões dele (quem pode conectar): o que o contêiner criou ao nascer sai.
        executar("psql", "-q", "-U", "den_admin", "-d", "postgres", "-c", f"DROP DATABASE IF EXISTS {base} WITH (FORCE)")
        executar("pg_restore", "-U", "den_admin", "--create", "-d", "postgres", "--exit-on-error", entrada=(pasta / f"banco/{base}.dump").read_bytes())


def conferir_banco(con, manifesto):
    """Cada trilha com a mesma cabeça e no mesmo estado da cópia (inteira, ou quebrada no mesmo ponto); as mesmas contagens."""
    trilhas, contagens, _ = retrato_do_banco(con)
    problemas = []
    for org, esperada in manifesto["trilhas"].items():
        achada = trilhas.get(org)
        if not achada:
            problemas.append(f"a trilha da organização {org} sumiu")
        elif (achada["posicao"], achada["hash"]) != (esperada["posicao"], esperada["hash"]):
            problemas.append(f"a trilha da organização {org} não termina onde terminava na cópia")
        elif achada["quebra"] != esperada["quebra"]:
            problemas.append(f"a trilha da organização {org} quebra em {achada['quebra']}, e na cópia {esperada['quebra'] or 'estava inteira'}")
    if set(trilhas) - set(manifesto["trilhas"]):
        problemas.append("apareceram trilhas que não estavam na cópia")
    diferentes = [k for k, v in manifesto["contagens"].items() if contagens.get(k) != v]
    if diferentes:
        problemas.append("diferente da cópia: " + "; ".join(f"{k} ({contagens.get(k)} aqui, {manifesto['contagens'][k]} na cópia)" for k in diferentes))
    return problemas, trilhas, contagens


def senha_para_conferir(con):
    """Um caminho do cofre que precisa existir: a senha de algum recurso gravado (sem ler o valor para a tela)."""
    linha = con.execute("""SELECT organizacao_id, id, tipo FROM recursos WHERE credencial_gravada_em IS NOT NULL
                            ORDER BY credencial_gravada_em DESC LIMIT 1""").fetchone()
    if not linha:
        return None
    return f"den/data/{'apps/' if linha[2] == 'segredo' else ''}{linha[0]}/{linha[1]}"


def restaurar_cofre(conteiner, pasta, raiz_da_copia, endereco="http://127.0.0.1:8200"):
    def bao(*c, token=None, **k):
        with ambiente_secreto({"BAO_ADDR": endereco, **({"BAO_TOKEN": token} if token else {})}) as arquivo:
            return rodar("docker", "exec", "--env-file", arquivo, conteiner, "bao", *c, **k)
    esperar(lambda: bao("status", "-format=json", aceitar_erro=True).stdout, 60, "o cofre")
    estado = json.loads(bao("status", "-format=json", aceitar_erro=True).stdout)
    token = None
    if not estado.get("initialized"):
        token = json.loads(bao("operator", "init", "-format=json", "-recovery-shares=1", "-recovery-threshold=1").stdout)["root_token"]
    esperar(lambda: not json.loads(bao("status", "-format=json", aceitar_erro=True).stdout)["sealed"], 60, "a abertura do cofre")
    rodar("docker", "cp", str(pasta / "cofre/retrato.snap"), f"{conteiner}:/tmp/retrato.snap")
    bao("operator", "raft", "snapshot", "restore", "-force", "/tmp/retrato.snap", token=token or raiz_da_copia)
    rodar("docker", "exec", conteiner, "rm", "-f", "/tmp/retrato.snap", aceitar_erro=True)
    # Depois do retrato, vale o cofre da cópia: a mesma chave de abertura e o token raiz de antes.
    esperar(lambda: bao("token", "lookup", "-format=json", token=raiz_da_copia).returncode == 0, 60, "o cofre restaurado")
    return bao


def _resumir(problemas):
    """Para o registro: os primeiros problemas e quantos mais. A lista inteira sai na tela de quem rodou."""
    if not problemas:
        return None
    return "; ".join(problemas[:5]) + (f"; e mais {len(problemas) - 5}" if len(problemas) > 5 else "")


def conferir_bastion(pasta, manifesto):
    problemas = []
    for banco in (pasta / "bastion/db").glob("*.sqlite3"):
        con = sqlite3.connect(banco)
        if con.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            problemas.append(f"o banco do bastion {banco.name} não está íntegro")
        con.close()
    if len(list((pasta / "bastion/recordings").glob("*"))) != manifesto["gravacoes_no_bastion"]:
        problemas.append("faltam gravações do bastion")
    with tarfile.open(pasta / "borda/dados.tar") as tar:
        if not any(n.endswith("caddy/pki/authorities/local/root.crt") for n in tar.getnames()):
            problemas.append("falta a autoridade da borda")
    return problemas


def ensaiar(args):
    """Restaura de lado, em contêineres que não falam com nada, e confere. A instalação não é tocada."""
    valores, comecou, sufixo = ler_env(), agora(), secrets.token_hex(3)
    banco_c, cofre_c = f"den-ensaio-banco-{sufixo}", f"den-ensaio-cofre-{sufixo}"
    problemas, detalhes = [], {}
    try:
        with tempfile.TemporaryDirectory(prefix="den-ensaio-", dir="/var/tmp") as temporaria:
            pasta = Path(temporaria)
            manifesto = abrir(args.arquivo, args.chave, pasta, args.sem_assinatura)
            copia_env = dict(l.split("=", 1) for l in (pasta / "configuracao/.env").read_text(encoding="utf-8").splitlines() if "=" in l and not l.startswith("#"))
            detalhes["feita_em"] = manifesto["feita_em"]
            aviso("Cópia aberta e conferida parte por parte. Subindo o banco do ensaio...")
            rodar("docker", "run", "-d", "--name", banco_c, "--network", "none", "-e", "POSTGRES_USER=den_admin", "-e",
                  f"POSTGRES_PASSWORD={secrets.token_hex(16)}", "-e", "POSTGRES_DB=den", "postgres:18")
            esperar(lambda: rodar("docker", "exec", banco_c, "pg_isready", "-q", "-U", "den_admin", "-d", "den", aceitar_erro=True).returncode == 0
                    and rodar("docker", "exec", banco_c, "psql", "-qAt", "-U", "den_admin", "-d", "den", "-c", "SELECT 1", aceitar_erro=True).returncode == 0,
                    120, "o banco do ensaio")
            restaurar_bancos(banco_c, pasta)
            # Sem rede, o banco do ensaio é consultado por dentro do contêiner, com o psql.
            def consultar(sql):
                return rodar("docker", "exec", banco_c, "psql", "-qAt", "-F", "\t", "-U", "den_admin", "-d", "den", "-c", sql).stdout.decode().rstrip(chr(10))
            con = _ConsultaPorPsql(consultar)
            achados, trilhas, contagens = conferir_banco(con, manifesto)
            problemas += achados
            detalhes.update(organizacoes=len(trilhas), auditoria=contagens["auditoria"], trilhas_quebradas=sum(1 for t in trilhas.values() if t["quebra"]))
            caminho = senha_para_conferir(con)
            com_hsm = manifesto.get("selo_do_cofre") == "hsm"
            aviso("Banco conferido. Subindo o cofre do ensaio, " + ("pelo HSM..." if com_hsm else "com a chave de abertura da cópia..."))
            config = pasta / "cofre-ensaio"
            (config / "chave").mkdir(parents=True)
            if com_hsm:
                sys.path.insert(0, str(INFRA))
                import selo_do_cofre
                selo = selo_do_cofre.bloco_hsm(valores)
                montagens = ["-e", f"BAO_HSM_PIN={valores['DEN_HSM_PIN']}", "-v", f"{selo_do_cofre.VOLUME_DO_HSM}:/var/lib/softhsm/tokens"]
            else:
                shutil.copy2(pasta / "cofre/abertura", config / "chave/abertura")
                os.chmod(config / "chave/abertura", 0o444)
                selo = 'seal "static" {\n  current_key_id = "den-1"\n  current_key = "file:///openbao/chave/abertura"\n}\n'
                montagens = []
            (config / "den.hcl").write_text(
                'storage "raft" {\n  path = "/openbao/file"\n  node_id = "den-ensaio"\n}\n'
                'listener "tcp" {\n  address = "127.0.0.1:8200"\n  tls_disable = true\n}\n' + selo +
                'api_addr = "http://127.0.0.1:8200"\ncluster_addr = "http://127.0.0.1:8201"\n', encoding="utf-8")
            os.chmod(config, 0o755)
            os.chmod(config / "chave", 0o755)
            # O cofre do ensaio não tem rede; com o HSM do laboratório, ele usa o mesmo token (num HSM de rede, a mesma rede dele).
            rodar("docker", "run", "-d", "--name", cofre_c, "--network", "none", "-v", f"{config}:/openbao/config:ro",
                  "-v", f"{config / 'chave'}:/openbao/chave:ro", *montagens, f"den-cofre:{valores['OPENBAO_VERSAO']}",
                  "server", "-config=/openbao/config/den.hcl")
            bao = restaurar_cofre(cofre_c, pasta, copia_env["DEN_COFRE_RAIZ"])
            if caminho and bao("read", "-format=json", caminho, token=copia_env["DEN_COFRE_RAIZ"], aceitar_erro=True).returncode != 0:
                problemas.append("o cofre restaurado não tem a senha de um recurso que o banco diz estar gravada")
            detalhes["senha_conferida"] = bool(caminho)
            detalhes["selo_do_cofre"] = "hsm" if com_hsm else "estatica"
            problemas += conferir_bastion(pasta, manifesto)
            detalhes["gravacoes_no_bastion"] = manifesto["gravacoes_no_bastion"]
    except Exception as erro:
        problemas.append(str(erro)[:500])
    finally:
        rodar("docker", "rm", "-f", banco_c, cofre_c, aceitar_erro=True)
    registrar(valores, "ensaio", comecou, not problemas, str(args.arquivo), None, None, detalhes, _resumir(problemas))
    if problemas:
        sys.exit("O ensaio encontrou problemas:\n- " + "\n- ".join(problemas))
    quebradas = detalhes["trilhas_quebradas"]
    aviso(f"Ensaio de restauração passou: {detalhes['organizacoes']} organizações com a trilha no mesmo estado e a mesma cabeça da cópia"
          f"{f' ({quebradas} já estavam quebradas na instalação, e continuam quebradas no mesmo ponto)' if quebradas else ''}, "
          f"{detalhes['auditoria']} registros de auditoria, cofre aberto "
          f"{'pelo HSM' if detalhes.get('selo_do_cofre') == 'hsm' else 'com a chave da cópia'}"
          f"{' e lendo a senha de um recurso' if detalhes.get('senha_conferida') else ''}, bastion íntegro.")


class _ConsultaPorPsql:
    """O mínimo da conexão do psycopg que conferir_banco usa, por cima do psql de dentro do contêiner."""

    def __init__(self, consultar):
        self.consultar = consultar

    def execute(self, sql, parametros=()):
        for p in parametros:
            sql = sql.replace("%s", "'" + str(p).replace("'", "''") + "'", 1)
        linhas = [l.split("\t") for l in self.consultar(sql).splitlines() if l]
        return _Linhas([tuple(_valor(c) for c in l) for l in linhas])


class _Linhas(list):
    def fetchone(self):
        return self[0] if self else None


def _valor(texto):
    if texto.startswith("\\x"):
        return bytes.fromhex(texto[2:])
    return int(texto) if texto.isdigit() else texto


def restaurar(args):
    """Desastre: põe a cópia no lugar da instalação desta máquina e sobe tudo de novo."""
    if not args.confirmar:
        sys.exit("A restauração apaga o banco, o cofre, o bastion e a borda desta máquina e põe os da cópia no lugar. "
                 "Rode de novo com --confirmar.")
    compose = ["docker", "compose", "--env-file", str(DESTINO / ".env"), "-p", PROJETO, "-f", str(DESTINO / "docker-compose.yml")]
    with tempfile.TemporaryDirectory(prefix="den-restaurar-", dir="/var/tmp") as temporaria:
        pasta = Path(temporaria)
        manifesto = abrir(args.arquivo, args.chave, pasta, args.sem_assinatura)
        aviso(f"Cópia de {manifesto['feita_em']} aberta e conferida. Parando a instalação...")
        rodar("bash", "-c", "systemctl stop 'den-*' 2>/dev/null; true")
        if (DESTINO / "docker-compose.yml").exists() and (DESTINO / ".env").exists():
            rodar(*compose, "down", aceitar_erro=True)
        DESTINO.mkdir(parents=True, exist_ok=True)
        os.chmod(DESTINO, 0o711)
        for nome in CONFIGURACAO:
            origem, alvo = pasta / "configuracao" / nome, DESTINO / nome
            # O que roda como root (o compose) e a borda vêm do código desta máquina, não da cópia.
            if nome in ("docker-compose.yml", "Caddyfile"):
                origem = INFRA / nome
            if not origem.exists():
                continue
            if alvo.is_dir():
                shutil.rmtree(alvo)
            alvo.parent.mkdir(parents=True, exist_ok=True)
            (shutil.copytree if origem.is_dir() else shutil.copy2)(origem, alvo)
        os.chmod(DESTINO / ".env", 0o600)
        # Na restauração o nó 1 volta como primário e o 2 se refaz como reserva, seja qual for o papel deles na cópia.
        _definir_no_env({"DEN_BANCO_1_PAPEL": "primario", "DEN_BANCO_2_PAPEL": "reserva", "DEN_BANCO_CONTEINER": "den-banco",
                         "DEN_BANCO_ENDERECO": f"127.0.0.1:{ler_env().get('DEN_BANCO_PORTA', '5455')}"})
        rodar("chown", "-R", "1000:0", str(DESTINO / "keycloak"))
        (DESTINO / "cofre/chave").mkdir(parents=True, exist_ok=True)
        if (pasta / "cofre/abertura").exists():
            shutil.copy2(pasta / "cofre/abertura", DESTINO / "cofre/chave/abertura")
            os.chmod(DESTINO / "cofre/chave/abertura", 0o400)
        # O cofre volta com o selo da cópia: o HSM (que precisa ser o mesmo, e é preservado aqui) ou a chave estática.
        _definir_no_env({"DEN_COFRE_SELO_ATUAL": manifesto.get("selo_do_cofre", "estatica")})
        rodar("docker", "build", "-q", "--build-arg", f"OPENBAO_VERSAO={ler_env()['OPENBAO_VERSAO']}", "-t",
              f"den-cofre:{ler_env()['OPENBAO_VERSAO']}", str(INFRA / "cofre"))
        rodar("python3.12", str(INFRA / "selo_do_cofre.py"), "configurar")
        rodar("chown", "-R", "100:1000", str(DESTINO / "cofre"))
        os.chmod(DESTINO / "cofre/chave", 0o700)
        if (DESTINO / "bastion").exists():
            shutil.rmtree(DESTINO / "bastion")
        shutil.copytree(pasta / "bastion", DESTINO / "bastion")
        rodar("chown", "-R", "1000:1000", str(DESTINO / "bastion"))
        aviso("Configuração e bastion no lugar. Recriando o banco e o cofre...")
        for volume in ("den-banco", "den-banco-2", "den-cofre", "den-cofre-2", "den-cofre-3", "den-borda-dados"):
            rodar("docker", "volume", "rm", "-f", f"{PROJETO}_{volume}", aceitar_erro=True)
        rodar(*compose, "up", "-d", "banco")
        esperar(lambda: rodar("docker", "exec", "den-banco", "psql", "-qAt", "-U", "den_admin", "-d", "keycloak", "-c", "SELECT 1",
                              aceitar_erro=True).returncode == 0, 180, "o banco")
        restaurar_bancos("den-banco", pasta)
        rodar(*compose, "up", "-d", "cofre")
        valores = ler_env()
        restaurar_cofre("den-cofre", pasta, valores["DEN_COFRE_RAIZ"])
        rodar(*compose, "create", "borda")
        rodar("docker", "cp", "-", "den-borda:/", entrada=(pasta / "borda/dados.tar").read_bytes())
    aviso("Banco, cofre e borda restaurados. Subindo o resto pelo instalador...")
    # O instalador reescreve o endereço a partir do --dominio: vai o da cópia, ou a instalação mudaria de endereço.
    dominio = valores["DEN_ENDERECO_PUBLICO"].removeprefix("https://")
    rodar("bash", str(INFRA / "subir.sh"), "--dominio", dominio, saida=sys.stdout)
    with _banco_admin(valores) as con:
        problemas, trilhas, contagens = conferir_banco(con, manifesto)
    registrar(valores, "ensaio", agora(), not problemas, str(args.arquivo), None, None,
              {"restauracao": True, "organizacoes": len(trilhas), "auditoria": contagens["auditoria"]}, _resumir(problemas))
    if problemas:
        sys.exit("Restaurado, mas a conferência achou problemas:\n- " + "\n- ".join(problemas))
    aviso(f"Restauração concluída: {len(trilhas)} organizações com a trilha no mesmo estado e a mesma cabeça da cópia.")


# ------------------------------------------------------------------ chave

def _definir_no_env(valores):
    linhas = [l for l in (DESTINO / ".env").read_text(encoding="utf-8").splitlines() if l.split("=", 1)[0] not in valores]
    (DESTINO / ".env").write_text("\n".join(linhas + [f"{k}={v}" for k, v in valores.items()]) + "\n", encoding="utf-8")


def gerar_chave(args):
    valores = ler_env()
    if valores.get("DEN_COPIA_CHAVE_PUBLICA") and not args.trocar:
        sys.exit("Esta instalação já tem chave de cópia. Para trocar (as cópias antigas continuam abrindo só com a chave antiga), use --trocar.")
    privada = X25519PrivateKey.generate()
    bruta = privada.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    publica = base64.b64encode(_publica_bruta(privada.public_key())).decode()
    caminho = DESTINO / "copia-chave-privada.txt"
    with open(os.open(caminho, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
        f.write("Chave privada das cópias de segurança do Panthera Den. Sem ela nenhuma cópia abre: guarde fora desta máquina\n"
                "(cofre de senhas da equipe, envelope lacrado) e apague daqui.\n"
                f"DEN-COPIA-PRIVADA-{base64.b64encode(bruta).decode()}\n")
    linhas = [l for l in (DESTINO / ".env").read_text(encoding="utf-8").splitlines() if not l.startswith("DEN_COPIA_CHAVE_PUBLICA=")]
    (DESTINO / ".env").write_text("\n".join(linhas + [f"DEN_COPIA_CHAVE_PUBLICA={publica}"]) + "\n", encoding="utf-8")
    gerar_assinatura(argparse.Namespace(chave=caminho))
    aviso(f"Chave gerada. A privada está em {caminho}: tire desta máquina e apague o arquivo. A pública ficou no .env.")


def main():
    if os.geteuid() != 0:
        sys.exit("Rode como root.")
    parser = argparse.ArgumentParser(prog="copia.py", description="Cópia de segurança e restauração do Panthera Den.")
    sub = parser.add_subparsers(dest="acao", required=True)
    p = sub.add_parser("chave", help="gera o par de chaves das cópias")
    p.add_argument("--trocar", action="store_true")
    p.set_defaults(funcao=gerar_chave)
    sub.add_parser("fazer", help="faz uma cópia agora").set_defaults(funcao=fazer)
    p = sub.add_parser("assinatura", help="gera a chave de assinatura das cópias e põe a parte pública no arquivo da chave privada")
    p.add_argument("--chave", type=Path, help="o arquivo da chave privada, para acrescentar a parte pública da assinatura")
    p.set_defaults(funcao=gerar_assinatura)
    for nome, funcao, ajuda in (("conferir", conferir, "abre a cópia e confere cada parte"),
                                ("ensaiar", ensaiar, "restaura de lado e confere, sem tocar na instalação"),
                                ("restaurar", restaurar, "põe a cópia no lugar da instalação desta máquina")):
        p = sub.add_parser(nome, help=ajuda)
        p.add_argument("arquivo", type=Path)
        p.add_argument("--chave", required=True, type=Path, help="arquivo com a chave privada")
        p.add_argument("--sem-assinatura", action="store_true", help="abre cópia antiga, de antes das assinaturas")
        if nome == "restaurar":
            p.add_argument("--confirmar", action="store_true")
        p.set_defaults(funcao=funcao)
    args = parser.parse_args()
    try:
        args.funcao(args)
    except (ValueError, tarfile.TarError, OSError) as erro:
        sys.exit(f"Não deu: {erro}")


if __name__ == "__main__":
    main()
