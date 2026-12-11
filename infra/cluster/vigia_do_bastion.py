"""Vigia do bastion, em cada máquina completa de uma célula em várias máquinas (infra/cluster/subir.sh).

O bastion (Warpgate) guarda o estado num SQLite e não roda em duas máquinas ao mesmo tempo. Então ele roda em uma por
vez: a que tem a vez no etcd, uma chave presa a um aluguel (lease) de 15 s que o vigia renova a cada 2 s.

- Quem tem a vez roda o bastion e, a cada 30 s, guarda o retrato dele no banco (o SQLite copiado pela própria SQLite,
  as chaves e a configuração; as gravações não: o arquivador já as traz para o banco a cada 15 s).
- Quem perde o contato com a maioria do etcd por 8 s desliga o bastion (antes de o aluguel vencer, aos 15 s): nunca
  dois bastions com a mesma vez.
- Quem pega a vez começa pelo retrato do banco, põe o certificado da célula na porta web e liga o bastion. As sessões
  que estavam abertas na máquina que caiu caem junto; as gravações já arquivadas ficam.
"""

import base64
import hashlib
import io
import json
import os
import shutil
import sqlite3
import ssl
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path

import httpx
import psycopg

DESTINO = Path("/opt/panthera-den")
PASTA = DESTINO / "bastion"
CERTIFICADOS = DESTINO / "cluster/certificados"
CHAVE = "/den/bastion/vez"
ALUGUEL = 15        # segundos que a vez dura sem renovação
RENOVAR = 2         # de quanto em quanto tempo o vigia renova
DESLIGAR_APOS = 8   # sem renovar por este tempo, o bastion desliga (antes de outro poder pegar a vez)
RETRATO_A_CADA = 30
# O que vai no retrato, além do banco: a configuração, as chaves e a confiança.
ARQUIVOS = ("warpgate.yaml", "confianca.pem", "kubernetes.crt", "kubernetes.key")


def ler_env():
    valores = {}
    for linha in (DESTINO / ".env").read_text(encoding="utf-8").splitlines():
        if "=" in linha and not linha.startswith("#"):
            k, v = linha.split("=", 1)
            valores[k] = v
    return valores


def log(texto):
    print(texto, flush=True)


def b64(texto):
    return base64.b64encode(texto.encode()).decode()


class Etcd:
    def __init__(self, valores):
        enderecos = ["127.0.0.1:2379"] + [e for e in valores["DEN_ETCD_ENDERECOS"].split(",") if e]
        self.enderecos = list(dict.fromkeys(enderecos))
        # O etcd exige o certificado da máquina (mTLS), num contexto TLS só dele.
        contexto = ssl.create_default_context(cafile=str(CERTIFICADOS / "ca.crt"))
        contexto.load_cert_chain(str(CERTIFICADOS / "maquina.crt"), str(CERTIFICADOS / "maquina.key"))
        self.http = httpx.Client(verify=contexto, timeout=httpx.Timeout(3.0, connect=1.5))

    def pedir(self, rota, corpo):
        ultimo = None
        for endereco in self.enderecos:
            try:
                r = self.http.post(f"https://{endereco}/v3/{rota}", json=corpo)
                if r.status_code == 200:
                    return r.json()
                ultimo = RuntimeError(f"{r.status_code} {r.text[:200]}")
            except httpx.HTTPError as erro:
                ultimo = erro
        raise ultimo or RuntimeError("etcd sem endereço")

    def alugar(self):
        return self.pedir("lease/grant", {"TTL": ALUGUEL})["ID"]

    def renovar(self, aluguel):
        resposta = self.pedir("lease/keepalive", {"ID": aluguel})
        return int(resposta.get("result", {}).get("TTL", 0)) > 0

    def pegar(self, aluguel, maquina):
        """Pega a vez se ninguém a tem. Se ela é desta máquina, de um aluguel antigo (o vigia reiniciou), passa para o novo."""
        chave = b64(CHAVE)
        resposta = self.pedir("kv/txn", {
            "compare": [{"key": chave, "result": "EQUAL", "target": "CREATE", "create_revision": "0"}],
            "success": [{"request_put": {"key": chave, "value": b64(maquina), "lease": aluguel}}],
            "failure": [{"request_range": {"key": chave}}]})
        if resposta.get("succeeded"):
            return True
        resposta = self.pedir("kv/txn", {
            "compare": [{"key": chave, "result": "EQUAL", "target": "VALUE", "value": b64(maquina)}],
            "success": [{"request_put": {"key": chave, "value": b64(maquina), "lease": aluguel}}]})
        return bool(resposta.get("succeeded"))

    def dono(self):
        kvs = self.pedir("kv/range", {"key": b64(CHAVE)}).get("kvs") or []
        return base64.b64decode(kvs[0]["value"]).decode() if kvs else None

    def soltar(self, aluguel):
        try:
            self.pedir("lease/revoke", {"ID": aluguel})
        except Exception:  # noqa: BLE001 - soltar é cortesia: o aluguel vence sozinho
            pass


def banco(valores):
    url = f"postgresql://den_admin:{valores['BANCO_SENHA']}@{valores['DEN_BANCO_ENDERECO']}/den?{valores['DEN_BANCO_OPCOES']}"
    return psycopg.connect(url, autocommit=True, connect_timeout=3)


def compose(valores, *args):
    return subprocess.run(["docker", "compose", "--env-file", str(DESTINO / ".env"), "-p", "panthera-den", "-f", str(DESTINO / "docker-compose.yml"),
                           "--profile", "bastion", *args], capture_output=True, text=True, timeout=120)


def rodando():
    r = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", "den-bastion"], capture_output=True, text=True)
    return r.stdout.strip() == "true"


def desligar(motivo):
    if rodando():
        log(f"Desligando o bastion: {motivo}")
        subprocess.run(["docker", "stop", "-t", "3", "den-bastion"], capture_output=True, timeout=30)


def retrato():
    """(resumo, conteúdo): o tar.gz do bastion sem as gravações. O resumo é do que importa, para só gravar o que mudou."""
    with tempfile.TemporaryDirectory() as temp:
        copia_do_banco = Path(temp) / "db.sqlite3"
        origem = sqlite3.connect(f"file:{PASTA / 'db/db.sqlite3'}?mode=ro", uri=True, timeout=10)
        destino = sqlite3.connect(copia_do_banco)
        with destino:
            origem.backup(destino)
        origem.close()
        destino.close()
        resumo = hashlib.sha256(copia_do_banco.read_bytes())
        saida = io.BytesIO()
        with tarfile.open(fileobj=saida, mode="w:gz") as tar:
            tar.add(copia_do_banco, "db/db.sqlite3")
            for nome in ARQUIVOS:
                if (PASTA / nome).exists():
                    resumo.update((PASTA / nome).read_bytes())
                    tar.add(PASTA / nome, nome)
        return resumo.hexdigest(), saida.getvalue()


def guardar(valores, maquina, ultimo):
    resumo, conteudo = retrato()
    if resumo == ultimo:
        return ultimo
    with banco(valores) as con:
        con.execute("""INSERT INTO retratos_do_bastion (id, maquina, resumo, conteudo) VALUES (1, %s, %s, %s)
                       ON CONFLICT (id) DO UPDATE SET maquina = excluded.maquina, resumo = excluded.resumo,
                                                      conteudo = excluded.conteudo, feito_em = now()""", (maquina, resumo, conteudo))
    log(f"Retrato do bastion guardado ({len(conteudo) // 1024} KiB).")
    return resumo


def restaurar(valores, maquina):
    """Prepara a pasta do bastion para ligar aqui. Devolve False se não há de onde começar."""
    try:
        with banco(valores) as con:
            linha = con.execute("SELECT maquina, conteudo FROM retratos_do_bastion WHERE id = 1").fetchone()
    except psycopg.Error as erro:
        log(f"Sem o banco para ler o retrato: {erro}")
        return False
    tem_local = (PASTA / "db/db.sqlite3").exists() and (PASTA / "warpgate.yaml").exists()
    if linha and not (linha[0] == maquina and tem_local):
        # O retrato de outra máquina: troca o banco e a configuração; as gravações daqui (se houver) ficam.
        for nome in ("db", *ARQUIVOS):
            alvo = PASTA / nome
            if alvo.is_dir():
                shutil.rmtree(alvo)
            elif alvo.exists():
                alvo.unlink()
        with tarfile.open(fileobj=io.BytesIO(bytes(linha[1])), mode="r:gz") as tar:
            tar.extractall(PASTA, filter="data")
        log(f"Bastion restaurado do retrato da máquina {linha[0]}.")
    elif not tem_local:
        return False
    # A porta web se apresenta com o certificado da célula, que a borda das outras máquinas confere.
    shutil.copyfile(CERTIFICADOS / "bastion.crt", PASTA / "tls.certificate.pem")
    shutil.copyfile(CERTIFICADOS / "bastion.key", PASTA / "tls.key.pem")
    (PASTA / "recordings").mkdir(exist_ok=True)
    for raiz, pastas, arquivos in os.walk(PASTA):
        for nome in pastas + arquivos:
            os.chown(os.path.join(raiz, nome), 1000, 1000)
    os.chown(PASTA, 1000, 1000)
    os.chmod(PASTA / "tls.key.pem", 0o600)
    return True


def main():
    valores = ler_env()
    maquina = f"{valores['DEN_MAQUINA']} ({valores['DEN_IP']})"
    etcd = Etcd(valores)
    aluguel, renovado_em, ultimo_retrato, retrato_em = None, 0.0, None, 0.0
    log(f"Vigia do bastion da máquina {maquina}.")
    while True:
        agora = time.monotonic()
        if aluguel:
            try:
                if etcd.renovar(aluguel):
                    renovado_em = agora
                else:
                    raise RuntimeError("aluguel vencido")
            except Exception as erro:  # noqa: BLE001
                if agora - renovado_em > DESLIGAR_APOS:
                    desligar(f"sem a maioria do etcd ({erro})")
                    aluguel = None
                time.sleep(RENOVAR)
                continue
            if not rodando():
                # Caiu sozinho (ou alguém o parou): liga de novo, ainda com a vez.
                saida = compose(valores, "up", "-d", "bastion")
                log("Bastion ligado de novo." if saida.returncode == 0 else f"Bastion não ligou: {saida.stderr[-300:]}")
            elif agora - retrato_em > RETRATO_A_CADA:
                try:
                    ultimo_retrato = guardar(valores, maquina, ultimo_retrato)
                    retrato_em = agora
                except Exception as erro:  # noqa: BLE001 - o retrato tenta de novo no próximo giro
                    log(f"Retrato não guardado: {erro}")
                    retrato_em = agora - RETRATO_A_CADA + 5
            time.sleep(RENOVAR)
            continue

        # Sem a vez: o bastion não roda aqui. Tenta pegá-la, se houver de onde começar.
        desligar("esta máquina não tem a vez")
        try:
            dono = etcd.dono()
            if dono is None or dono == maquina:
                novo = etcd.alugar()
                if restaurar(valores, maquina) and etcd.pegar(novo, maquina):
                    aluguel, renovado_em, ultimo_retrato, retrato_em = novo, time.monotonic(), None, time.monotonic()
                    saida = compose(valores, "up", "-d", "bastion")
                    log(f"Esta máquina pegou a vez do bastion. {'Ligado.' if saida.returncode == 0 else saida.stderr[-300:]}")
                else:
                    etcd.soltar(novo)
        except Exception as erro:  # noqa: BLE001
            log(f"etcd indisponível: {erro}")
        time.sleep(RENOVAR)


if __name__ == "__main__":
    main()
