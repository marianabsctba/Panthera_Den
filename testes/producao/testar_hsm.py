"""Produção: o cofre aberto por HSM (PKCS#11), contra a instalação de verdade e num cluster de rascunho.

    sudo bash testes/rodar.sh testes/producao/testar_hsm.py

Na instalação: os três nós abrem pela chave do HSM, a chave estática não está mais no disco, a chave do HSM não sai
dele, e um nó reiniciado volta sozinho. Num cluster de rascunho de três nós, ao lado (rede, portas e HSM próprios):
nasce com a chave estática, guarda um segredo, migra para o HSM com o cluster de pé (infra/selo_do_cofre.py migrar), e no fim o
segredo continua lá e os três nós reiniciados ao mesmo tempo abrem sozinhos, sem a chave estática.
"""

import json
import os
import secrets
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apoio import RODADA, VALORES, api, esperar, fim, organizacao, pessoa, registrar  # noqa: E402

INFRA = Path(__file__).resolve().parents[2] / "infra"
SELO = INFRA / "selo_do_cofre.py"
IMAGEM = f"den-cofre:{VALORES['OPENBAO_VERSAO']}"


def sh(*comando, ambiente=None, segundos=600):
    return subprocess.run(comando, capture_output=True, text=True, timeout=segundos, env={**os.environ, **(ambiente or {})})


def saude(porta):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{porta}/v1/sys/health", timeout=2) as r:
            return r.status
    except urllib.error.HTTPError as erro:
        return erro.code
    except OSError:
        return None


def tipo_do_selo(conteiner):
    r = sh("docker", "exec", "-e", "BAO_ADDR=http://127.0.0.1:8200", conteiner, "bao", "status", "-format=json")
    try:
        return json.loads(r.stdout).get("type")
    except ValueError:
        return None


print(f"== rodada {RODADA}")
print("== na instalação")
env = dict(l.split("=", 1) for l in Path("/opt/panthera-den/.env").read_text(encoding="utf-8").splitlines() if "=" in l and not l.startswith("#"))
registrar("a instalação está com o cofre no HSM", env.get("DEN_COFRE_SELO_ATUAL") == "hsm")
registrar("os três nós abrem pela chave do HSM", [tipo_do_selo(c) for c in ("den-cofre", "den-cofre-2", "den-cofre-3")] == ["pkcs11"] * 3)
registrar("a chave estática não está mais no disco", not Path("/opt/panthera-den/cofre/chave/abertura").exists())
registrar("o PIN do HSM não está no arquivo de configuração do cofre",
          all(env["DEN_HSM_PIN"] not in Path(f"/opt/panthera-den/cofre/den-{n}.hcl").read_text() for n in (1, 2, 3)))
objetos = sh("docker", "exec", "-u", "openbao", "-e", f"PIN={env['DEN_HSM_PIN']}", "den-cofre", "sh", "-c",
             "pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so --token-label den-cofre --login --pin \"$PIN\" --list-objects --type secrkey").stdout
registrar("a chave do cofre está no HSM e o HSM não deixa exportá-la", "den-cofre-chave" in objetos and "never extractable" in objetos, objetos[-300:])
seguidor = next(c for c, p in (("den-cofre", 8210), ("den-cofre-2", 8212), ("den-cofre-3", 8214)) if saude(p) == 429)
porta = {"den-cofre": 8210, "den-cofre-2": 8212, "den-cofre-3": 8214}[seguidor]
sh("docker", "restart", seguidor)
registrar(f"um nó reiniciado ({seguidor}) volta sozinho, pelo HSM", esperar(lambda: saude(porta) == 429, 60))
org = organizacao(f"hsm-{RODADA}")
admin = pessoa(org, "Bia", "administrador")
segredo = api(admin, "POST", "/api/recursos", json={"tipo": "segredo", "nome": f"hsm.chave-{RODADA}"}).json()["id"]
r = api(admin, "PUT", f"/api/recursos/{segredo}/credencial", json={"senha": "valor"})
registrar("o Den grava no cofre aberto pelo HSM", r.status_code in (200, 204), r.text)

print("== migração num cluster de rascunho")
pasta = Path(f"/var/tmp/den-selo-{RODADA}")
rede, volume_hsm, prefixo = f"den-selo-{RODADA}", f"den-selo-hsm-{RODADA}", f"den-selo-{RODADA}-cofre"
portas = [28210, 28212, 28214]
nos = [(1, prefixo, "cofre"), (2, f"{prefixo}-2", "cofre-2"), (3, f"{prefixo}-3", "cofre-3")]
ambiente = {"DEN_DESTINO": str(pasta), "DEN_COFRE_PREFIXO": prefixo, "DEN_COFRE_PORTAS": " ".join(map(str, portas)), "DEN_HSM_VOLUME": volume_hsm}
try:
    (pasta / "cofre" / "chave").mkdir(parents=True)
    (pasta / "cofre" / "chave" / "abertura").write_bytes(secrets.token_bytes(32))
    (pasta / ".env").write_text(f"OPENBAO_VERSAO={VALORES['OPENBAO_VERSAO']}\nDEN_HSM_PIN={secrets.token_hex(8)}\nDEN_HSM_PIN_SO={secrets.token_hex(8)}\n"
                                "DEN_COFRE_SELO=hsm\nDEN_COFRE_SELO_ATUAL=estatica\n")
    r = sh("python3.12", str(SELO), "configurar", ambiente=ambiente)
    registrar("a configuração dos três nós sai com a chave estática", r.returncode == 0 and "selo estatica" in r.stdout
              and 'seal "static"' in (pasta / "cofre" / "den-1.hcl").read_text(), r.stderr or r.stdout)
    sh("chown", "-R", "100:1000", str(pasta / "cofre"))
    sh("docker", "network", "create", rede)
    pin = dict(l.split("=", 1) for l in (pasta / ".env").read_text().splitlines())["DEN_HSM_PIN"]
    for (n, conteiner, nome), p in zip(nos, portas):
        sh("docker", "run", "-d", "--name", conteiner, "--network", rede, "--network-alias", nome, "-p", f"127.0.0.1:{p}:8200",
           "-e", f"BAO_HSM_PIN={pin}", "-v", f"{pasta}/cofre/den-{n}.hcl:/openbao/config/den.hcl:ro", "-v", f"{pasta}/cofre/chave:/openbao/chave:ro",
           "-v", f"{volume_hsm}:/var/lib/softhsm/tokens", IMAGEM, "server", "-config=/openbao/config/den.hcl")
    esperar(lambda: saude(portas[0]) == 501, 60)
    inicio = json.loads(sh("docker", "exec", "-e", "BAO_ADDR=http://127.0.0.1:8200", prefixo, "bao", "operator", "init", "-format=json",
                           "-recovery-shares=1", "-recovery-threshold=1").stdout)
    (pasta / "cofre-recuperacao.json").write_text(json.dumps(inicio))
    with open(pasta / ".env", "a") as f:
        f.write(f"DEN_COFRE_RAIZ={inicio['root_token']}\n")
    registrar("o cluster de rascunho sobe com três nós, um ativo", esperar(lambda: sorted(saude(p) or 0 for p in portas) == [200, 429, 429], 120),
              [saude(p) for p in portas])
    bao = lambda *a: sh("docker", "exec", "-e", "BAO_ADDR=http://127.0.0.1:8200", "-e", f"BAO_TOKEN={inicio['root_token']}",  # noqa: E731
                        next(c for (_, c, _), p in zip(nos, portas) if saude(p) == 200), "bao", *a)
    bao("secrets", "enable", "-path=den", "kv-v2")
    bao("kv", "put", "den/teste", "valor=antes-da-migracao")
    r = sh("python3.12", str(SELO), "migrar", ambiente=ambiente)
    registrar("a migração para o HSM passa com o cluster de pé (o ativo para só durante a eleição)", r.returncode == 0 and "Cofre no HSM" in r.stdout, (r.stdout + r.stderr)[-600:])
    registrar("os três nós ficam só com o HSM", [tipo_do_selo(c) for _, c, _ in nos] == ["pkcs11"] * 3
              and all('seal "static"' not in (pasta / "cofre" / f"den-{n}.hcl").read_text() for n, _, _ in nos))
    registrar("a chave estática sai do disco", not (pasta / "cofre" / "chave" / "abertura").exists())
    registrar("o segredo de antes continua lá", "antes-da-migracao" in bao("kv", "get", "-field=valor", "den/teste").stdout)
    sh("docker", "restart", *[c for _, c, _ in nos])
    registrar("os três reiniciados ao mesmo tempo abrem sozinhos, pelo HSM", esperar(lambda: sorted(saude(p) or 0 for p in portas) == [200, 429, 429], 120),
              [saude(p) for p in portas])
    registrar("e o segredo segue legível", "antes-da-migracao" in bao("kv", "get", "-field=valor", "den/teste").stdout)
finally:
    sh("docker", "rm", "-f", *[c for _, c, _ in nos])
    sh("docker", "network", "rm", rede)
    sh("docker", "volume", "rm", "-f", volume_hsm)
    shutil.rmtree(pasta, ignore_errors=True)

fim()
