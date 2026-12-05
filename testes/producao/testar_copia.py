"""Produção: cópia de segurança e ensaio de restauração, contra a instalação de verdade.

    sudo bash testes/rodar.sh testes/producao/testar_copia.py

Faz uma cópia, confere que ela sai cifrada e que nada da instalação aparece em claro, que cópia alterada, cortada ou
aberta com outra chave é recusada, e ensaia a restauração de lado: a trilha de cada organização volta no mesmo estado,
o cofre abre com a chave da cópia e o bastion está íntegro. A instalação não é tocada. Precisa da chave privada das
cópias (infra/copia.py chave), em /opt/panthera-den/copia-chave-privada.txt ou em DEN_CHAVE_DA_COPIA.
"""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apoio import RODADA, VALORES, api, banco, fim, organizacao, pessoa, registrar  # noqa: E402

PY = "/opt/panthera-den/venv/bin/python"
COPIA = str(Path(__file__).resolve().parents[2] / "infra" / "copia.py")
CHAVE = os.getenv("DEN_CHAVE_DA_COPIA", "/opt/panthera-den/copia-chave-privada.txt")
PASTA = Path(VALORES.get("DEN_COPIA_DESTINO", "/var/backups/panthera-den"))


def copia(*args):
    return subprocess.run([PY, COPIA, *args], capture_output=True, text=True, timeout=600)


print(f"== rodada {RODADA}")
if not Path(CHAVE).exists():
    sys.exit(f"Sem a chave privada das cópias em {CHAVE}: gere com infra/copia.py chave, ou diga onde está em DEN_CHAVE_DA_COPIA.")
org = organizacao(f"copia-{RODADA}")
admin = pessoa(org, "Wanda", "administrador")
plataforma = pessoa(org, "Xavier", "administrador")
banco.execute("UPDATE identidades SET plataforma = true WHERE organizacao_id = %s AND nome = 'Xavier'", (org,))
api(admin, "POST", "/api/recursos", json={"tipo": "aplicacao", "nome": f"erp-{RODADA}"})

print("== cópia")
registrar("só quem administra a instalação vê as cópias", api(admin, "GET", "/api/instalacao/copias").status_code == 403)
antes = set(PASTA.glob("den-copia-*.den"))
r = copia("fazer")
novas = sorted(set(PASTA.glob("den-copia-*.den")) - antes)
registrar("a cópia é feita", r.returncode == 0 and len(novas) == 1, r.stderr or r.stdout)
arquivo = novas[-1]
conteudo = arquivo.read_bytes()
registrar("só o root lê o arquivo e a pasta", oct(arquivo.stat().st_mode)[-3:] == "600" and oct(PASTA.stat().st_mode)[-3:] == "700")
segredos = [VALORES[k] for k in ("BANCO_SENHA", "DEN_COFRE_RAIZ", "DEN_BASTION_CHAVE", "KEYCLOAK_ADMIN_SENHA") if VALORES.get(k)]
registrar("sai cifrada: nenhum segredo, nome de organização ou cabeçalho de banco aparece em claro",
          conteudo.startswith(b"DENCOPIA1\n") and not any(s.encode() in conteudo for s in segredos)
          and f"copia-{RODADA}".encode() not in conteudo and b"PGDMP" not in conteudo)
r = copia("conferir", str(arquivo), "--chave", CHAVE)
registrar("abre com a chave privada e cada parte confere com o manifesto", r.returncode == 0 and "íntegra" in r.stdout, r.stderr)

print("== cópia estragada")
with tempfile.TemporaryDirectory(dir="/var/tmp") as temporaria:
    pasta = Path(temporaria)
    alterada = bytearray(conteudo)
    alterada[len(alterada) // 2] ^= 1
    (pasta / "alterada.den").write_bytes(alterada)
    (pasta / "cortada.den").write_bytes(conteudo[: len(conteudo) - 4096])
    (pasta / "sem-fim.den").write_bytes(conteudo[: len(conteudo) // 2])
    for nome, oque in (("alterada.den", "um bit trocado no meio"), ("cortada.den", "o fim cortado"), ("sem-fim.den", "metade do arquivo")):
        r = copia("conferir", str(pasta / nome), "--chave", CHAVE)
        registrar(f"cópia com {oque} é recusada", r.returncode != 0 and "Não deu" in r.stderr, r.stderr[-200:])
    outra = subprocess.run([PY, "-c", "import base64; from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey as K; "
                            "from cryptography.hazmat.primitives import serialization as s; "
                            "print('DEN-COPIA-PRIVADA-' + base64.b64encode(K.generate().private_bytes(s.Encoding.Raw, s.PrivateFormat.Raw, s.NoEncryption())).decode())"],
                           capture_output=True, text=True).stdout
    # A mesma parte pública da assinatura: o que se testa aqui é a cifra, que outra chave não abre.
    assinatura = next((l for l in Path(CHAVE).read_text().splitlines() if l.startswith("DEN-COPIA-ASSINATURA-PUBLICA-")), "")
    (pasta / "outra.txt").write_text(outra + assinatura + chr(10))
    r = copia("conferir", str(arquivo), "--chave", str(pasta / "outra.txt"))
    registrar("outra chave não abre", r.returncode != 0 and "não confere com esta chave" in r.stderr, r.stderr[-200:])

print("== assinatura")
registrar("a cópia sai assinada", Path(f"{arquivo}.assinatura").exists())
with tempfile.TemporaryDirectory(dir="/var/tmp") as temporaria:
    pasta = Path(temporaria)
    (pasta / "forjada.den").write_bytes(conteudo)
    (pasta / "forjada.den.assinatura").write_text(Path(f"{arquivo}.assinatura").read_text()[::-1])
    r = copia("conferir", str(pasta / "forjada.den"), "--chave", CHAVE)
    registrar("cópia com assinatura trocada é recusada", r.returncode != 0 and "assinatura" in r.stderr, r.stderr[-200:])
    (pasta / "forjada.den.assinatura").unlink()
    r = copia("conferir", str(pasta / "forjada.den"), "--chave", CHAVE)
    registrar("cópia sem assinatura é recusada (forjar pede a chave que só o root tem)", r.returncode != 0 and "assinatura" in r.stderr, r.stderr[-200:])
    r = copia("conferir", str(pasta / "forjada.den"), "--chave", CHAVE, "--sem-assinatura")
    registrar("com --sem-assinatura, dito de propósito, a cópia antiga abre", r.returncode == 0, r.stderr[-200:])

print("== ensaio")
# Depois da cópia, a instalação segue mudando: o ensaio tem de voltar ao estado da cópia, não ao de agora.
api(admin, "POST", "/api/recursos", json={"tipo": "aplicacao", "nome": f"depois-{RODADA}"})
r = copia("ensaiar", str(arquivo), "--chave", CHAVE)
registrar("o ensaio restaura de lado e confere a trilha, o cofre e o bastion", r.returncode == 0 and "passou" in r.stdout, (r.stderr or r.stdout)[-400:])
registrar("o cofre restaurado abriu com a chave da cópia e leu uma senha", "lendo a senha" in r.stdout, r.stdout[-300:])
sobras = subprocess.run(["docker", "ps", "-a", "--filter", "name=den-ensaio-", "--format", "{{.Names}}"], capture_output=True, text=True).stdout.strip()
registrar("o ensaio não deixa contêiner para trás", sobras == "", sobras)

print("== na console")
situacao = api(plataforma, "GET", "/api/instalacao/copias").json()
ultima = next(x for x in situacao["registros"] if x["tipo"] == "copia")
ensaio = next(x for x in situacao["registros"] if x["tipo"] == "ensaio")
registrar("a console mostra a cópia, com o arquivo e o resumo", ultima["ok"] and ultima["arquivo"] == str(arquivo) and len(ultima["resumo"]) == 64
          and not situacao["copia_atrasada"])
registrar("e o ensaio, com o que foi conferido", ensaio["ok"] and ensaio["detalhes"]["organizacoes"] > 0 and ensaio["detalhes"]["senha_conferida"]
          and not situacao["ensaio_atrasado"])

fim()
