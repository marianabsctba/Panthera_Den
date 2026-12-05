#!/usr/bin/env python3
"""O selo do cofre: a chave que abre o cofre ao subir. Chave estática num arquivo, ou num HSM por PKCS#11.

    python3.12 infra/selo_do_cofre.py configurar      escreve a configuração dos três nós, conforme o selo de agora
    python3.12 infra/selo_do_cofre.py migrar          passa o cofre da chave estática para o HSM, sem parar

Com o HSM, a chave que protege o cofre nasce dentro dele e de lá não sai (o HSM recusa exportar): quem copia o disco da
máquina leva o cofre cifrado, mas não a chave. O laboratório usa o SoftHSM, um HSM em software com a mesma interface
(PKCS#11); com um HSM de verdade, DEN_HSM_LIB aponta para a biblioteca do fabricante, montada no contêiner do cofre.

    DEN_COFRE_SELO        hsm (padrão) ou estatica: o selo que a instalação quer
    DEN_COFRE_SELO_ATUAL  o selo com que o cofre está agora (o migrar muda este)
    DEN_HSM_LIB           biblioteca PKCS#11 (padrão: a do SoftHSM)
    DEN_HSM_TOKEN         rótulo do token (padrão den-cofre)
    DEN_HSM_CHAVE         rótulo da chave AES-256 (padrão den-cofre-chave)
    DEN_HSM_PIN           PIN do usuário do token; vai ao cofre pelo ambiente, nunca no arquivo de configuração

A migração segue o caminho do próprio OpenBao, um nó por vez para o cluster nunca perder a maioria: cada seguidor sobe
com os dois selos (o estático desligado) e recebe a chave de recuperação com -migrate; o líder para por um instante, um
nó já com os dois selos assume e faz a migração (alguns segundos sem escrita no cofre, a eleição do Raft); depois cada
nó volta só com o HSM. Antes, uma cópia de segurança.
"""

import contextlib
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

DESTINO = Path(os.getenv("DEN_DESTINO", "/opt/panthera-den"))
INFRA = Path(__file__).resolve().parent
SOFTHSM = "/usr/lib/softhsm/libsofthsm2.so"
# Os nós do cluster: número, nome na rede, contêiner e porta na máquina. O teste troca por um cluster de rascunho.
_PREFIXO = os.getenv("DEN_COFRE_PREFIXO", "den-cofre")
_PORTAS = [int(p) for p in os.getenv("DEN_COFRE_PORTAS", "8210 8212 8214").split()]
NOS = [(n, "cofre" if n == 1 else f"cofre-{n}", _PREFIXO if n == 1 else f"{_PREFIXO}-{n}", _PORTAS[n - 1]) for n in (1, 2, 3)]
VOLUME_DO_HSM = os.getenv("DEN_HSM_VOLUME", "panthera-den_den-hsm")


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
    return dict(l.split("=", 1) for l in (DESTINO / ".env").read_text(encoding="utf-8").splitlines() if "=" in l and not l.startswith("#"))


def definir(chave, valor):
    linhas = [l for l in (DESTINO / ".env").read_text(encoding="utf-8").splitlines() if not l.startswith(chave + "=")]
    (DESTINO / ".env").write_text("\n".join(linhas + [f"{chave}={valor}"]) + "\n", encoding="utf-8")


def rodar(*comando, aceitar_erro=False, entrada=None):
    r = subprocess.run(comando, capture_output=True, text=True, input=entrada)
    if r.returncode and not aceitar_erro:
        raise SystemExit(f"{' '.join(comando[:5])}: {(r.stderr or r.stdout).strip()[-400:]}")
    return r


def imagem(valores):
    return f"den-cofre:{valores['OPENBAO_VERSAO']}"


# ------------------------------------------------------------------ configuração

def bloco_estatico(desligado=False):
    return ('seal "static" {\n  current_key_id = "den-1"\n  current_key    = "file:///openbao/chave/abertura"\n'
            + ('  disabled       = "true"\n' if desligado else "") + "}\n")


def bloco_hsm(valores):
    # O PIN não vai aqui: entra pelo ambiente do contêiner (BAO_HSM_PIN).
    return ('plugin_directory = "/openbao/plugins"\nplugin "kms" "pkcs11" {\n  command = "openbao-plugin-kms-pkcs11"\n}\n'
            f'seal "pkcs11" {{\n  lib         = "{valores.get("DEN_HSM_LIB", SOFTHSM)}"\n'
            f'  token_label = "{valores.get("DEN_HSM_TOKEN", "den-cofre")}"\n  key_label   = "{valores.get("DEN_HSM_CHAVE", "den-cofre-chave")}"\n'
            f'  mechanism   = "{valores.get("DEN_HSM_MECANISMO", "CKM_AES_GCM")}"\n}}\n')


def escrever_no(n, modo, valores):
    """modo: estatica, hsm, ou migrando (os dois, com o estático desligado)."""
    nome = "cofre" if n == 1 else f"cofre-{n}"
    base = (INFRA / "cofre" / "den.hcl").read_text(encoding="utf-8").replace("__NO__", str(n)).replace("__NOME__", nome)
    selo = {"estatica": bloco_estatico(), "hsm": bloco_hsm(valores), "migrando": bloco_estatico(True) + bloco_hsm(valores)}[modo]
    texto = base.replace("__SELO__", selo)
    caminho = DESTINO / "cofre" / f"den-{n}.hcl"
    # Escreve no mesmo arquivo (sem trocar por outro): o contêiner monta o arquivo, e um arquivo novo ele não veria.
    with open(caminho, "r+" if caminho.exists() else "w", encoding="utf-8") as f:
        f.seek(0)
        f.write(texto)
        f.truncate()
    os.chown(caminho, 100, 1000)
    os.chmod(caminho, 0o644)


def preparar_hsm(valores):
    """No SoftHSM do laboratório, cria o token e a chave AES-256 na primeira vez. Num HSM de verdade, quem cria a chave
    é quem administra o HSM, com as ferramentas do fabricante: o Den não cria chave lá."""
    if valores.get("DEN_HSM_LIB", SOFTHSM) != SOFTHSM:
        return
    # Com os rótulos do Compose, para ele tratar o volume como dele.
    rodar("docker", "volume", "create", "--label", "com.docker.compose.project=panthera-den", "--label", "com.docker.compose.volume=den-hsm",
          "--label", "com.docker.compose.version=2", VOLUME_DO_HSM)
    token, chave, pin = valores.get("DEN_HSM_TOKEN", "den-cofre"), valores.get("DEN_HSM_CHAVE", "den-cofre-chave"), valores["DEN_HSM_PIN"]
    script = (f'softhsm2-util --show-slots | grep -q "Label:.*{token}" || softhsm2-util --init-token --free --label "{token}" '
              f'--pin "$PIN" --so-pin "$PIN_SO" >/dev/null; '
              f'pkcs11-tool --module {SOFTHSM} --token-label "{token}" --login --pin env:PIN --list-objects --type secrkey 2>/dev/null | grep -q "label:.*{chave}$" '
              f'|| pkcs11-tool --module {SOFTHSM} --token-label "{token}" --login --pin env:PIN --keygen --key-type aes:32 --label "{chave}" >/dev/null')
    with ambiente_secreto({"PIN": pin, "PIN_SO": valores["DEN_HSM_PIN_SO"]}) as arquivo:
        rodar("docker", "run", "--rm", "-u", "openbao", "--entrypoint", "sh", "--env-file", arquivo,
              "-v", f"{VOLUME_DO_HSM}:/var/lib/softhsm/tokens", imagem(valores), "-c", script)


def configurar():
    valores = ler_env()
    desejado = valores.get("DEN_COFRE_SELO", "hsm")
    if "DEN_COFRE_SELO_ATUAL" not in valores:
        # Cofre que já existia nasceu com a chave estática; cofre novo já nasce com o selo desejado.
        existe = rodar("docker", "volume", "inspect", "panthera-den_den-cofre", aceitar_erro=True).returncode == 0
        definir("DEN_COFRE_SELO_ATUAL", "estatica" if existe else desejado)
        valores = ler_env()
    if desejado == "hsm" or valores["DEN_COFRE_SELO_ATUAL"] == "hsm":
        preparar_hsm(valores)
    for n, *_ in NOS:
        escrever_no(n, valores["DEN_COFRE_SELO_ATUAL"], valores)
    print(f"cofre com selo {valores['DEN_COFRE_SELO_ATUAL']}" + (f" (a instalação quer {desejado}: rode o migrar)" if desejado != valores["DEN_COFRE_SELO_ATUAL"] else ""))


# ------------------------------------------------------------------ migração

def bao(conteiner, *args, token=None, aceitar_erro=False):
    with ambiente_secreto({"BAO_ADDR": "http://127.0.0.1:8200", **({"BAO_TOKEN": token} if token else {})}) as arquivo:
        return rodar("docker", "exec", "--env-file", arquivo, conteiner, "bao", *args, aceitar_erro=aceitar_erro)


def estado(conteiner):
    r = bao(conteiner, "status", "-format=json", aceitar_erro=True)
    try:
        return json.loads(r.stdout)
    except ValueError:
        return {}


def saude(porta):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{porta}/v1/sys/health", timeout=2) as r:
            return r.status
    except urllib.error.HTTPError as erro:
        return erro.code
    except OSError:
        return None


def esperar(condicao, segundos, oque):
    fim = time.monotonic() + segundos
    while time.monotonic() < fim:
        if condicao():
            return
        time.sleep(1)
    raise SystemExit(f"{oque} não aconteceu em {segundos} s: a migração parou aqui. O cofre segue com o que já migrou; veja docker logs.")


def migrar():
    valores = ler_env()
    if valores.get("DEN_COFRE_SELO_ATUAL") == "hsm":
        print("O cofre já está no HSM.")
        return
    recuperacao_arquivo = Path(os.getenv("DEN_COFRE_RECUPERACAO", DESTINO / "cofre-recuperacao.json"))
    if not recuperacao_arquivo.exists():
        raise SystemExit(f"A migração pede a chave de recuperação do cofre: traga o cofre-recuperacao.json só para esta hora e diga onde "
                         f"está em DEN_COFRE_RECUPERACAO (procurei em {recuperacao_arquivo}).")
    # A API devolve recovery_keys_base64; a linha de comando, recovery_keys_b64.
    inicio = json.loads(recuperacao_arquivo.read_text(encoding="utf-8"))
    recuperacao = (inicio.get("recovery_keys_base64") or inicio["recovery_keys_b64"])[0]
    raiz = valores["DEN_COFRE_RAIZ"]
    if sorted(saude(p) or 0 for *_, p in NOS) != [200, 429, 429]:
        raise SystemExit("O cofre precisa estar com os três nós de pé (um ativo, dois seguidores) para migrar sem parar.")
    preparar_hsm(valores)
    copia = INFRA / "copia.py"
    if valores.get("DEN_COPIA_CHAVE_PUBLICA"):
        print("Cópia de segurança antes de mexer no selo...")
        rodar("/opt/panthera-den/venv/bin/python", str(copia), "fazer")

    def destrancar_se_preciso(conteiner, porta):
        # Em modo de migração, o nó sobe trancado (503) esperando a chave de recuperação com -migrate. Destrancado, ele
        # fica de reserva: 429, ou 500 enquanto o selo guardado ainda é o antigo (o ativo migra depois). Logo depois de
        # subir ele passa um instante respondendo 500 antes de trancar: só conta como destrancado o que fica assim.
        time.sleep(5)
        firme, fim = 0, time.monotonic() + 120
        while time.monotonic() < fim:
            codigo = saude(porta)
            if codigo == 503:
                bao(conteiner, "operator", "unseal", "-migrate", recuperacao, aceitar_erro=True)
                firme = 0
            elif codigo in (429, 500):
                firme += 1
                if firme >= 4:
                    return
            else:
                firme = 0
            time.sleep(2)
        raise SystemExit(f"{conteiner} não destrancou com os dois selos: a migração parou aqui. Veja docker logs {conteiner}.")

    ativo = next(no for no in NOS if saude(no[3]) == 200)
    seguidores = [no for no in NOS if no is not ativo]
    for n, _, conteiner, porta in seguidores:
        print(f"Seguidor {conteiner}: sobe com os dois selos (o estático desligado).")
        escrever_no(n, "migrando", valores)
        rodar("docker", "restart", conteiner)
        destrancar_se_preciso(conteiner, porta)
    # O ativo sai de cena por um instante: o step-down só larga a liderança e o próprio nó a retoma (ele segue líder do
    # Raft), então ele para. Os dois nós já com os dois selos são maioria: elegem um deles, e esse faz a migração.
    print(f"O ativo ({ativo[2]}) para: um nó com os dois selos assume e faz a migração.")
    rodar("docker", "stop", ativo[2])
    esperar(lambda: any(saude(p) == 200 for _, _, _, p in seguidores), 90, "um nó com os dois selos assumir")
    novo = next(no for no in seguidores if saude(no[3]) == 200)
    esperar(lambda: estado(novo[2]).get("type") == "pkcs11" and not estado(novo[2]).get("migration"), 120, "a migração terminar no novo ativo")
    print(f"Migração feita em {novo[2]}. Cada nó volta só com o HSM, um por vez.")
    escrever_no(ativo[0], "hsm", valores)
    rodar("docker", "start", ativo[2])
    esperar(lambda: saude(ativo[3]) == 429, 120, f"{ativo[2]} voltar só com o HSM")
    for n, _, conteiner, porta in [no for no in seguidores if no is not novo]:
        escrever_no(n, "hsm", valores)
        rodar("docker", "restart", conteiner)
        esperar(lambda: saude(porta) == 429, 120, f"{conteiner} voltar só com o HSM")
    # Por último o novo ativo, que ainda roda com os dois selos carregados: para, outro assume, e ele volta só com o HSM.
    escrever_no(novo[0], "hsm", valores)
    rodar("docker", "stop", novo[2])
    esperar(lambda: any(saude(p) == 200 for n, _, _, p in NOS if n != novo[0]), 90, "outro nó assumir")
    rodar("docker", "start", novo[2])
    esperar(lambda: saude(novo[3]) == 429, 120, f"{novo[2]} voltar só com o HSM")
    tipos = {conteiner: estado(conteiner).get("type") for _, _, conteiner, _ in NOS}
    if set(tipos.values()) != {"pkcs11"} or sorted(saude(p) or 0 for *_, p in NOS) != [200, 429, 429]:
        raise SystemExit(f"Depois da migração os nós não estão todos no HSM e de pé: {tipos}")
    definir("DEN_COFRE_SELO_ATUAL", "hsm")
    # A chave estática deixa de abrir o cofre de agora. Ela ainda abre as cópias feitas antes (que a levam dentro delas,
    # cifrada): sai do disco desta máquina.
    abertura = DESTINO / "cofre" / "chave" / "abertura"
    if abertura.exists():
        abertura.unlink()
    print("Cofre no HSM: os três nós abrem pela chave do HSM, e a chave estática saiu do disco.")
    if valores.get("DEN_COPIA_CHAVE_PUBLICA"):
        rodar("/opt/panthera-den/venv/bin/python", str(copia), "fazer")
        print("Cópia nova feita, já com o cofre no HSM.")

if __name__ == "__main__":
    if os.geteuid() != 0:
        raise SystemExit("Rode como root.")
    {"configurar": configurar, "migrar": migrar}.get(sys.argv[1] if len(sys.argv) > 1 else "", lambda: sys.exit(__doc__))()
