"""Deixa o cofre (OpenBao) como o Den precisa, a cada subida. Só biblioteca padrão: roda antes do venv existir.

    python3.12 infra/configurar_cofre.py /opt/panthera-den

- Na primeira vez, inicia o cofre e guarda a chave de recuperação num arquivo só do root.
- Armazenamento "den/" (KV v2) para as credenciais dos servidores, uma pasta por organização.
- Três políticas: o Den só grava e apaga, o bastion, o descobridor e a retirada de senha só leem, o rotacionador lê e grava.
  Nenhuma lista.
- Login de cada um por AppRole, e o bastion ligado ao cofre com o login dele.
"""

import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request

POLITICAS = {
    "den-escrita": 'path "den/data/*" { capabilities = ["create", "update"] }\npath "den/metadata/*" { capabilities = ["delete"] }\n',
    # Bastion, descoberta e retirada leem as senhas dos servidores e bancos; os segredos das aplicações e das integrações
    # moram em pastas que eles não alcançam (cada uma tem o login próprio).
    "den-leitura": 'path "den/data/*" { capabilities = ["read"] }\npath "den/data/apps/*" { capabilities = ["deny"] }\n'
                   'path "den/data/integracoes/*" { capabilities = ["deny"] }\n',
    # O rotacionador lê a senha atual e grava a nova: é o único que faz as duas coisas.
    "den-rotacao": 'path "den/data/*" { capabilities = ["read", "create", "update"] }\npath "den/data/apps/*" { capabilities = ["deny"] }\n'
                   'path "den/data/integracoes/*" { capabilities = ["deny"] }\n',
    # A leitura de segredos de aplicação só alcança a pasta deles: nunca a senha de um servidor.
    "den-segredos": 'path "den/data/apps/*" { capabilities = ["read"] }\n',
    # As credenciais das integrações (SIEM, Jira, ServiceNow): a API confere o chamado e o integrador entrega.
    "den-integracoes": 'path "den/data/integracoes/*" { capabilities = ["read"] }\n',
}
PAPEIS = {"den-api": "den-escrita", "den-bastion": "den-leitura", "den-rotacao": "den-rotacao", "den-descoberta": "den-leitura", "den-retirada": "den-leitura", "den-segredos": "den-segredos", "den-integracoes": "den-integracoes"}
SUFIXOS = {"den-api": "API", "den-bastion": "BASTION", "den-rotacao": "ROTACAO", "den-descoberta": "DESCOBERTA", "den-retirada": "RETIRADA", "den-segredos": "SEGREDOS", "den-integracoes": "INTEGRACOES"}


def ler_env(caminho):
    with open(caminho, encoding="utf-8") as f:
        return dict(l.strip().split("=", 1) for l in f if "=" in l and not l.startswith("#"))


def definir(caminho, chave, valor):
    linhas = [l for l in open(caminho, encoding="utf-8").read().splitlines() if not l.startswith(f"{chave}=")]
    linhas.append(f"{chave}={valor}")
    open(caminho, "w", encoding="utf-8").write("\n".join(linhas) + "\n")


def pedir(endereco, metodo, rota, dados=None, token=None, aceitos=(200, 204)):
    r = urllib.request.Request(f"{endereco}/v1/{rota}", method=metodo, data=None if dados is None else json.dumps(dados).encode(),
                               headers={"Content-Type": "application/json", **({"X-Vault-Token": token} if token else {})})
    try:
        with urllib.request.urlopen(r) as resposta:
            corpo = resposta.read()
            return json.loads(corpo) if corpo else None
    except urllib.error.HTTPError as erro:
        if erro.code in aceitos:
            corpo = erro.read()
            return json.loads(corpo) if corpo else None
        raise SystemExit(f"cofre recusou {metodo} {rota}: {erro.code} {erro.read()[:300]!r}") from None


def esperar_cofre(endereco):
    for _ in range(90):
        try:
            # Qualquer resposta serve: 501 é "não iniciado", 503 é "trancado", e as duas querem dizer que ele está de pé.
            with urllib.request.urlopen(f"{endereco}/v1/sys/health") as r:
                return json.load(r)
        except urllib.error.HTTPError as erro:
            return json.loads(erro.read() or b"{}")
        except OSError:
            time.sleep(2)
    raise SystemExit("o cofre não respondeu. Veja: docker logs den-cofre")


def main():
    destino = sys.argv[1]
    arquivo_env = os.path.join(destino, ".env")
    valores = ler_env(arquivo_env)
    # A iniciação é no nó 1, direto: antes dela nenhum nó responde como pronto, e o endereço da borda não acha ninguém.
    endereco = valores.get("DEN_COFRE_NO_1", "http://127.0.0.1:8210")

    saude = esperar_cofre(endereco)
    if not saude.get("initialized"):
        inicio = pedir(endereco, "POST", "sys/init", {"recovery_shares": 1, "recovery_threshold": 1})
        # A resposta da iniciação só aparece uma vez: vai inteira para um arquivo do root antes de qualquer outra coisa.
        recuperacao = os.path.join(destino, "cofre-recuperacao.json")
        descritor = os.open(recuperacao, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descritor, "w", encoding="utf-8") as f:
            json.dump({"aviso": "Recuperação do cofre do Panthera Den. Guarde fora deste servidor e apague daqui.", **inicio}, f, indent=2)
        definir(arquivo_env, "DEN_COFRE_RAIZ", inicio["root_token"])
        valores = ler_env(arquivo_env)
        print(f"Cofre iniciado. Chave de recuperação em {recuperacao}")
    for _ in range(60):
        if not esperar_cofre(endereco).get("sealed", True):
            break
        time.sleep(2)
    else:
        raise SystemExit("o cofre não destrancou. Confira a chave de abertura e docker logs den-cofre")

    # Destrancado não é pronto: o armazenamento embutido ainda escolhe o nó ativo por alguns segundos.
    for _ in range(60):
        lider = pedir(endereco, "GET", "sys/leader") or {}
        if lider.get("is_self") or lider.get("leader_address"):
            break
        time.sleep(2)
    else:
        raise SystemExit("o cofre não ficou ativo. Veja: docker logs den-cofre")
    # Daqui em diante, escritas: só o nó ativo aceita, e o endereço da borda leva sempre a ele.
    if valores.get("DEN_COFRE_ENDERECO"):
        for _ in range(30):
            try:
                with urllib.request.urlopen(f"{valores['DEN_COFRE_ENDERECO']}/v1/sys/health", timeout=3) as r:
                    if r.status == 200:
                        endereco = valores["DEN_COFRE_ENDERECO"]
                        break
            except OSError:
                pass
            time.sleep(2)

    raiz = valores["DEN_COFRE_RAIZ"]
    montagens = pedir(endereco, "GET", "sys/mounts", token=raiz)
    if "den/" not in montagens.get("data", montagens):
        pedir(endereco, "POST", "sys/mounts/den", {"type": "kv", "options": {"version": "2"}, "description": "Credenciais dos servidores do Den"}, raiz)
    autenticacoes = pedir(endereco, "GET", "sys/auth", token=raiz)
    if "approle/" not in autenticacoes.get("data", autenticacoes):
        pedir(endereco, "POST", "sys/auth/approle", {"type": "approle"}, raiz)
    for nome, regras in POLITICAS.items():
        pedir(endereco, "PUT", f"sys/policies/acl/{nome}", {"policy": regras}, raiz)

    for papel, politica in PAPEIS.items():
        pedir(endereco, "POST", f"auth/approle/role/{papel}", {"token_policies": [politica], "token_ttl": "1h", "token_max_ttl": "4h",
                                                              "secret_id_ttl": "0", "token_no_default_policy": True}, raiz)
        sufixo = SUFIXOS[papel]
        id_do_papel = pedir(endereco, "GET", f"auth/approle/role/{papel}/role-id", token=raiz)["data"]["role_id"]
        definir(arquivo_env, f"DEN_COFRE_{sufixo}_PAPEL", id_do_papel)
        if not valores.get(f"DEN_COFRE_{sufixo}_SEGREDO"):
            segredo = pedir(endereco, "POST", f"auth/approle/role/{papel}/secret-id", {}, raiz)["data"]["secret_id"]
            definir(arquivo_env, f"DEN_COFRE_{sufixo}_SEGREDO", segredo)
    valores = ler_env(arquivo_env)

    # O bastion lê do cofre com o login próprio, e só dentro de "den/".
    contexto = ssl.create_default_context()
    contexto.check_hostname, contexto.verify_mode = False, ssl.CERT_NONE  # bastion em 127.0.0.1, com certificado próprio
    def bastion(metodo, rota, dados=None):
        r = urllib.request.Request(f"{valores['DEN_BASTION_ENDERECO']}/@warpgate/admin/api{rota}", method=metodo,
                                   data=None if dados is None else json.dumps(dados).encode(),
                                   headers={"X-Warpgate-Token": valores["DEN_BASTION_CHAVE"], "Content-Type": "application/json"})
        with urllib.request.urlopen(r, context=contexto) as resposta:
            corpo = resposta.read()
            return json.loads(corpo) if corpo else None
    # O bastion lê pelo endereço da borda, que leva sempre ao nó ativo do cofre (o que acabou de ser gravado).
    dados = {"name": "den-cofre", "backend_type": "openbao", "address": valores.get("DEN_COFRE_ENDERECO", endereco), "tls_skip_verify": False, "allowed_paths": ["den/"],
             "auth": {"method": "AppRole", "role_id": valores["DEN_COFRE_BASTION_PAPEL"], "secret_id": valores["DEN_COFRE_BASTION_SEGREDO"]}}
    existente = [b for b in bastion("GET", "/secret-backends") if b["name"] == "den-cofre"]
    if existente:
        bastion("PUT", f"/secret-backends/{existente[0]['id']}", dados)
    else:
        bastion("POST", "/secret-backends", dados)
    print("cofre configurado")


if __name__ == "__main__":
    main()
