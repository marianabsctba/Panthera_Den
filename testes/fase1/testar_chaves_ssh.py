"""Fase 1: chave SSH da própria conta no cofre, contra a instalação de verdade e o servidor SSH de laboratório.

    sudo bash infra/laboratorio.sh
    sudo bash testes/rodar.sh testes/fase1/testar_chaves_ssh.py

Confere que a chave privada da conta vai para o cofre (e só a parte pública fica no Den), que o bastion entra com ela,
que o Den troca a chave no authorized_keys (a nova entra, a antiga não, as outras linhas ficam), que o bastion passa a
usar a nova sem ninguém mexer nele, que a troca acontece depois do uso e depois da retirada, e que a descoberta lê as
chaves autorizadas e aponta a que o Den não conhece. No fim, tira do servidor de laboratório as chaves deste teste.
"""

import secrets
import subprocess
import sys
from pathlib import Path

import httpx
import paramiko
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "trabalhador"))
from apoio import (RODADA, SENHAS, VALORES, abrir_ssh, api, banco, entrar_no_bastion, esperar, fim, ler_ate, organizacao,  # noqa: E402
                   pessoa, registrar)
from den_trabalhador import troca  # noqa: E402

COFRE = VALORES["DEN_COFRE_ENDERECO"] + "/v1"
RAIZ = {"X-Vault-Token": VALORES["DEN_COFRE_RAIZ"]}
MARCA = f"teste-chaves-{RODADA}"


def no_cofre(org, recurso):
    return httpx.get(f"{COFRE}/den/data/{org}/{recurso}", headers=RAIZ).json()["data"]["data"]


def no_servidor(script, entrada=None):
    """Como quem administra o servidor faria, direto no arquivo da conta den."""
    return subprocess.run(["docker", "exec", "-i", "-u", "1000", "den-laboratorio", "sh", "-c", script], input=entrada, capture_output=True,
                          text=True, check=True).stdout


def autorizadas():
    return no_servidor("cat /config/.ssh/authorized_keys")


def entra(privada):
    cliente = paramiko.SSHClient()
    cliente.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        cliente.connect("127.0.0.1", 2242, "den", pkey=troca.carregar_chave(privada), allow_agent=False, look_for_keys=False, timeout=10)
        return True
    except paramiko.AuthenticationException:
        return False
    finally:
        cliente.close()


def ultima(recurso):
    return banco.execute("SELECT estado, motivo, erro, tentativas FROM rotacoes WHERE recurso_id = %s ORDER BY pedida_em DESC LIMIT 1",
                         (recurso,)).fetchone()


def troca_feita(recurso, motivo, segundos=90):
    return esperar(lambda: (u := ultima(recurso)) is not None and u["motivo"] == motivo and u["estado"] == "feita", segundos)


def pelo_bastion(email, recurso):
    marca = secrets.token_hex(4)
    transporte = abrir_ssh(f"{email}:den-{recurso}", entrar_no_bastion(email, SENHAS[email]))
    try:
        canal = transporte.open_session()
        canal.get_pty()
        canal.invoke_shell()
        ler_ate(canal, "$")
        canal.send(f"echo chave-{marca}\n")
        return f"chave-{marca}" in ler_ate(canal, f"chave-{marca}\r\n")
    finally:
        transporte.close()


print(f"== rodada {RODADA}")
inicial = troca.nova_chave()
estranha = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
no_servidor("mkdir -p /config/.ssh && cat >> /config/.ssh/authorized_keys",
            f"{troca.chave_publica(inicial, MARCA)}\n{estranha} {MARCA}-estranha\n")
org = organizacao(f"chaves-{RODADA}")
admin = pessoa(org, "Bia", "administrador")
aprovador = pessoa(org, "Rui", "aprovador")
membro = pessoa(org, "Ivo", "membro")
eu = api(admin, "GET", "/api/eu").json()
DADOS = {"tipo": "servidor", "alvo_host": "127.0.0.1", "alvo_porta": 2242, "alvo_usuario": "den", "alvo_autenticacao": "senha",
         "alvo_credencial": "chave_ssh", "rotacao_dias": 30}
servidor = None
try:
    print("== cadastro")
    r = api(admin, "POST", "/api/recursos", json={**DADOS, "nome": f"x-{RODADA}", "alvo_autenticacao": "chave"})
    registrar("chave da conta é com a credencial no cofre", r.status_code == 422, r.text)
    r = api(admin, "POST", "/api/recursos", json={**DADOS, "nome": f"x-{RODADA}", "alvo_protocolo": "rdp", "alvo_porta": 3389})
    registrar("chave da conta é só de SSH", r.status_code == 422, r.text)
    r = api(admin, "POST", "/api/recursos", json={**DADOS, "nome": f"chave-{RODADA}"})
    registrar("o servidor entra no catálogo com a chave da conta", r.status_code == 201, r.text)
    servidor = r.json()["id"]
    r = api(admin, "PUT", f"/api/recursos/{servidor}/credencial", json={"senha": "nao-e-uma-chave"})
    registrar("o que não é chave privada é recusado", r.status_code == 422, r.text)
    com_frase = ed25519.Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                                                    serialization.BestAvailableEncryption(b"frase-secreta")).decode()
    r = api(admin, "PUT", f"/api/recursos/{servidor}/credencial", json={"senha": com_frase})
    registrar("chave com frase é recusada, com o motivo", r.status_code == 422 and "frase" in r.text, r.text)
    r = api(admin, "PUT", f"/api/recursos/{servidor}/credencial", json={"senha": inicial})
    registrar("a chave privada vai para o cofre", r.status_code == 204 and no_cofre(org, servidor)["senha"].strip() == inicial.strip(), r.text)
    item = next(x for x in api(admin, "GET", "/api/recursos").json() if x["id"] == servidor)
    registrar("a console mostra só a impressão digital", item["impressao_da_chave"] == troca.impressao(troca.chave_publica(inicial))
              and item["alvo_credencial"] == "chave_ssh" and item["rotaciona"], item["impressao_da_chave"])
    registrar("a chave privada não aparece na auditoria", banco.execute(
        "SELECT count(*) AS n FROM auditoria WHERE dados::text LIKE %s", (f"%{inicial.splitlines()[1]}%",)).fetchone()["n"] == 0)

    print("== pelo bastion")
    shell = api(admin, "POST", f"/api/recursos/{servidor}/direitos", json={"nome": "shell", "privilegiado": True, "exige_aprovacao": True,
                                                                           "horas_maximas": 1}).json()["id"]
    pedido = api(admin, "POST", "/api/pedidos", json={"direito_id": shell, "motivo": "manutenção", "horas": 1}).json()["id"]
    api(aprovador, "POST", f"/api/pedidos/{pedido}/decidir", json={"aprovar": True, "motivo": "ok"})
    esperar(lambda: banco.execute("SELECT count(*) AS n FROM saida WHERE organizacao_id = %s AND concluida_em IS NULL", (org,)).fetchone()["n"] == 0, 30)
    registrar("o bastion entra com a chave da conta, que ninguém vê", pelo_bastion(eu["email"], servidor))

    print("== troca da chave")
    r = api(admin, "POST", f"/api/recursos/{servidor}/trocar-senha")
    registrar("a troca entra na fila", r.status_code == 202, r.text)
    registrar("o Den troca a chave no authorized_keys", troca_feita(servidor, "manual"), ultima(servidor))
    atual = no_cofre(org, servidor)
    nova = atual["senha"]
    registrar("a chave nova está no cofre, sem sobra de troca", troca.e_chave(nova) and nova.strip() != inicial.strip() and "senha_em_troca" not in atual,
              list(atual))
    registrar("a nova entra no servidor", entra(nova))
    registrar("a antiga não entra mais", not entra(inicial))
    linhas = autorizadas()
    registrar("no arquivo, a nova está e a antiga saiu", troca.chave_publica(nova).split()[1] in linhas
              and troca.chave_publica(inicial).split()[1] not in linhas)
    registrar("as outras chaves do arquivo ficaram (a do bastion e a de fora)", estranha.split()[1] in linhas and linhas.count("ssh-") >= 3, linhas.count("ssh-"))
    publica = banco.execute("SELECT alvo_chave_publica FROM recursos WHERE id = %s", (servidor,)).fetchone()["alvo_chave_publica"]
    registrar("o Den guarda só a parte pública da nova", publica.split()[1] == troca.chave_publica(nova).split()[1])
    registrar("o bastion passa a entrar com a nova sozinho", pelo_bastion(eu["email"], servidor))

    print("== depois do uso")
    concessao = banco.execute("SELECT id FROM concessoes WHERE pedido_id = %s", (pedido,)).fetchone()["id"]
    api(admin, "POST", f"/api/concessoes/{concessao}/revogar", json={"motivo": "manutenção concluída"})
    registrar("fechada a janela de acesso, a chave é trocada sozinha", troca_feita(servidor, "apos_uso"), ultima(servidor))
    depois = no_cofre(org, servidor)["senha"]
    registrar("a chave usada na sessão não entra mais, a nova entra", not entra(nova) and entra(depois))

    print("== descoberta das chaves")
    r = api(admin, "POST", f"/api/recursos/{servidor}/descobrir")
    registrar("a administração pede a varredura", r.status_code in (200, 202, 409), r.text)

    def varredura():
        return banco.execute("SELECT estado, erro FROM varreduras WHERE recurso_id = %s ORDER BY pedida_em DESC LIMIT 1", (servidor,)).fetchone()
    registrar("varredura feita, entrando com a chave da conta", esperar(lambda: (v := varredura()) and v["estado"] != "pendente", 90)
              and varredura()["estado"] == "feita", varredura())
    den = next((c for c in api(admin, "GET", "/api/descobertas").json()["contas"] if c["login"] == "den" and c["destino"].endswith(":2242")), {})
    chaves = {c["impressao"]: c for c in den.get("detalhes", {}).get("chaves", [])}
    registrar("as chaves autorizadas da conta aparecem, com a impressão", len(chaves) >= 3, list(chaves))
    registrar("a chave do cofre aparece como conhecida", (chaves.get(troca.impressao(troca.chave_publica(depois))) or {}).get("conhecida", "").startswith("cofre:"),
              chaves.get(troca.impressao(troca.chave_publica(depois))))
    registrar("a do bastion também", any(c["conhecida"] == "bastion" for c in chaves.values()), [c["conhecida"] for c in chaves.values()])
    registrar("a chave de fora aparece como desconhecida", (chaves.get(troca.impressao(estranha)) or {"conhecida": "?"})["conhecida"] is None
              and den["detalhes"]["chaves_desconhecidas"] >= 1, chaves.get(troca.impressao(estranha)))
    if den.get("privilegiada"):
        registrar("na conta privilegiada, a chave desconhecida vira motivo", any("SSH que o Den não conhece" in m for m in den["motivos"]), den["motivos"])

    print("== retirada da chave")
    pedido = api(membro, "POST", "/api/pedidos", json={"direito_id": shell, "motivo": "olhar o log", "horas": 1}).json()["id"]
    api(aprovador, "POST", f"/api/pedidos/{pedido}/decidir", json={"aprovar": True, "motivo": "ok"})
    retirada = api(membro, "POST", "/api/retiradas", json={"recurso_id": servidor, "motivo": "acesso de emergência, chamado 4410", "minutos": 30}).json()["id"]
    r = api(aprovador, "POST", f"/api/retiradas/{retirada}/decidir", json={"aprovar": True})
    registrar("outra pessoa aprova a retirada", r.status_code == 200, r.text)
    vista = api(membro, "POST", f"/api/retiradas/{retirada}/revelar").json().get("senha", "")
    registrar("a retirada entrega a chave privada, que entra", troca.e_chave(vista) and entra(vista))
    r = api(membro, "POST", f"/api/retiradas/{retirada}/devolver")
    registrar("devolvida, a troca entra na fila", r.status_code == 200 and r.json()["troca_na_fila"], r.text)
    registrar("o Den troca a chave que foi vista", troca_feita(servidor, "retirada"), ultima(servidor))
    registrar("a chave vista não entra mais, a nova entra", not entra(vista) and entra(no_cofre(org, servidor)["senha"]))

    print("== auditoria")
    acoes = {l["acao"] for l in api(admin, "GET", "/api/auditoria").json()["itens"]}
    registrar("gravação, trocas e retirada ficam na auditoria", {"credencial.gravada", "credencial.trocada", "senha.revelada"} <= acoes, acoes)
    registrar("a cadeia continua inteira", api(admin, "GET", "/api/auditoria/conferir").json()["inteira"])
finally:
    if servidor:
        banco.execute("UPDATE recursos SET rotacao_dias = NULL, rotacionar_apos_uso = false WHERE id = %s", (servidor,))
        banco.execute("UPDATE retiradas SET estado = 'encerrada', fechada_em = now() WHERE recurso_id = %s AND estado = 'em_uso'", (servidor,))
        banco.execute("UPDATE rotacoes SET estado = 'falhou', erro = 'teste encerrado' WHERE recurso_id = %s AND estado = 'pendente'", (servidor,))
        try:
            ficou = troca.chave_publica(no_cofre(org, servidor)["senha"]).split()[1]
        except Exception:
            ficou = "nenhuma"
    else:
        ficou = "nenhuma"
    # O servidor de laboratório volta como estava: saem a chave de fora e a que ficou valendo neste teste.
    no_servidor(f"f=/config/.ssh/authorized_keys; t=$(mktemp); grep -vF '{MARCA}' $f | grep -vF '{ficou}' | grep -vF 'panthera-den chave-{RODADA}' > $t; "
                "cat $t > $f; rm -f $t")

fim()
