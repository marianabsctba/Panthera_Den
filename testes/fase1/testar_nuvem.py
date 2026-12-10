"""Fase 1: conta da AWS, contra a instalação de verdade e uma conta de laboratório (moto, emulador da AWS).

    sudo bash infra/laboratorio.sh
    sudo bash testes/rodar.sh testes/fase1/testar_nuvem.py

Confere que a conta da AWS entra no catálogo com a chave de acesso no cofre, que o Den troca a chave pelo próprio
usuário do IAM (a nova entra, a antiga não), que a chave errada dá motivo claro, que a descoberta acha quem é
administrador na conta (também pelo grupo, por política própria e o papel), que quem tem o acesso aprovado recebe
credenciais temporárias do papel com o e-mail na sessão, que quando o acesso cai o Den grava no papel a negação das
sessões dela, e que a chave retirada com controle duplo é trocada quando volta.

O moto confere a assinatura das chaves e as políticas, mas não avalia condições (aws:SourceIdentity, aws:TokenIssueTime):
lá a negação vale para todas as sessões do papel. O teste confere o documento gravado, que é o que a AWS avalia.
"""

import json
import subprocess
import sys
from pathlib import Path

import boto3
import botocore.exceptions
import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "trabalhador"))
from apoio import RODADA, VALORES, api, banco, esperar, fim, organizacao, pessoa, registrar  # noqa: E402
from den_trabalhador import troca_aws  # noqa: E402

COFRE = VALORES["DEN_COFRE_ENDERECO"] + "/v1"
RAIZ = {"X-Vault-Token": VALORES["DEN_COFRE_RAIZ"]}
NUVEM = ("127.0.0.1", 14566)


def laboratorio():
    return json.loads(subprocess.run(["docker", "exec", "den-lab-nuvem", "cat", "/lab/credenciais.json"], capture_output=True, text=True,
                                     check=True).stdout)


def devolver_ao_laboratorio(dados):
    subprocess.run(["docker", "exec", "-i", "den-lab-nuvem", "sh", "-c", "cat > /lab/credenciais.json"], input=json.dumps(dados), text=True, check=True)


def no_cofre(org, recurso):
    return httpx.get(f"{COFRE}/den/data/{org}/{recurso}", headers=RAIZ).json()["data"]["data"]


def cliente(servico, chave, segredo, token=None):
    return boto3.client(servico, endpoint_url=f"https://{NUVEM[0]}:{NUVEM[1]}", verify=False, region_name="us-east-1",
                        aws_access_key_id=chave, aws_secret_access_key=segredo, aws_session_token=token)


def entra(chave, segredo, token=None):
    try:
        return cliente("sts", chave, segredo, token).get_caller_identity()["Arn"]
    except botocore.exceptions.ClientError:
        return None


def administra(sessao):
    """O GetCallerIdentity a AWS não deixa negar: a prova é uma ação de verdade."""
    try:
        cliente("iam", sessao["chave_de_acesso"], sessao["segredo"], sessao["token"]).list_users()
        return True
    except botocore.exceptions.ClientError:
        return False


def ultima_troca(recurso):
    return banco.execute("SELECT motivo, estado, erro FROM rotacoes WHERE recurso_id = %s ORDER BY pedida_em DESC LIMIT 1", (recurso,)).fetchone()


def trocou(recurso, motivo=None):
    u = ultima_troca(recurso)
    return u is not None and (u["estado"] != "pendente" or u["erro"] is not None) and (motivo is None or u["motivo"] == motivo)


def estado(retirada):
    return banco.execute("SELECT estado FROM retiradas WHERE id = %s", (retirada,)).fetchone()["estado"]


lab = laboratorio()
INTEGRACAO, DEPLOY = lab["integracao"], lab["svc_deploy"]
if not entra(INTEGRACAO["chave"], INTEGRACAO["segredo"]) or not entra(DEPLOY["chave"], DEPLOY["segredo"]):
    sys.exit("as chaves do laboratório não entram mais: suba de novo o den-lab-nuvem (docker restart den-lab-nuvem)")
print(f"== rodada {RODADA}")
org = organizacao(f"nuvem-{RODADA}")
admin = pessoa(org, "Rita", "administrador")
aprovador = pessoa(org, "Caio", "aprovador")
membro = pessoa(org, "Lia", "membro")
auditor = pessoa(org, "Davi", "auditor")
email_do_membro = banco.execute("SELECT email FROM identidades WHERE organizacao_id = %s AND nome = 'Lia'", (org,)).fetchone()["email"]

DADOS = {"tipo": "nuvem", "alvo_host": NUVEM[0], "alvo_porta": NUVEM[1], "alvo_protocolo": "aws", "alvo_autenticacao": "senha",
         "alvo_conferir_certificado": False, "alvo_nuvem_conta": lab["conta"], "rotacao_dias": None, "rotacionar_apos_uso": False}
conta = deploy = None
try:
    print("== cadastro")
    r = api(membro, "POST", "/api/recursos", json={**DADOS, "nome": f"x-{RODADA}", "alvo_usuario": "den-integracao"})
    registrar("membro não cadastra conta da AWS", r.status_code == 403, r.status_code)
    r = api(admin, "POST", "/api/recursos", json={**DADOS, "alvo_protocolo": "ssh", "nome": f"y-{RODADA}", "alvo_usuario": "den-integracao"})
    registrar("conta da AWS só com o protocolo da AWS", r.status_code == 422, r.text)
    r = api(admin, "POST", "/api/recursos", json={**DADOS, "alvo_nuvem_conta": None, "nome": f"y-{RODADA}", "alvo_usuario": "den-integracao"})
    registrar("sem o número da conta não entra", r.status_code == 422, r.text)
    r = api(admin, "POST", "/api/recursos", json={**DADOS, "alvo_nuvem_papel": "arn:aws:iam::999999999999:role/den-admin", "nome": f"y-{RODADA}",
                                                   "alvo_usuario": "den-integracao"})
    registrar("papel de outra conta é recusado", r.status_code == 422, r.text)
    r = api(admin, "POST", "/api/recursos", json={**DADOS, "alvo_nuvem_papel": lab["papel"], "nome": f"aws-{RODADA}", "alvo_usuario": "den-integracao"})
    registrar("a conta da AWS entra no catálogo, com o papel", r.status_code == 201, r.text)
    conta = r.json()["id"]
    item = banco.execute("SELECT tipo, alvo_protocolo, alvo_nuvem_conta, alvo_nuvem_papel, rotaciona FROM recursos WHERE id = %s", (conta,)).fetchone()
    registrar("como nuvem, com conta, papel e troca da chave", item["tipo"] == "nuvem" and item["alvo_protocolo"] == "aws"
              and item["alvo_nuvem_conta"] == lab["conta"] and item["alvo_nuvem_papel"] == lab["papel"] and item["rotaciona"], item)
    r = api(admin, "PUT", f"/api/recursos/{conta}/credencial", json={"senha": INTEGRACAO["segredo"]})
    registrar("sem a chave de acesso a credencial é recusada", r.status_code == 422, r.text)
    r = api(admin, "PUT", f"/api/recursos/{conta}/credencial", json={"senha": INTEGRACAO["segredo"], "chave_de_acesso": INTEGRACAO["chave"]})
    registrar("chave de acesso e chave secreta vão para o cofre", r.status_code == 204 and no_cofre(org, conta).get("chave_de_acesso") == INTEGRACAO["chave"],
              r.text)

    print("== troca da chave pelo próprio usuário")
    deploy = api(admin, "POST", "/api/recursos", json={**DADOS, "nome": f"svc-deploy-{RODADA}", "alvo_usuario": "svc-deploy"}).json()["id"]
    api(admin, "PUT", f"/api/recursos/{deploy}/credencial", json={"senha": DEPLOY["segredo"], "chave_de_acesso": DEPLOY["chave"]})
    r = api(membro, "POST", f"/api/recursos/{deploy}/trocar-senha")
    registrar("membro não manda trocar", r.status_code == 403, r.status_code)
    r = api(admin, "POST", f"/api/recursos/{deploy}/trocar-senha")
    registrar("a administração manda trocar agora", r.status_code in (200, 202), r.text)
    registrar("o Den troca a chave no IAM", esperar(lambda: trocou(deploy, "manual"), 60) and ultima_troca(deploy)["estado"] == "feita", ultima_troca(deploy))
    nova = no_cofre(org, deploy)
    registrar("a chave nova está no cofre, sem sobra de troca", nova["chave_de_acesso"] != DEPLOY["chave"] and "chave_em_troca" not in nova, list(nova))
    registrar("a nova entra na AWS", entra(nova["chave_de_acesso"], nova["senha"]) == f"arn:aws:iam::{lab['conta']}:user/svc-deploy")
    registrar("a antiga não entra mais", entra(DEPLOY["chave"], DEPLOY["segredo"]) is None)
    chaves = cliente("iam", nova["chave_de_acesso"], nova["senha"]).list_access_keys(UserName="svc-deploy")["AccessKeyMetadata"]
    registrar("o usuário fica com uma chave só", [k["AccessKeyId"] for k in chaves] == [nova["chave_de_acesso"]], chaves)
    registrar("nenhuma chave secreta aparece na auditoria", banco.execute(
        "SELECT count(*) AS n FROM auditoria WHERE dados::text LIKE %s OR dados::text LIKE %s",
        (f"%{nova['senha']}%", f"%{DEPLOY['segredo']}%")).fetchone()["n"] == 0)

    print("== motivo claro")
    errada = api(admin, "POST", "/api/recursos", json={**DADOS, "nome": f"errada-{RODADA}", "alvo_usuario": "dev-pedro"}).json()["id"]
    api(admin, "PUT", f"/api/recursos/{errada}/credencial", json={"senha": "naoEstaChaveSecreta", "chave_de_acesso": "AKIAFALSAFALSAFALSA0"})
    api(admin, "POST", f"/api/recursos/{errada}/trocar-senha")
    registrar("chave errada no cofre: a troca falha com o motivo claro",
              esperar(lambda: trocou(errada), 60) and ultima_troca(errada)["estado"] != "feita" and "não abre" in (ultima_troca(errada)["erro"] or ""),
              ultima_troca(errada))
    banco.execute("UPDATE rotacoes SET estado = 'falhou' WHERE recurso_id = %s AND estado = 'pendente'", (errada,))
    api(admin, "DELETE", f"/api/recursos/{errada}/credencial")

    print("== descoberta na conta")
    r = api(admin, "POST", f"/api/recursos/{conta}/descobrir")
    registrar("a administração pede a varredura da conta", r.status_code in (200, 202, 409), r.text)

    def varredura():
        return banco.execute("SELECT estado, encontradas, erro FROM varreduras WHERE recurso_id = %s ORDER BY pedida_em DESC LIMIT 1",
                             (conta,)).fetchone()
    registrar("varredura feita, com identidades", esperar(lambda: (v := varredura()) and v["estado"] != "pendente", 90)
              and varredura()["estado"] == "feita" and varredura()["encontradas"] >= 7, varredura())
    contas = {c["nome"]: c for c in api(auditor, "GET", "/api/descobertas").json()["contas"] if c["destino"].startswith("aws://")}

    def achada(nome):
        return contas.get(nome) or {}
    registrar("a destino é a conta da AWS", all(c["destino"].startswith(f"aws://{lab['conta']}@") for c in contas.values()), list(contas.values())[:1])
    registrar("administradora com AdministratorAccess aparece, também por entrar na console sem MFA", achada("adm-carla").get("privilegiada")
              and any("AdministratorAccess" in m for m in achada("adm-carla")["motivos"])
              and any("MFA" in m for m in achada("adm-carla")["motivos"]), achada("adm-carla"))
    registrar("quem é administrador pelo grupo também aparece", achada("ops-rui").get("privilegiada")
              and any("grupo Admins" in m for m in achada("ops-rui")["motivos"]), achada("ops-rui"))
    registrar("a conta de serviço com política própria de tudo aparece", achada("svc-deploy").get("privilegiada")
              and any("tudo" in m for m in achada("svc-deploy")["motivos"]), achada("svc-deploy"))
    registrar("o papel de administração aparece como papel", achada("papel/den-admin").get("privilegiada") and achada("papel/den-admin")["tipo"] == "papel",
              achada("papel/den-admin"))
    registrar("o papel só de leitura e o usuário comum aparecem sem privilégio", achada("papel/leitura") and not achada("papel/leitura")["privilegiada"]
              and achada("dev-pedro") and not achada("dev-pedro")["privilegiada"], (achada("papel/leitura"), achada("dev-pedro")))
    registrar("os usuários do Den aparecem como no cofre", achada("den-integracao").get("situacao") == "gerenciada"
              and achada("svc-deploy").get("situacao") == "gerenciada", (achada("den-integracao"), achada("svc-deploy")))
    r = api(admin, "POST", f"/api/descobertas/{achada('papel/den-admin')['id']}/gerenciar", json={"nome": f"papel-{RODADA}"})
    registrar("papel não vira credencial no cofre", r.status_code == 422, r.text)
    r = api(admin, "POST", f"/api/descobertas/{achada('adm-carla')['id']}/gerenciar", json={"nome": f"adm-carla-{RODADA}"})
    registrar("o usuário achado vira conta da AWS no catálogo", r.status_code == 201, r.text)
    if r.status_code == 201:
        novo = banco.execute("SELECT tipo, alvo_protocolo, alvo_usuario, alvo_nuvem_conta FROM recursos WHERE id = %s", (r.json()["recurso_id"],)).fetchone()
        registrar("na mesma conta, com o protocolo da AWS", novo["tipo"] == "nuvem" and novo["alvo_protocolo"] == "aws"
                  and novo["alvo_usuario"] == "adm-carla" and novo["alvo_nuvem_conta"] == lab["conta"], novo)

    print("== sessão temporária do papel")
    direito = api(admin, "POST", f"/api/recursos/{conta}/direitos", json={"nome": "administração", "privilegiado": True, "exige_aprovacao": True,
                                                                          "horas_maximas": 2}).json()["id"]
    r = api(membro, "POST", f"/api/meus-servidores/{conta}/aws")
    registrar("sem o acesso aprovado não há sessão", r.status_code == 404, r.text)
    pedido = api(membro, "POST", "/api/pedidos", json={"direito_id": direito, "motivo": "ajustar o bucket de logs", "horas": 1}).json()["id"]
    api(aprovador, "POST", f"/api/pedidos/{pedido}/decidir", json={"aprovar": True, "motivo": "ok"})
    servidores = api(membro, "GET", "/api/meus-servidores").json()["servidores"]
    registrar("a conta aparece em Meus servidores", any(s["recurso_id"] == conta and s["protocolo"] == "aws" for s in servidores), servidores)
    r = api(auditor, "POST", f"/api/meus-servidores/{conta}/aws")
    registrar("quem não tem o acesso não recebe sessão", r.status_code in (403, 404), r.status_code)
    r = api(membro, "POST", f"/api/meus-servidores/{conta}/aws")
    sessao = r.json() if r.status_code == 200 else {}
    registrar("quem tem o acesso recebe credenciais temporárias", r.status_code == 200 and sessao.get("token") and r.headers.get("cache-control") == "no-store",
              r.text[:300])
    registrar("a sessão é do papel, com o e-mail da pessoa", sessao.get("identidade") == f"arn:aws:sts::{lab['conta']}:assumed-role/den-admin/{email_do_membro}",
              sessao.get("identidade"))
    registrar("sem link da console fora da AWS de verdade", sessao.get("link_do_console") is None)
    registrar("as credenciais entram e administram a conta", entra(sessao.get("chave_de_acesso"), sessao.get("segredo"), sessao.get("token")) is not None
              and administra(sessao))
    emitida = banco.execute("SELECT dados FROM auditoria WHERE organizacao_id = %s AND acao = 'nuvem.sessao_emitida' ORDER BY id DESC LIMIT 1",
                            (org,)).fetchone()
    registrar("a sessão fica na auditoria, sem o segredo", emitida and emitida["dados"]["identidade"] == sessao.get("identidade")
              and sessao.get("segredo") not in json.dumps(emitida["dados"]) and sessao.get("token") not in json.dumps(emitida["dados"]), emitida)

    print("== acesso revogado")
    concessao = banco.execute("SELECT id FROM concessoes WHERE direito_id = %s AND revogada_em IS NULL", (direito,)).fetchone()["id"]
    r = api(admin, "POST", f"/api/concessoes/{concessao}/revogar", json={"motivo": "acesso não é mais necessário"})
    registrar("a administração revoga o acesso", r.status_code == 200, r.text)

    def revogacao():
        return banco.execute("SELECT concluida_em, erro, tentativas FROM saida WHERE organizacao_id = %s AND tipo = 'nuvem.retirar' ORDER BY id DESC LIMIT 1",
                             (org,)).fetchone()
    registrar("a negação das sessões dela vai para a AWS", esperar(lambda: (x := revogacao()) and x["concluida_em"], 60), revogacao())
    integracao = no_cofre(org, conta)
    politica = cliente("iam", integracao["chave_de_acesso"], integracao["senha"]).get_role_policy(RoleName="den-admin", PolicyName=troca_aws.REVOGACOES)
    documento = politica["PolicyDocument"]
    documento = json.loads(documento) if isinstance(documento, str) else documento
    dela = [d for d in documento["Statement"] if d["Condition"]["StringEquals"]["aws:SourceIdentity"] == email_do_membro]
    registrar("no papel, a negação de tudo às sessões dela emitidas até agora", len(dela) == 1 and dela[0]["Effect"] == "Deny" and dela[0]["Action"] == "*"
              and "aws:TokenIssueTime" in dela[0]["Condition"]["DateLessThan"], documento)
    registrar("a sessão que ela recebeu não administra mais a conta", not administra(sessao))
    r = api(membro, "POST", f"/api/meus-servidores/{conta}/aws")
    registrar("e ela não recebe sessão nova", r.status_code == 404, r.status_code)

    print("== retirada da chave")
    direito_deploy = api(admin, "POST", f"/api/recursos/{deploy}/direitos", json={"nome": "uso da chave", "privilegiado": True, "exige_aprovacao": True,
                                                                                  "horas_maximas": 4}).json()["id"]
    api(admin, "PUT", f"/api/recursos/{deploy}/rotacao", json={"dias": None, "apos_uso": True})
    pedido = api(membro, "POST", "/api/pedidos", json={"direito_id": direito_deploy, "motivo": "deploy manual do hotfix", "horas": 2}).json()["id"]
    api(aprovador, "POST", f"/api/pedidos/{pedido}/decidir", json={"aprovar": True, "motivo": "ok"})
    retirada = api(membro, "POST", "/api/retiradas", json={"recurso_id": deploy, "motivo": "hotfix, chamado 9120", "minutos": 30}).json()["id"]
    r = api(aprovador, "POST", f"/api/retiradas/{retirada}/decidir", json={"aprovar": True})
    registrar("outra pessoa aprova a retirada", r.status_code == 200 and estado(retirada) == "em_uso", r.text)
    vista = api(membro, "POST", f"/api/retiradas/{retirada}/revelar").json()
    registrar("a retirada mostra a chave de acesso e a secreta, que entram", vista.get("chave_de_acesso") and entra(vista["chave_de_acesso"], vista["senha"]))
    r = api(membro, "POST", f"/api/retiradas/{retirada}/devolver")
    registrar("devolvida, a troca entra na fila", r.status_code == 200 and r.json()["troca_na_fila"], r.text)
    registrar("o Den troca a chave que foi vista", esperar(lambda: trocou(deploy, "retirada"), 60) and ultima_troca(deploy)["estado"] == "feita",
              ultima_troca(deploy))
    agora = no_cofre(org, deploy)
    registrar("a chave vista não entra mais, a nova entra", not entra(vista["chave_de_acesso"], vista["senha"]) and entra(agora["chave_de_acesso"], agora["senha"]))

    print("== auditoria")
    acoes = {l["acao"] for l in api(admin, "GET", "/api/auditoria").json()["itens"]}
    registrar("sessão, retirada e revogação ficam na auditoria", {"nuvem.sessao_emitida", "retirada.pedida", "senha.revelada", "retirada.devolvida"} <= acoes, acoes)
    registrar("a cadeia continua inteira", api(admin, "GET", "/api/auditoria/conferir").json()["inteira"])
finally:
    # A conta de serviço sai da rotação e a chave que ficou valendo volta ao arquivo do laboratório; a negação sai do
    # papel (no moto ela vale para todas as sessões), para a próxima rodada começar do mesmo jeito.
    for x in (conta, deploy):
        if x:
            banco.execute("UPDATE recursos SET rotacao_dias = NULL, rotacionar_apos_uso = false WHERE id = %s", (x,))
            banco.execute("UPDATE retiradas SET estado = 'encerrada', fechada_em = now() WHERE recurso_id = %s AND estado = 'em_uso'", (x,))
            banco.execute("UPDATE rotacoes SET estado = 'falhou', erro = 'teste encerrado' WHERE recurso_id = %s AND estado = 'pendente'", (x,))
    if deploy:
        vale = no_cofre(org, deploy)
        if entra(vale["chave_de_acesso"], vale["senha"]):
            lab["svc_deploy"].update(chave=vale["chave_de_acesso"], segredo=vale["senha"])
            devolver_ao_laboratorio(lab)
            try:
                cliente("iam", vale["chave_de_acesso"], vale["senha"]).delete_role_policy(RoleName="den-admin", PolicyName=troca_aws.REVOGACOES)
            except botocore.exceptions.ClientError:
                pass

fim()
