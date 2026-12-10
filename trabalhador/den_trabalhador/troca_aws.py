"""Contas da AWS: chave de acesso trocada pelo próprio usuário do IAM, sessão temporária por papel (STS) para quem tem o
acesso aprovado, revogação dessa sessão, e as identidades privilegiadas da conta.

O recurso é uma conta da AWS: a credencial no cofre é a chave de acesso de um usuário do IAM (o "chave_de_acesso" e o
"senha", que é a chave secreta). A troca é feita pelo próprio usuário: cria a chave nova, confere que ela entra, e só
então apaga a antiga, usando a nova. Com um papel (ARN) no cadastro, quem tem o acesso aprovado recebe credenciais
temporárias desse papel, pelo tempo que resta do acesso (no máximo uma hora por vez), com o e-mail como SourceIdentity:
fica no CloudTrail quem foi, e a AWS não deixa a sessão trocar esse nome. Quando o acesso cai, o Den grava no papel uma
política que nega tudo às sessões daquela pessoa emitidas até ali (a mesma ideia do "revogar sessões ativas" da
console da AWS, só que por pessoa).

Endereço "amazonaws.com" é a AWS de verdade; outro endereço é um endpoint próprio (o laboratório, ou uma nuvem
compatível), sempre em HTTPS.
"""

import datetime
import hashlib
import json
import time
import urllib.parse
import warnings

import boto3
import botocore.config
import botocore.exceptions
import httpx

AWS = "amazonaws.com"
TEMPO = 15
SESSAO_MAXIMA = 3600
SESSAO_MINIMA = 900
REVOGACOES = "den-revogacoes"
# Sessão de papel dura até 12 horas: a negação mais velha que isso não alcança mais ninguém e sai da política.
VALIDADE_DA_REVOGACAO = datetime.timedelta(hours=12)
POLITICAS_DE_ADMINISTRACAO = {"AdministratorAccess": "AdministratorAccess (tudo na conta)", "IAMFullAccess": "IAMFullAccess (cria e muda identidades)",
                              "PowerUserAccess": "PowerUserAccess (tudo, menos o IAM)"}
CHAVE_VELHA = datetime.timedelta(days=90)
# Endpoint próprio com a conferência do certificado desligada é escolha do cadastro (e fica na auditoria): sem aviso a cada chamada.
warnings.filterwarnings("ignore", message="Unverified HTTPS request")


def _cliente(servico, host, porta, chave, segredo, token=None, conferir=True):
    endpoint = None if host == AWS else f"https://{host}:{porta}"
    return boto3.client(servico, endpoint_url=endpoint, region_name="us-east-1", aws_access_key_id=chave, aws_secret_access_key=segredo,
                        aws_session_token=token, verify=conferir if endpoint else True,
                        config=botocore.config.Config(connect_timeout=TEMPO, read_timeout=TEMPO, retries={"max_attempts": 2}))


def quem_sou(host, porta, chave, segredo, conferir=True):
    return _cliente("sts", host, porta, chave, segredo, conferir=conferir).get_caller_identity()["Arn"]


def _esperar_valer(host, porta, chave, segredo, conferir):
    """Chave nova do IAM leva alguns segundos para valer em todas as regiões da AWS."""
    limite = time.monotonic() + 60
    while True:
        try:
            return quem_sou(host, porta, chave, segredo, conferir)
        except botocore.exceptions.ClientError as erro:
            if not senha_recusada(erro) or time.monotonic() > limite:
                raise
            time.sleep(3)


def trocar_chave(host, porta, usuario, chave, segredo, conferir=True, ao_criar=None):
    """Troca a chave de acesso do usuário pela própria chave. Devolve (chave nova, segredo novo).

    `ao_criar(chave, segredo)` é chamado assim que a nova existe, antes de apagar a antiga: o rotacionador a guarda no
    cofre como "em troca", e uma queda no meio não perde nenhuma das duas."""
    iam = _cliente("iam", host, porta, chave, segredo, conferir=conferir)
    # O IAM aceita duas chaves por usuário: uma sobra de troca pela metade (que não é a do cofre) sai antes.
    for outra in iam.list_access_keys(UserName=usuario)["AccessKeyMetadata"]:
        if outra["AccessKeyId"] != chave:
            iam.delete_access_key(UserName=usuario, AccessKeyId=outra["AccessKeyId"])
    nova = iam.create_access_key(UserName=usuario)["AccessKey"]
    if ao_criar:
        ao_criar(nova["AccessKeyId"], nova["SecretAccessKey"])
    _esperar_valer(host, porta, nova["AccessKeyId"], nova["SecretAccessKey"], conferir)
    _cliente("iam", host, porta, nova["AccessKeyId"], nova["SecretAccessKey"], conferir=conferir).delete_access_key(
        UserName=usuario, AccessKeyId=chave)
    return nova["AccessKeyId"], nova["SecretAccessKey"]


def nome_da_sessao(email):
    """O nome da sessão do papel aceita letras, números e =,.@_- , até 64 caracteres."""
    return "".join(c if c.isalnum() or c in "=,.@_-" else "-" for c in email)[:64]


def emitir_sessao(host, porta, chave, segredo, papel, email, segundos, conferir=True):
    """Credenciais temporárias do papel para esta pessoa. A AWS não emite menos de 15 minutos."""
    segundos = max(SESSAO_MINIMA, min(SESSAO_MAXIMA, int(segundos)))
    sts = _cliente("sts", host, porta, chave, segredo, conferir=conferir)
    r = sts.assume_role(RoleArn=papel, RoleSessionName=nome_da_sessao(email), SourceIdentity=nome_da_sessao(email), DurationSeconds=segundos)
    c = r["Credentials"]
    return {"chave_de_acesso": c["AccessKeyId"], "segredo": c["SecretAccessKey"], "token": c["SessionToken"],
            "expira_em": c["Expiration"].isoformat(), "identidade": r["AssumedRoleUser"]["Arn"]}


def link_do_console(credenciais, destino="https://console.aws.amazon.com/"):
    """O link que abre a console da AWS já com a sessão temporária (federação da AWS). Só existe na AWS de verdade."""
    sessao = json.dumps({"sessionId": credenciais["chave_de_acesso"], "sessionKey": credenciais["segredo"], "sessionToken": credenciais["token"]})
    r = httpx.get("https://signin.aws.amazon.com/federation", params={"Action": "getSigninToken", "Session": sessao}, timeout=TEMPO)
    r.raise_for_status()
    return "https://signin.aws.amazon.com/federation?" + urllib.parse.urlencode(
        {"Action": "login", "Issuer": "Panthera Den", "Destination": destino, "SigninToken": r.json()["SigninToken"]})


def _papel(arn):
    return arn.split(":role/", 1)[1].split("/")[-1]


def revogar(host, porta, chave, segredo, papel, email, conferir=True, agora=None):
    """Nega tudo às sessões que esta pessoa recebeu do papel até agora. As sessões novas, de um acesso novo, valem."""
    agora = agora or datetime.datetime.now(datetime.timezone.utc)
    iam = _cliente("iam", host, porta, chave, segredo, conferir=conferir)
    nome = _papel(papel)
    try:
        atual = iam.get_role_policy(RoleName=nome, PolicyName=REVOGACOES)["PolicyDocument"]
        if isinstance(atual, str):
            atual = json.loads(urllib.parse.unquote(atual))
    except botocore.exceptions.ClientError as erro:
        if erro.response["Error"]["Code"] != "NoSuchEntity":
            raise
        atual = {"Version": "2012-10-17", "Statement": []}
    sid = "Den" + hashlib.sha256(email.lower().encode()).hexdigest()[:24]
    limite = (agora - VALIDADE_DA_REVOGACAO).strftime("%Y-%m-%dT%H:%M:%SZ")
    declaracoes = [d for d in atual.get("Statement", []) if d.get("Sid") != sid
                   and d.get("Condition", {}).get("DateLessThan", {}).get("aws:TokenIssueTime", "") > limite]
    declaracoes.append({"Sid": sid, "Effect": "Deny", "Action": "*", "Resource": "*",
                        "Condition": {"DateLessThan": {"aws:TokenIssueTime": agora.strftime("%Y-%m-%dT%H:%M:%SZ")},
                                      "StringEquals": {"aws:SourceIdentity": nome_da_sessao(email)}}})
    iam.put_role_policy(RoleName=nome, PolicyName=REVOGACOES, PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": declaracoes}))
    return sid


def senha_recusada(erro):
    return isinstance(erro, botocore.exceptions.ClientError) and erro.response.get("Error", {}).get("Code") in (
        "InvalidClientTokenId", "SignatureDoesNotMatch", "UnrecognizedClientException", "AuthFailure")


def erro_de_rede(erro):
    return isinstance(erro, (botocore.exceptions.EndpointConnectionError, botocore.exceptions.ConnectTimeoutError,
                             botocore.exceptions.ReadTimeoutError, botocore.exceptions.SSLError, botocore.exceptions.ConnectionClosedError))


def _politicas_perigosas(iam, anexadas, inline):
    """Os motivos de um conjunto de políticas dar poder sobre a conta."""
    motivos = []
    for p in anexadas:
        nome = p["PolicyArn"].rsplit("/", 1)[-1]
        if nome in POLITICAS_DE_ADMINISTRACAO and p["PolicyArn"].startswith("arn:aws:iam::aws:policy/"):
            motivos.append(POLITICAS_DE_ADMINISTRACAO[nome])
    for nome, documento in inline:
        if isinstance(documento, str):
            documento = json.loads(urllib.parse.unquote(documento))
        declaracoes = documento.get("Statement", [])
        for d in declaracoes if isinstance(declaracoes, list) else [declaracoes]:
            acoes = d.get("Action", [])
            acoes = [acoes] if isinstance(acoes, str) else acoes
            if d.get("Effect") == "Allow" and ("*" in acoes or "iam:*" in acoes):
                motivos.append(f"política própria {nome} com {'tudo (*)' if '*' in acoes else 'iam:*'}")
                break
    return motivos


def contas_privilegiadas(host, porta, chave, segredo, conferir=True, agora=None):
    """Usuários e papéis do IAM, cada um com o motivo de ser privilegiado: política de administração (também pelo grupo),
    política própria com tudo, chave de acesso com mais de 90 dias, entrada na console sem MFA."""
    agora = agora or datetime.datetime.now(datetime.timezone.utc)
    iam = _cliente("iam", host, porta, chave, segredo, conferir=conferir)
    contas = []
    grupos = {}
    for g in iam.list_groups()["Groups"]:
        anexadas = iam.list_attached_group_policies(GroupName=g["GroupName"])["AttachedPolicies"]
        inline = [(n, iam.get_group_policy(GroupName=g["GroupName"], PolicyName=n)["PolicyDocument"])
                  for n in iam.list_group_policies(GroupName=g["GroupName"])["PolicyNames"]]
        grupos[g["GroupName"]] = _politicas_perigosas(iam, anexadas, inline)
    for u in iam.list_users()["Users"]:
        nome = u["UserName"]
        anexadas = iam.list_attached_user_policies(UserName=nome)["AttachedPolicies"]
        inline = [(n, iam.get_user_policy(UserName=nome, PolicyName=n)["PolicyDocument"]) for n in iam.list_user_policies(UserName=nome)["PolicyNames"]]
        motivos = _politicas_perigosas(iam, anexadas, inline)
        for g in iam.list_groups_for_user(UserName=nome)["Groups"]:
            motivos += [f"{m}, pelo grupo {g['GroupName']}" for m in grupos.get(g["GroupName"], [])]
        chaves = iam.list_access_keys(UserName=nome)["AccessKeyMetadata"]
        velhas = [k["AccessKeyId"] for k in chaves if k["Status"] == "Active" and agora - k["CreateDate"] > CHAVE_VELHA]
        try:
            iam.get_login_profile(UserName=nome)
            console = True
        except botocore.exceptions.ClientError:
            console = False
        sem_mfa = console and not iam.list_mfa_devices(UserName=nome)["MFADevices"]
        risco = []
        if velhas:
            risco.append("chave de acesso com mais de 90 dias")
        if sem_mfa:
            risco.append("entra na console sem MFA")
        contas.append({"nome": nome, "login": nome, "tipo": "conta_de_servico" if chaves and not console else "usuario",
                       "privilegiada": bool(motivos), "motivos": motivos + (risco if motivos else []),
                       "detalhes": {"arn": u["Arn"], "console": console, "mfa": console and not sem_mfa, "chaves": len(chaves),
                                    "riscos": risco}})
    for p in iam.list_roles()["Roles"]:
        if p["Path"].startswith("/aws-service-role/"):
            continue
        nome = p["RoleName"]
        anexadas = iam.list_attached_role_policies(RoleName=nome)["AttachedPolicies"]
        inline = [(n, iam.get_role_policy(RoleName=nome, PolicyName=n)["PolicyDocument"]) for n in iam.list_role_policies(RoleName=nome)["PolicyNames"]
                  if n != REVOGACOES]
        motivos = _politicas_perigosas(iam, anexadas, inline)
        contas.append({"nome": f"papel/{nome}", "login": nome, "tipo": "papel", "privilegiada": bool(motivos), "motivos": motivos,
                       "detalhes": {"arn": p["Arn"]}})
    return contas
