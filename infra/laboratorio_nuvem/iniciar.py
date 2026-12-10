"""Conta da AWS de laboratório, no moto: monta o cenário e liga a autenticação.

O moto aceita qualquer chave nas primeiras INICIAIS chamadas; depois delas, só chave que existe no IAM, e as políticas
valem. O cenário é montado nessas chamadas, e o que sobra delas é gasto aqui mesmo, antes de alguém de fora chegar.
O moto guarda tudo na memória: a cada partida o cenário é outro, com chaves novas, gravadas em /lab/credenciais.json.

Cenário (conta 123456789012):
  den-integracao  usuário do Den (troca a própria chave, assume o papel, grava a revogação, lê o IAM)
  den-admin       papel que o Den empresta a quem tem o acesso aprovado (AdministratorAccess)
  leitura         papel só de leitura
  adm-carla       AdministratorAccess, entra na console sem MFA
  ops-rui         no grupo Admins (AdministratorAccess)
  svc-deploy      conta de serviço com chave e política própria com tudo
  dev-pedro       sem privilégio
"""

import json
import os
import subprocess
import time

import boto3
import botocore.exceptions
import urllib3

urllib3.disable_warnings()
INICIAIS = 40
CONTA = "123456789012"
ENDERECO = "https://127.0.0.1:4566"
TUDO = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
LEITURA = "arn:aws:iam::aws:policy/ReadOnlyAccess"

os.environ["INITIAL_NO_AUTH_ACTION_COUNT"] = str(INICIAIS)
os.environ["MOTO_IAM_LOAD_MANAGED_POLICIES"] = "true"
servidor = subprocess.Popen(["moto_server", "-H", "0.0.0.0", "-p", "4566", "--ssl"])
chamadas = 0


def cliente(servico, chave="montagem", segredo="montagem", token=None):
    return boto3.client(servico, endpoint_url=ENDERECO, verify=False, region_name="us-east-1",
                        aws_access_key_id=chave, aws_secret_access_key=segredo, aws_session_token=token)


def contar(resposta):
    global chamadas
    chamadas += 1
    return resposta


for _ in range(60):
    try:
        cliente("sts").get_caller_identity()
        chamadas += 1
        break
    except Exception:
        time.sleep(1)

iam = cliente("iam")
# Na AWS de verdade, as três primeiras ações vão presas ao próprio usuário (arn:aws:iam::<conta>:user/${aws:username}) e as
# do papel, ao papel; o moto só confere o Resource "*".
politica_do_den = contar(iam.create_policy(PolicyName="den-integracao", PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": ["iam:CreateAccessKey", "iam:DeleteAccessKey", "iam:ListAccessKeys"], "Resource": "*"},
    {"Effect": "Allow", "Action": ["sts:AssumeRole", "sts:SetSourceIdentity", "iam:GetRolePolicy", "iam:PutRolePolicy"], "Resource": "*"},
    {"Effect": "Allow", "Action": ["iam:List*", "iam:Get*", "sts:GetCallerIdentity"], "Resource": "*"}]})))["Policy"]["Arn"]
contar(iam.create_user(UserName="den-integracao"))
contar(iam.attach_user_policy(UserName="den-integracao", PolicyArn=politica_do_den))
integracao = contar(iam.create_access_key(UserName="den-integracao"))["AccessKey"]
# Na AWS de verdade, a confiança pode ser a conta inteira (":root"); o moto só aceita o usuário.
confianca = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{CONTA}:user/den-integracao"},
                                                                 "Action": ["sts:AssumeRole", "sts:SetSourceIdentity"]}]})
contar(iam.create_role(RoleName="den-admin", AssumeRolePolicyDocument=confianca, MaxSessionDuration=3600))
contar(iam.attach_role_policy(RoleName="den-admin", PolicyArn=ADMIN))
contar(iam.create_role(RoleName="leitura", AssumeRolePolicyDocument=confianca))
contar(iam.attach_role_policy(RoleName="leitura", PolicyArn=LEITURA))
contar(iam.create_user(UserName="adm-carla"))
contar(iam.attach_user_policy(UserName="adm-carla", PolicyArn=ADMIN))
contar(iam.create_login_profile(UserName="adm-carla", Password="Lab!Console#2026"))
contar(iam.create_group(GroupName="Admins"))
contar(iam.attach_group_policy(GroupName="Admins", PolicyArn=ADMIN))
contar(iam.create_user(UserName="ops-rui"))
contar(iam.add_user_to_group(GroupName="Admins", UserName="ops-rui"))
contar(iam.create_user(UserName="svc-deploy"))
contar(iam.put_user_policy(UserName="svc-deploy", PolicyName="deploy-tudo", PolicyDocument=json.dumps(TUDO)))
deploy = contar(iam.create_access_key(UserName="svc-deploy"))["AccessKey"]
contar(iam.create_user(UserName="dev-pedro"))

# O que sobrou das chamadas sem autenticação se gasta aqui.
while chamadas < INICIAIS:
    contar(cliente("sts").get_caller_identity())
try:
    cliente("sts", "AKIAFALSAFALSAFALSA0", "falsa").get_caller_identity()
    raise SystemExit("a autenticação do moto não ligou")
except botocore.exceptions.ClientError:
    pass

os.makedirs("/lab", exist_ok=True)
with open("/lab/credenciais.json", "w") as arquivo:
    json.dump({"conta": CONTA, "papel": f"arn:aws:iam::{CONTA}:role/den-admin", "papel_leitura": f"arn:aws:iam::{CONTA}:role/leitura",
               "integracao": {"usuario": "den-integracao", "chave": integracao["AccessKeyId"], "segredo": integracao["SecretAccessKey"]},
               "svc_deploy": {"usuario": "svc-deploy", "chave": deploy["AccessKeyId"], "segredo": deploy["SecretAccessKey"]}}, arquivo)
os.chmod("/lab/credenciais.json", 0o600)
print("nuvem de laboratório pronta", flush=True)
servidor.wait()
