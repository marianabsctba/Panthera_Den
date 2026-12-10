#!/usr/bin/env bash
# Servidores, bancos e cluster de laboratório, para experimentar o bastion sem mexer em nada de verdade.
#
#   sudo bash infra/laboratorio.sh            sobe (ou refaz) o laboratório
#   sudo bash infra/laboratorio.sh --parar    remove
#
#   SSH         127.0.0.1:2242   usuário den       aceita a chave do bastion e uma senha
#   PostgreSQL  127.0.0.1:5462   usuário den_dba   banco loja
#   MySQL       127.0.0.1:3316   usuário den_dba   banco loja
#   RDP         127.0.0.1:23389  usuário ubuntu    área de trabalho Linux (xrdp)
#   Kubernetes  127.0.0.1:16443  conta de serviço kube-system/den-admin (k3s)
#   De fora     127.0.0.1:18080  Jira, ServiceNow, Splunk HEC, coletor JSON e webhook; syslog TCP na 11514
#   Windows     VM den-lab-windows no Hyper-V (infra/laboratorio_windows/criar_vm.ps1): WinRM 15986 e RDP 23390 no IP do Windows
#   AD          127.0.0.1:10636  LDAPS do controlador de domínio LAB.DEN.TEST (Samba AD): conta den-gerenciada
#   EPM         contêiner den-lab-estacao, Debian com sudo e o agente do Den (ainda sem registro):
#               ana e carla no grupo sudo, beto sem sudo. Registre com:
#               docker exec den-lab-estacao den-agente instalar --den https://localhost:8443 --ca /etc/den-agente/den-ca.crt --chave ...
#
# As senhas e o token ficam em /opt/panthera-den/laboratorio.txt, só para o root. Não use em produção.
set -euo pipefail

DESTINO="/opt/panthera-den"
valor() { grep -m1 "^$1=" "$DESTINO/.env" | cut -d= -f2-; }
API="https://127.0.0.1:8889/@warpgate/admin/api"
# O token vai por um arquivo só do root: em linha de comando ele apareceria no ps.
CHAVE_DO_BASTION="$(mktemp /run/den-cab-XXXXXX)"
printf 'X-Warpgate-Token: %s\n' "$(valor DEN_BASTION_CHAVE)" >"$CHAVE_DO_BASTION"
trap 'rm -f "$CHAVE_DO_BASTION"' EXIT
bastion() { curl -fsSk -H @"$CHAVE_DO_BASTION" -H "Content-Type: application/json" "$@"; }

if [ "${1:-}" = "--parar" ]; then
  docker rm -f den-laboratorio den-lab-postgres den-lab-mysql den-lab-rdp den-lab-k3s den-lab-externos den-lab-estacao den-lab-ad den-lab-nuvem \
    den-lab-web den-lab-sqlserver den-lab-oracle den-lab-rede >/dev/null 2>&1 || true
  exit 0
fi

CHAVE="$(bastion "$API/ssh/own-keys" | python3.12 -c 'import json,sys; print(next(k["public_key"] for k in json.load(sys.stdin) if "ed25519" in k["public_key"]))')"
sorteio() { head -c 512 /dev/urandom | tr -dc 'A-Za-z0-9' | cut -c1-20; }
SENHA="$(sorteio)"; SENHA_PG="$(sorteio)"; SENHA_MY="$(sorteio)"; RAIZ_MY="$(sorteio)"; SENHA_RDP="$(sorteio)"

docker rm -f den-laboratorio >/dev/null 2>&1 || true
docker run -d --name den-laboratorio --restart unless-stopped -p 127.0.0.1:2242:2222 \
  -e PUID=1000 -e PGID=1000 -e USER_NAME=den -e PUBLIC_KEY="$CHAVE" -e PASSWORD_ACCESS=true -e USER_PASSWORD="$SENHA" \
  lscr.io/linuxserver/openssh-server:latest >/dev/null

docker rm -f den-lab-postgres den-lab-mysql den-lab-rdp den-lab-k3s >/dev/null 2>&1 || true
# O PostgreSQL do laboratório fala TLS, com certificado próprio (o Den não troca senha de banco sem TLS).
mkdir -p "$DESTINO/laboratorio-pg"
[ -f "$DESTINO/laboratorio-pg/servidor.key" ] || openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
  -subj "/CN=den-lab-postgres" -addext "subjectAltName=IP:127.0.0.1,DNS:localhost" \
  -keyout "$DESTINO/laboratorio-pg/servidor.key" -out "$DESTINO/laboratorio-pg/servidor.crt" 2>/dev/null
chown -R 70:70 "$DESTINO/laboratorio-pg"; chmod 600 "$DESTINO/laboratorio-pg/servidor.key"
docker run -d --name den-lab-postgres --restart unless-stopped -p 127.0.0.1:5462:5432 -v "$DESTINO/laboratorio-pg:/tls:ro" \
  -e POSTGRES_USER=den_dba -e POSTGRES_PASSWORD="$SENHA_PG" -e POSTGRES_DB=loja postgres:18-alpine \
  -c ssl=on -c ssl_cert_file=/tls/servidor.crt -c ssl_key_file=/tls/servidor.key >/dev/null
docker run -d --name den-lab-mysql --restart unless-stopped -p 127.0.0.1:3316:3306 \
  -e MYSQL_ROOT_PASSWORD="$RAIZ_MY" -e MYSQL_USER=den_dba -e MYSQL_PASSWORD="$SENHA_MY" -e MYSQL_DATABASE=loja mysql:8.4 >/dev/null
docker run -d --name den-lab-rdp --restart unless-stopped -p 127.0.0.1:23389:3389 --shm-size 1g scottyhardy/docker-remote-desktop:latest >/dev/null
# Sem o controlador de política de rede: ele guarda o IP do contêiner e não sobe mais quando o Docker reinicia e o IP muda.
docker run -d --name den-lab-k3s --restart unless-stopped --privileged -p 127.0.0.1:16443:6443 \
  rancher/k3s:v1.33.5-k3s1 server --tls-san 127.0.0.1 --disable traefik --disable metrics-server --disable-network-policy >/dev/null

# O bastion confere a chave de cada servidor. A do laboratório já entra conhecida, para ninguém ser perguntado.
for _ in $(seq 1 60); do
  LINHA="$(ssh-keyscan -t ed25519 -p 2242 127.0.0.1 2>/dev/null | grep -v '^#' | head -1 || true)"
  [ -n "$LINHA" ] && break
  sleep 1
done
[ -n "$LINHA" ] || { echo "O servidor de laboratório não respondeu. Veja: docker logs den-laboratorio" >&2; exit 1; }
# Todo o Den chega ao laboratório pelo mesmo endereço (o portão do Docker), e as contas de testes antigos, com senha
# velha no cofre, erram a senha nele todo dia: a penalidade por endereço do OpenSSH (PerSourcePenalties) bloquearia o
# bastion junto. Só no laboratório, ela fica desligada.
docker exec den-laboratorio sh -c 'grep -q "^PerSourcePenalties" /config/sshd/sshd_config || echo "PerSourcePenalties no" >> /config/sshd/sshd_config; pkill -HUP -o -x sshd.pam'
TIPO="$(echo "$LINHA" | awk '{print $2}')"; CHAVE_DO_HOST="$(echo "$LINHA" | awk '{print $3}')"
bastion "$API/ssh/known-hosts" | python3.12 -c '
import json, sys
for k in json.load(sys.stdin):
    if k["host"] == "127.0.0.1" and k["port"] == 2242:
        print(k["id"])' | while read -r antigo; do bastion -X DELETE "$API/ssh/known-hosts/$antigo" >/dev/null; done
bastion -X POST "$API/ssh/known-hosts" -d "{\"host\": \"127.0.0.1\", \"port\": 2242, \"key_type\": \"$TIPO\", \"key_base64\": \"$CHAVE_DO_HOST\"}" >/dev/null

# A área de trabalho troca a senha padrão da imagem; o cluster ganha uma conta de serviço administradora.
for _ in $(seq 1 30); do docker exec den-lab-rdp sh -c "echo 'ubuntu:$SENHA_RDP' | chpasswd" 2>/dev/null && break; sleep 2; done
TOKEN_K8S=""
for _ in $(seq 1 90); do
  if docker exec den-lab-k3s kubectl get --raw /readyz >/dev/null 2>&1; then
    docker exec den-lab-k3s kubectl -n kube-system create serviceaccount den-admin >/dev/null 2>&1 || true
    docker exec den-lab-k3s kubectl create clusterrolebinding den-admin --clusterrole=cluster-admin --serviceaccount=kube-system:den-admin >/dev/null 2>&1 || true
    TOKEN_K8S="$(docker exec den-lab-k3s kubectl -n kube-system create token den-admin --duration=8760h 2>/dev/null || true)"
    [ -n "$TOKEN_K8S" ] && break
  fi
  sleep 2
done
[ -n "$TOKEN_K8S" ] || { echo "O cluster de laboratório não respondeu. Veja: docker logs den-lab-k3s" >&2; exit 1; }

# As senhas da máquina Windows (fora daqui, no Hyper-V) sobrevivem à recriação do laboratório.
WINDOWS_ANTES="$(grep -A3 '^Windows (Hyper-V' "$DESTINO/laboratorio.txt" 2>/dev/null || true)"
(umask 077; cat >"$DESTINO/laboratorio.txt" <<TXT
Servidor de laboratório do Panthera Den
Endereço: 127.0.0.1   Porta: 2242   Usuário: den
Senha (para testar o cofre): $SENHA

PostgreSQL: 127.0.0.1   Porta: 5462   Usuário: den_dba   Banco: loja
Senha do PostgreSQL: $SENHA_PG

MySQL: 127.0.0.1   Porta: 3316   Usuário: den_dba   Banco: loja
Senha do MySQL: $SENHA_MY

RDP: 127.0.0.1   Porta: 23389   Usuário: ubuntu
Senha do RDP: $SENHA_RDP

Kubernetes: 127.0.0.1   Porta: 16443   Conta de serviço: den-admin
Token do Kubernetes: $TOKEN_K8S
TXT
)

# Os bancos demoram um pouco para aceitar conexão na primeira vez.
for _ in $(seq 1 90); do
  docker exec den-lab-postgres pg_isready -q -U den_dba 2>/dev/null \
    && docker exec den-lab-mysql mysqladmin ping -h 127.0.0.1 -u den_dba -p"$SENHA_MY" --silent >/dev/null 2>&1 && break
  sleep 2
done
# Os sistemas de fora (Jira, ServiceNow, Splunk, webhook e syslog), imitados no pedaço que o Den usa.
TOKEN_EXT="$(sorteio)"
docker rm -f den-lab-externos >/dev/null 2>&1 || true
docker run -d --name den-lab-externos --restart unless-stopped -p 127.0.0.1:18080:8080 -p 127.0.0.1:11514:1514 \
  -e LAB_USUARIO=den -e LAB_TOKEN="$TOKEN_EXT" -v "$(cd "$(dirname "$0")" && pwd)/laboratorio_externos.py:/externos.py:ro" \
  python:3.12-alpine python3 -u /externos.py >/dev/null
# Os sistemas de fora moram nesta máquina: o Den só manda dados para dentro dela nos host:porta liberados aqui.
sed -i '/^DEN_DESTINOS_INTERNOS=/d' "$DESTINO/.env"
echo "DEN_DESTINOS_INTERNOS=127.0.0.1:18080,127.0.0.1:11514" >>"$DESTINO/.env"
cat >>"$DESTINO/laboratorio.txt" <<TXT

Sistemas de fora: http://127.0.0.1:18080 (Jira, ServiceNow, Splunk HEC em /services/collector/event, coletor JSON, webhook)
e syslog TCP em 127.0.0.1:11514. Usuário: den
Token dos sistemas de fora: $TOKEN_EXT
TXT

# Uma máquina para o EPM: Debian com sudo (o grupo sudo sem senha, como nas imagens de nuvem), contas com e sem sudo, e o
# agente do Den esperando o registro. Fica na rede da máquina para falar com o Den em https://localhost, e confia na
# autoridade própria da borda.
docker build -q -t den-lab-estacao - >/dev/null <<'IMAGEM'
FROM python:3.12-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends sudo passwd >/dev/null && rm -rf /var/lib/apt/lists/* \
 && useradd -m -s /bin/bash ana && useradd -m -s /bin/bash beto && useradd -m -s /bin/bash carla \
 && usermod -aG sudo ana && usermod -aG sudo carla && mkdir -p /etc/den-agente \
 && echo '%sudo ALL=(ALL:ALL) NOPASSWD: ALL' >/etc/sudoers.d/10-laboratorio && chmod 440 /etc/sudoers.d/10-laboratorio
CMD ["sh", "-c", "while [ ! -f /usr/local/sbin/den-agente ]; do sleep 1; done; exec python3 /usr/local/sbin/den-agente rodar"]
IMAGEM
docker rm -f den-lab-estacao >/dev/null 2>&1 || true
docker run -d --name den-lab-estacao --restart unless-stopped --network host den-lab-estacao >/dev/null
docker cp "$(cd "$(dirname "$0")/.." && pwd)/api/den_api/agente/den_agente.py" den-lab-estacao:/usr/local/sbin/den-agente
docker exec den-lab-estacao sh -c 'chmod 755 /usr/local/sbin/den-agente && ln -sf /usr/local/sbin/den-agente /usr/local/bin/den-elevar'
docker cp den-borda:/data/caddy/pki/authorities/local/root.crt /tmp/den-ca.crt && docker cp /tmp/den-ca.crt den-lab-estacao:/etc/den-agente/den-ca.crt && rm -f /tmp/den-ca.crt

# Um controlador de domínio (Samba AD, o mesmo LDAP e Kerberos do Active Directory), com contas para a troca de senha e
# para a descoberta: uma administradora do domínio, uma por grupo dentro de grupo, uma de serviço com SPN, uma comum.
# Ele precisa de --privileged para gravar as permissões estendidas do sysvol.
senha_ad() { echo "Den!$(sorteio | cut -c1-12)#9a"; }
SENHA_AD="$(senha_ad)"; ADMIN_AD="$(senha_ad)"; OUTRAS_AD="$(senha_ad)"
docker build -q -t den-lab-ad "$(cd "$(dirname "$0")" && pwd)/laboratorio_ad" >/dev/null
docker rm -f den-lab-ad >/dev/null 2>&1 || true
docker run -d --name den-lab-ad --restart unless-stopped --privileged --hostname dc01 -p 127.0.0.1:10636:636 \
  -e AD_ADMIN_SENHA="$ADMIN_AD" -e AD_CONTA_SENHA="$SENHA_AD" -e AD_OUTRAS_SENHA="$OUTRAS_AD" den-lab-ad >/dev/null
cat >>"$DESTINO/laboratorio.txt" <<TXT

Active Directory (Samba): 127.0.0.1   Porta: 10636 (LDAPS)   Domínio: lab.den.test   Conta: den-gerenciada
Senha do AD: $SENHA_AD
Senha das outras contas do AD (adm-joana, ana.ops, svc-backup, joao): $OUTRAS_AD
TXT

# Uma conta da AWS de laboratório (o moto, emulador livre da AWS, com IAM e STS de verdade na autenticação). Ele guarda
# tudo na memória: a cada partida o cenário volta do zero com chaves novas, que ficam dentro do contêiner.
docker build -q -t den-lab-nuvem "$(cd "$(dirname "$0")" && pwd)/laboratorio_nuvem" >/dev/null
docker rm -f den-lab-nuvem >/dev/null 2>&1 || true
docker run -d --name den-lab-nuvem --restart unless-stopped -p 127.0.0.1:14566:4566 den-lab-nuvem >/dev/null
cat >>"$DESTINO/laboratorio.txt" <<TXT

AWS (moto): https://127.0.0.1:14566   Conta: 123456789012   Usuário do Den: den-integracao   Papel: den-admin
Chaves (mudam a cada partida do contêiner): docker exec den-lab-nuvem cat /lab/credenciais.json
TXT

# Uma aplicação web atrás do bastion: um painel em HTTPS (certificado próprio) que só abre com o login Basic da conta
# operador. Quem tem o acesso no Den abre o painel sem ver a senha: o bastion põe o login no pedido.
LAB="$(cd "$(dirname "$0")" && pwd)"
SENHA_WEB="$(sorteio)"
HASH_WEB="$(docker run --rm caddy:2.11-alpine caddy hash-password --plaintext "$SENHA_WEB")"
docker rm -f den-lab-web >/dev/null 2>&1 || true
docker run -d --name den-lab-web --restart unless-stopped -p 127.0.0.1:18443:8443 -e PAINEL_USUARIO=operador -e PAINEL_HASH="$HASH_WEB"   -v "$LAB/laboratorio_web/Caddyfile:/etc/caddy/Caddyfile:ro" caddy:2.11-alpine >/dev/null
cat >>"$DESTINO/laboratorio.txt" <<TXT

Aplicação web (painel): https://127.0.0.1:18443   Conta: operador
Senha do painel: $SENHA_WEB
TXT

# SQL Server e Oracle de laboratório (fora do bastion: ele não fala esses protocolos).
bash "$LAB/laboratorio_bancos/subir.sh" "$DESTINO/laboratorio.txt"

# Um equipamento de rede: o SIMULADOR do Den com o dialeto do Cisco IOS / IOS-XE (não é um equipamento Cisco). A chave
# SSH dele fica no volume e sobrevive a uma nova montagem; as contas voltam do zero.
SENHA_REDE="$(sorteio)"; ENABLE_REDE="$(sorteio)"; OUTRAS_REDE="$(sorteio)"
docker build -q -t den-lab-rede "$LAB/laboratorio_rede" >/dev/null
docker rm -f den-lab-rede >/dev/null 2>&1 || true
docker create --name den-lab-rede --restart unless-stopped -p 127.0.0.1:12222:22 -v den-lab-rede:/dados den-lab-rede >/dev/null
INICIAL_REDE="$(mktemp)"
cat >"$INICIAL_REDE" <<JSON
{"hostname": "den-lab-rtr1", "enable": "$ENABLE_REDE", "usuarios": {
  "den_admin": {"privilegio": 15, "senha": "$SENHA_REDE"},
  "netops": {"privilegio": 15, "senha": "$OUTRAS_REDE"},
  "suporte": {"privilegio": 1, "senha": "$OUTRAS_REDE"}}}
JSON
docker cp "$INICIAL_REDE" den-lab-rede:/dados/recomecar.json && rm -f "$INICIAL_REDE"
docker start den-lab-rede >/dev/null
cat >>"$DESTINO/laboratorio.txt" <<TXT

Equipamento de rede (simulador IOS): 127.0.0.1   Porta: 12222 (SSH)   Conta: den_admin (privilege 15)
Senha do equipamento: $SENHA_REDE
Senha das outras contas do equipamento (netops com privilege 15, suporte com privilege 1): $OUTRAS_REDE
Enable secret do equipamento: $ENABLE_REDE
TXT
# O bastion confere a chave do equipamento, como a de um servidor.
LINHA=""
for _ in $(seq 1 30); do
  LINHA="$(ssh-keyscan -t rsa -p 12222 127.0.0.1 2>/dev/null | grep -v '^#' | head -1 || true)"
  [ -n "$LINHA" ] && break
  sleep 1
done
[ -n "$LINHA" ] || { echo "O equipamento de laboratório não respondeu. Veja: docker logs den-lab-rede" >&2; exit 1; }
bastion "$API/ssh/known-hosts" | python3.12 -c '
import json, sys
for k in json.load(sys.stdin):
    if k["host"] == "127.0.0.1" and k["port"] == 12222:
        print(k["id"])' | while read -r antigo; do bastion -X DELETE "$API/ssh/known-hosts/$antigo" >/dev/null; done
bastion -X POST "$API/ssh/known-hosts" -d "{\"host\": \"127.0.0.1\", \"port\": 12222, \"key_type\": \"$(echo "$LINHA" | awk '{print $2}')\", \"key_base64\": \"$(echo "$LINHA" | awk '{print $3}')\"}" >/dev/null

# A máquina Windows não é um contêiner: infra/laboratorio_windows/criar_vm.ps1 a cria no Hyper-V, no PowerShell como
# administrador, e deixa as senhas num arquivo do lado do Windows. Elas passam a morar aqui, e o arquivo de lá é apagado.
WINDOWS_TXT="${DEN_LAB_WINDOWS:-/mnt/d/PantheraDen/windows/laboratorio-windows.txt}"
if [ -f "$WINDOWS_TXT" ]; then
  { echo; tr -d '' <"$WINDOWS_TXT"; } >>"$DESTINO/laboratorio.txt" && rm -f "$WINDOWS_TXT"
elif [ -n "$WINDOWS_ANTES" ]; then
  printf '
%s
' "$WINDOWS_ANTES" >>"$DESTINO/laboratorio.txt"
fi

# A descoberta de contas no MySQL precisa ler mysql.user, e é a conta do Den que entra.
docker exec den-lab-mysql mysql -uroot -p"$RAIZ_MY" -e "GRANT SELECT ON mysql.user TO 'den_dba'@'%'" >/dev/null 2>&1
echo "Laboratório: SSH em 2242, PostgreSQL em 5462, MySQL em 3316, RDP em 23389 e Kubernetes em 16443, todos em 127.0.0.1, e a máquina do EPM (den-lab-estacao). Senhas em $DESTINO/laboratorio.txt"
