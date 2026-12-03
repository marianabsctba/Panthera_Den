#!/usr/bin/env bash
# Servidor SSH e bancos de laboratório, para experimentar o bastion sem mexer em nada de verdade.
#
#   sudo bash infra/laboratorio.sh            sobe (ou refaz) o laboratório
#   sudo bash infra/laboratorio.sh --parar    remove
#
#   SSH         127.0.0.1:2242   usuário den       aceita a chave do bastion e uma senha
#   PostgreSQL  127.0.0.1:5462   usuário den_dba   banco loja
#   MySQL       127.0.0.1:3316   usuário den_dba   banco loja
#
# As senhas ficam em /opt/panthera-den/laboratorio.txt, só para o root. Não use em produção.
set -euo pipefail

DESTINO="/opt/panthera-den"
valor() { grep -m1 "^$1=" "$DESTINO/.env" | cut -d= -f2-; }
API="https://127.0.0.1:8889/@warpgate/admin/api"
bastion() { curl -fsSk -H "X-Warpgate-Token: $(valor DEN_BASTION_CHAVE)" -H "Content-Type: application/json" "$@"; }

if [ "${1:-}" = "--parar" ]; then
  docker rm -f den-laboratorio den-lab-postgres den-lab-mysql >/dev/null 2>&1 || true
  exit 0
fi

CHAVE="$(bastion "$API/ssh/own-keys" | python3.12 -c 'import json,sys; print(next(k["public_key"] for k in json.load(sys.stdin) if "ed25519" in k["public_key"]))')"
sorteio() { head -c 512 /dev/urandom | tr -dc 'A-Za-z0-9' | cut -c1-20; }
SENHA="$(sorteio)"; SENHA_PG="$(sorteio)"; SENHA_MY="$(sorteio)"; RAIZ_MY="$(sorteio)"

docker rm -f den-laboratorio >/dev/null 2>&1 || true
docker run -d --name den-laboratorio --restart unless-stopped -p 127.0.0.1:2242:2222 \
  -e PUID=1000 -e PGID=1000 -e USER_NAME=den -e PUBLIC_KEY="$CHAVE" -e PASSWORD_ACCESS=true -e USER_PASSWORD="$SENHA" \
  lscr.io/linuxserver/openssh-server:latest >/dev/null

docker rm -f den-lab-postgres den-lab-mysql >/dev/null 2>&1 || true
docker run -d --name den-lab-postgres --restart unless-stopped -p 127.0.0.1:5462:5432   -e POSTGRES_USER=den_dba -e POSTGRES_PASSWORD="$SENHA_PG" -e POSTGRES_DB=loja postgres:18-alpine >/dev/null
docker run -d --name den-lab-mysql --restart unless-stopped -p 127.0.0.1:3316:3306   -e MYSQL_ROOT_PASSWORD="$RAIZ_MY" -e MYSQL_USER=den_dba -e MYSQL_PASSWORD="$SENHA_MY" -e MYSQL_DATABASE=loja mysql:8.4 >/dev/null

# O bastion confere a chave de cada servidor. A do laboratório já entra conhecida, para ninguém ser perguntado.
for _ in $(seq 1 60); do
  LINHA="$(ssh-keyscan -t ed25519 -p 2242 127.0.0.1 2>/dev/null | grep -v '^#' | head -1 || true)"
  [ -n "$LINHA" ] && break
  sleep 1
done
[ -n "$LINHA" ] || { echo "O servidor de laboratório não respondeu. Veja: docker logs den-laboratorio" >&2; exit 1; }
TIPO="$(echo "$LINHA" | awk '{print $2}')"; CHAVE_DO_HOST="$(echo "$LINHA" | awk '{print $3}')"
bastion "$API/ssh/known-hosts" | python3.12 -c '
import json, sys
for k in json.load(sys.stdin):
    if k["host"] == "127.0.0.1" and k["port"] == 2242:
        print(k["id"])' | while read -r antigo; do bastion -X DELETE "$API/ssh/known-hosts/$antigo" >/dev/null; done
bastion -X POST "$API/ssh/known-hosts" -d "{\"host\": \"127.0.0.1\", \"port\": 2242, \"key_type\": \"$TIPO\", \"key_base64\": \"$CHAVE_DO_HOST\"}" >/dev/null

(umask 077; cat >"$DESTINO/laboratorio.txt" <<TXT
Servidor de laboratório do Panthera Den
Endereço: 127.0.0.1   Porta: 2242   Usuário: den
Senha (para testar o cofre): $SENHA

PostgreSQL: 127.0.0.1   Porta: 5462   Usuário: den_dba   Banco: loja
Senha do PostgreSQL: $SENHA_PG

MySQL: 127.0.0.1   Porta: 3316   Usuário: den_dba   Banco: loja
Senha do MySQL: $SENHA_MY
TXT
)

# Os bancos demoram um pouco para aceitar conexão na primeira vez.
for _ in $(seq 1 90); do
  docker exec den-lab-postgres pg_isready -q -U den_dba 2>/dev/null     && docker exec den-lab-mysql mysqladmin ping -h 127.0.0.1 -u den_dba -p"$SENHA_MY" --silent >/dev/null 2>&1 && break
  sleep 2
done
echo "Laboratório: SSH em 127.0.0.1:2242, PostgreSQL em 5462, MySQL em 3316. Senhas em $DESTINO/laboratorio.txt"
