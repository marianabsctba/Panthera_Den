#!/usr/bin/env bash
# Servidor SSH de laboratório, para experimentar o bastion sem mexer em servidor de verdade.
#
#   sudo bash infra/laboratorio.sh            sobe (ou refaz) o servidor em 127.0.0.1:2242, usuário "den"
#   sudo bash infra/laboratorio.sh --parar    remove
#
# Ele aceita a chave do bastion e também uma senha, para testar os dois jeitos de entrar. A senha fica em
# /opt/panthera-den/laboratorio.txt, só para o root. Não use em produção.
set -euo pipefail

DESTINO="/opt/panthera-den"
valor() { grep -m1 "^$1=" "$DESTINO/.env" | cut -d= -f2-; }
API="https://127.0.0.1:8889/@warpgate/admin/api"
bastion() { curl -fsSk -H "X-Warpgate-Token: $(valor DEN_BASTION_CHAVE)" -H "Content-Type: application/json" "$@"; }

if [ "${1:-}" = "--parar" ]; then
  docker rm -f den-laboratorio >/dev/null 2>&1 || true
  exit 0
fi

CHAVE="$(bastion "$API/ssh/own-keys" | python3.12 -c 'import json,sys; print(next(k["public_key"] for k in json.load(sys.stdin) if "ed25519" in k["public_key"]))')"
SENHA="$(head -c 512 /dev/urandom | tr -dc 'A-Za-z0-9' | cut -c1-20)"

docker rm -f den-laboratorio >/dev/null 2>&1 || true
docker run -d --name den-laboratorio --restart unless-stopped -p 127.0.0.1:2242:2222 \
  -e PUID=1000 -e PGID=1000 -e USER_NAME=den -e PUBLIC_KEY="$CHAVE" -e PASSWORD_ACCESS=true -e USER_PASSWORD="$SENHA" \
  lscr.io/linuxserver/openssh-server:latest >/dev/null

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
TXT
)
echo "Laboratório em 127.0.0.1:2242 (usuário den). Senha em $DESTINO/laboratorio.txt"
