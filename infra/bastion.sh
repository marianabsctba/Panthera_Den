#!/usr/bin/env bash
# Prepara o bastion (Warpgate). Chamado pelo subir.sh em duas etapas:
#
#   antes:  na primeira vez, cria a configuração e o banco do bastion
#   depois: com a borda de pé, confia na autoridade dela e liga o login pelo provedor do Den
set -euo pipefail

DESTINO="$1"; ETAPA="$2"
PASTA="$DESTINO/bastion"
valor() { grep -m1 "^$1=" "$DESTINO/.env" | cut -d= -f2-; }
DOMINIO="$(valor DEN_BASTION_PUBLICO)"; DOMINIO="${DOMINIO#https://}"; DOMINIO="${DOMINIO%%:*}"
IMAGEM="ghcr.io/warp-tech/warpgate:$(valor WARPGATE_VERSAO)"

if [ "$ETAPA" = antes ]; then
  [ -f "$PASTA/warpgate.yaml" ] && exit 0
  mkdir -p "$PASTA"
  chown 1000:1000 "$PASTA"
  # A senha de administração local só serve para emergência: o Den fala com o bastion pela chave, e as pessoas entram pelo provedor.
  docker run --rm -v "$PASTA:/data" -e WARPGATE_ADMIN_PASSWORD="$(valor DEN_BASTION_ADMIN_SENHA)" "$IMAGEM" \
    unattended-setup --data-path /data --http-port 8889 --ssh-port 2232 --record-sessions --external-host "$DOMINIO" >/dev/null
  exit 0
fi

# Confiança: as autoridades públicas mais a da borda, que assina o endereço local do provedor.
RAIZ_DA_BORDA="$(docker exec den-borda cat /data/caddy/pki/authorities/local/root.crt 2>/dev/null || true)"
{ cat /etc/ssl/certs/ca-certificates.crt; printf '%s\n' "$RAIZ_DA_BORDA"; } >"$PASTA/confianca.pem.novo"

# Login pelo provedor do Den, reescrito a cada subida a partir do .env.
python3.12 - "$PASTA/warpgate.yaml" "$(valor DEN_ENDERECO_PUBLICO)" "$(valor DEN_BASTION_SSO_SEGREDO)" <<'PY'
import re, sys
caminho, publico, segredo = sys.argv[1:4]
texto = open(caminho, encoding="utf-8").read()
bloco = (
    "sso_providers:\n"
    "- name: den\n"
    "  label: Panthera Den\n"
    "  auto_create_users: false\n"
    "  provider:\n"
    "    type: custom\n"
    "    client_id: den-bastion\n"
    f"    client_secret: '{segredo}'\n"
    f"    issuer_url: '{publico}/identidade/realms/den'\n"
    "    scopes: [email, profile]\n"
)
# Troca o bloco inteiro de provedores, do começo dele até a próxima chave do topo.
texto = re.sub(r"^sso_providers:.*?(?=^[a-z_]+:)", bloco, texto, count=1, flags=re.S | re.M)

# A parte web do bastion só atende a borda do Den, nesta máquina, e se apresenta com o endereço público do Den:
# os links que ele monta (o do SSH, o da volta do login) caem na console, não numa tela dele.
porta_publica = publico.rsplit(":", 1)[1] if publico.count(":") == 2 else "443"
def secao_http(m):
    s = m.group(0)
    s = re.sub(r"^  listen: .*$", "  listen: '127.0.0.1:8889'", s, count=1, flags=re.M)
    s = re.sub(r"^  external_port: .*$", f"  external_port: {porta_publica}", s, count=1, flags=re.M)
    s = re.sub(r"^  trust_x_forwarded_headers: .*$", "  trust_x_forwarded_headers: true", s, count=1, flags=re.M)
    return s
texto = re.sub(r"^http:\n(?:  .*\n)+", secao_http, texto, count=1, flags=re.M)
texto = re.sub(r"^  retention: .*$", "  retention: 30days", texto, count=1, flags=re.M)
# Bancos atrás do bastion: PostgreSQL na 55432 e MySQL na 33306.
for protocolo in ("postgres", "mysql"):
    texto = re.sub(rf"^({protocolo}:\n  enable: )false", r"\1true", texto, count=1, flags=re.M)
open(caminho + ".novo", "w", encoding="utf-8").write(texto)
PY

mudou=0
for arquivo in confianca.pem warpgate.yaml; do
  if ! cmp -s "$PASTA/$arquivo.novo" "$PASTA/$arquivo"; then mv "$PASTA/$arquivo.novo" "$PASTA/$arquivo"; mudou=1; else rm -f "$PASTA/$arquivo.novo"; fi
done
chown 1000:1000 "$PASTA/confianca.pem" "$PASTA/warpgate.yaml"
chmod 600 "$PASTA/warpgate.yaml"
[ "$mudou" = 1 ] && docker restart den-bastion >/dev/null

# Espera a API de administração responder com a chave do Den.
for _ in $(seq 1 60); do
  curl -sk -o /dev/null -w '%{http_code}' -H "X-Warpgate-Token: $(valor DEN_BASTION_CHAVE)" https://127.0.0.1:8889/@warpgate/admin/api/users | grep -q 200 && exit 0
  sleep 2
done
echo "O bastion não respondeu. Veja: docker logs den-bastion" >&2
exit 1
