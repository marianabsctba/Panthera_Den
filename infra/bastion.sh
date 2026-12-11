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

# Segredo em linha de comando aparece no ps para qualquer conta da máquina: o curl lê o cabeçalho de um arquivo só do root.
cabecalho() {
  local arquivo
  arquivo="$(mktemp /run/den-cab-XXXXXX)"
  printf '%s\n' "$1" >"$arquivo"
  echo "$arquivo"
}

if [ "$ETAPA" = antes ]; then
  # As gravações, o banco e as chaves do bastion: só o usuário dele (o contêiner) e o root.
  [ -d "$PASTA" ] && chmod 700 "$PASTA"
  [ -f "$PASTA/warpgate.yaml" ] && exit 0
  mkdir -p "$PASTA"
  chown 1000:1000 "$PASTA"
  # A senha de administração local só serve para emergência: o Den fala com o bastion pela chave, e as pessoas entram pelo provedor.
  AMBIENTE="$(cabecalho "WARPGATE_ADMIN_PASSWORD=$(valor DEN_BASTION_ADMIN_SENHA)")"
  docker run --rm -v "$PASTA:/data" --env-file "$AMBIENTE" "$IMAGEM" \
    unattended-setup --data-path /data --http-port 8889 --ssh-port 2232 --record-sessions --external-host "$DOMINIO" >/dev/null
  rm -f "$AMBIENTE"
  exit 0
fi

# Certificado da porta do Kubernetes, com o nome do Den: o kubeconfig que a console entrega confia nele, em vez de
# desligar a conferência. Nasce uma vez; a parte pública fica legível para a API montar o kubeconfig.
if [ ! -f "$PASTA/kubernetes.key" ]; then
  (umask 077; openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj "/CN=Panthera Den Kubernetes" \
    -addext "subjectAltName=DNS:$DOMINIO,DNS:localhost,IP:127.0.0.1" -keyout "$PASTA/kubernetes.key" -out "$PASTA/kubernetes.crt" 2>/dev/null)
  chown 1000:1000 "$PASTA/kubernetes.key" "$PASTA/kubernetes.crt"
fi
install -m 644 "$PASTA/kubernetes.crt" "$DESTINO/bastion-kubernetes.crt"

# Confiança: as autoridades públicas mais a da borda, que assina o endereço local do provedor.
RAIZ_DA_BORDA="$(docker exec den-borda cat /data/caddy/pki/authorities/local/root.crt 2>/dev/null || true)"
# Em várias máquinas, a borda se apresenta com o certificado da autoridade da célula (infra/cluster/subir.sh).
[ -f "$DESTINO/cluster/certificados/ca.crt" ] && RAIZ_DA_BORDA="$(cat "$DESTINO/cluster/certificados/ca.crt")"
# E a parte web do bastion escuta na rede da máquina: a borda das outras máquinas a alcança, com TLS da célula.
ESCUTA_WEB="127.0.0.1:8889"
[ "$(valor DEN_CLUSTER || true)" = sim ] && ESCUTA_WEB="0.0.0.0:8889"
{ cat /etc/ssl/certs/ca-certificates.crt; printf '%s\n' "$RAIZ_DA_BORDA"; } >"$PASTA/confianca.pem.novo"

# Login pelo provedor do Den, reescrito a cada subida a partir do .env.
python3.12 - "$PASTA/warpgate.yaml" "$(valor DEN_ENDERECO_PUBLICO)" "$(valor DEN_BASTION_SSO_SEGREDO)" "$ESCUTA_WEB" <<'PY'
import re, sys
caminho, publico, segredo, escuta = sys.argv[1:5]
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
    s = re.sub(r"^  listen: .*$", f"  listen: '{escuta}'", s, count=1, flags=re.M)
    s = re.sub(r"^  external_port: .*$", f"  external_port: {porta_publica}", s, count=1, flags=re.M)
    s = re.sub(r"^  trust_x_forwarded_headers: .*$", "  trust_x_forwarded_headers: true", s, count=1, flags=re.M)
    return s
texto = re.sub(r"^http:\n(?:  .*\n)+", secao_http, texto, count=1, flags=re.M)
texto = re.sub(r"^  retention: .*$", "  retention: 30days", texto, count=1, flags=re.M)
# Protocolos além do SSH: PostgreSQL na 55432, MySQL na 33306, RDP na 13389 (a 3389 costuma ser a do próprio
# Windows) e a API do Kubernetes na 6443 (a 8443 padrão dele é a da console), com o certificado com o nome do Den.
PORTAS = {"postgres": None, "mysql": None, "rdp": "13389", "kubernetes": "6443"}
def ligar(m):
    protocolo = m.group(1)
    s = re.sub(r"^  enable: .*$", "  enable: true", m.group(0), count=1, flags=re.M)
    if PORTAS[protocolo]:
        s = re.sub(r"^  listen: .*$", f"  listen: '[::]:{PORTAS[protocolo]}'", s, count=1, flags=re.M)
    if protocolo == "kubernetes":
        s = re.sub(r"^  certificate: .*$", "  certificate: /data/kubernetes.crt", s, count=1, flags=re.M)
        s = re.sub(r"^  key: .*$", "  key: /data/kubernetes.key", s, count=1, flags=re.M)
    return s
texto = re.sub(r"^(postgres|mysql|rdp|kubernetes):\n(?:  .*\n)+", ligar, texto, flags=re.M)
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
CHAVE_DO_BASTION="$(cabecalho "X-Warpgate-Token: $(valor DEN_BASTION_CHAVE)")"
trap 'rm -f "$CHAVE_DO_BASTION"' EXIT
for _ in $(seq 1 60); do
  curl -sk -o /dev/null -w '%{http_code}' -H @"$CHAVE_DO_BASTION" https://127.0.0.1:8889/@warpgate/admin/api/users | grep -q 200 && exit 0
  sleep 2
done
echo "O bastion não respondeu. Veja: docker logs den-bastion" >&2
exit 1
