#!/usr/bin/env bash
# Instala ou atualiza uma célula do Den em várias máquinas, para aguentar a perda de uma máquina inteira.
#
#   Na máquina 1 (uma vez):
#     sudo bash infra/cluster/subir.sh preparar --maquinas "10.0.0.1 10.0.0.2 10.0.0.3" --dominio den.empresa.com \
#          --email pessoa@empresa.com [--testemunhas "10.0.0.3"] [--nome "Nome"] [--organizacao "Empresa"] [--apelido empresa]
#   Em cada outra máquina, com o pacote dela (/opt/panthera-den/cluster/pacote-N.tar.gz da máquina 1, levado por um
#   canal seguro: ele tem os segredos da célula):
#     sudo bash infra/cluster/subir.sh juntar pacote-N.tar.gz
#   Em todas, em qualquer ordem (e de novo a cada atualização, uma máquina por vez):
#     sudo bash infra/cluster/subir.sh
#
# Cada máquina roda um membro do etcd e um nó do cofre: são os votos, e a maioria decide (com três máquinas, uma pode
# cair). As máquinas completas rodam também o banco (PostgreSQL com o Patroni, que troca o primário pelo etcd), o
# provedor de identidade, o motor de autorização, a borda, a API e os trabalhadores, e o bastion, ligado só na máquina
# que tem a vez (infra/cluster/vigia_do_bastion.py). A testemunha só vota. Um balanceador na frente manda as pessoas às
# bordas das máquinas completas (docs/arquitetura.md).
set -euo pipefail

ACAO="subir"
case "${1:-}" in preparar|juntar|subir) ACAO="$1"; shift ;; esac

BASE="$(cd "$(dirname "$0")" && pwd)"
INFRA="$(dirname "$BASE")"
RAIZ="$(dirname "$INFRA")"
DESTINO="/opt/panthera-den"
CLUSTER="$DESTINO/cluster"
ETCD_VERSAO_PADRAO="v3.6.17"
# Chaves de cada máquina: não vão para o etcd nem vêm dele.
LOCAIS="DEN_MAQUINA DEN_IP DEN_BORDA_RESUMO DEN_TEMA_RESUMO DEN_COFRE_NO_1 DEN_INICIADORA"

gerar() { head -c 1024 /dev/urandom | tr -dc 'A-Za-z0-9' | cut -c1-"$1"; }
valor() { grep -m1 "^$1=" "$DESTINO/.env" 2>/dev/null | cut -d= -f2-; }
# Em Python: valor com & ou | (as opções de conexão do banco) quebraria o sed.
definir() {
  python3.12 - "$DESTINO/.env" "$1" "$2" <<'PY'
import sys
arquivo, chave, novo = sys.argv[1:4]
linhas = open(arquivo, encoding="utf-8").read().splitlines()
for i, linha in enumerate(linhas):
    if linha.startswith(chave + "="):
        linhas[i] = f"{chave}={novo}"
        break
else:
    linhas.append(f"{chave}={novo}")
open(arquivo, "w", encoding="utf-8").write("\n".join(linhas) + "\n")
PY
}

for comando in docker python3.12 systemctl curl openssl; do
  command -v "$comando" >/dev/null || { echo "Falta $comando nesta máquina." >&2; exit 1; }
done
[ "$(id -u)" = 0 ] || { echo "Rode como root." >&2; exit 1; }

# ------------------------------------------------------------------ certificados

# Autoridade da célula: assina o certificado de cada máquina (etcd, banco, cofre, bastion entre máquinas) e o da borda.
# A chave dela fica só na máquina 1, para emitir; as outras recebem só o certificado.
emitir() {
  local pasta="$1" nome="$2" sans="$3"
  mkdir -p "$pasta"
  (umask 077; openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$pasta/$nome.key" 2>/dev/null)
  openssl req -new -key "$pasta/$nome.key" -subj "/O=Panthera Den/CN=$nome" -out "$pasta/$nome.csr" 2>/dev/null
  printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth,clientAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\nbasicConstraints=critical,CA:FALSE\n' "$sans" >"$pasta/$nome.ext"
  openssl x509 -req -in "$pasta/$nome.csr" -CA "$CLUSTER/autoridade/ca.crt" -CAkey "$CLUSTER/autoridade/ca.key" -CAcreateserial \
    -days 1825 -sha256 -extfile "$pasta/$nome.ext" -out "$pasta/$nome.crt" 2>/dev/null
  rm -f "$pasta/$nome.csr" "$pasta/$nome.ext"
}

if [ "$ACAO" = preparar ]; then
  MAQUINAS=""; TESTEMUNHAS="-"; DOMINIO=""; EMAIL=""; NOME="Administração"; ORGANIZACAO="Minha organização"; APELIDO="principal"
  while [ $# -gt 0 ]; do
    case "$1" in
      --maquinas) MAQUINAS="$2"; shift 2 ;;
      --testemunhas) TESTEMUNHAS="$2"; shift 2 ;;
      --dominio) DOMINIO="$2"; shift 2 ;;
      --email) EMAIL="$2"; shift 2 ;;
      --nome) NOME="$2"; shift 2 ;;
      --organizacao) ORGANIZACAO="$2"; shift 2 ;;
      --apelido) APELIDO="$2"; shift 2 ;;
      *) echo "Opção desconhecida: $1" >&2; exit 2 ;;
    esac
  done
  read -r -a LISTA <<<"$MAQUINAS"
  [ "${#LISTA[@]}" -ge 3 ] || { echo "Informe --maquinas com pelo menos três endereços (a maioria decide)." >&2; exit 2; }
  for ip in "${LISTA[@]}"; do [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Endereço inválido: $ip" >&2; exit 2; }; done
  [ -n "$DOMINIO" ] && [ -n "$EMAIL" ] || { echo "Informe --dominio e --email." >&2; exit 2; }
  case "$DOMINIO" in *[!A-Za-z0-9.:-]*|localhost*) echo "Domínio inválido: em várias máquinas, um nome que o balanceador atende." >&2; exit 2 ;; esac
  case "$APELIDO" in *[!a-z0-9-]*|"") echo "Apelido inválido." >&2; exit 2 ;; esac
  ip -o addr show | grep -qw "${LISTA[0]}" || { echo "Rode o preparar na máquina ${LISTA[0]} (a primeira da lista)." >&2; exit 2; }
  # Com três máquinas, a terceira é a testemunha (só vota), a não ser que se diga outra coisa.
  [ "$TESTEMUNHAS" = "-" ] && { [ "${#LISTA[@]}" = 3 ] && TESTEMUNHAS="${LISTA[2]}" || TESTEMUNHAS=""; }
  COMPLETAS=""; for ip in "${LISTA[@]}"; do case " $TESTEMUNHAS " in *" $ip "*) ;; *) COMPLETAS="$COMPLETAS $ip" ;; esac; done
  read -r -a LISTA_COMPLETAS <<<"$COMPLETAS"
  [ "${#LISTA_COMPLETAS[@]}" -ge 2 ] || { echo "São precisas pelo menos duas máquinas completas." >&2; exit 2; }
  [ "${LISTA_COMPLETAS[0]}" = "${LISTA[0]}" ] || { echo "A máquina 1 precisa ser completa." >&2; exit 2; }

  mkdir -p "$DESTINO" "$CLUSTER/autoridade" "$DESTINO/cofre/chave"
  chmod 711 "$DESTINO" "$CLUSTER"; chmod 700 "$CLUSTER/autoridade"
  touch "$DESTINO/.env"; chmod 600 "$DESTINO/.env"
  while IFS='=' read -r chave conteudo; do
    case "$chave" in ''|\#*) continue ;; esac
    grep -q "^$chave=" "$DESTINO/.env" && continue
    [ "$conteudo" = "TROCAR" ] && conteudo="$(gerar 40)"
    echo "$chave=$conteudo" >>"$DESTINO/.env"
  done <"$INFRA/.env.exemplo"
  grep -q "^DEN_CHAVE_DE_ENTRADA=" "$DESTINO/.env" || echo "DEN_CHAVE_DE_ENTRADA=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')" >>"$DESTINO/.env"
  grep -q "^DEN_CHAVE_DE_MAQUINAS=" "$DESTINO/.env" || echo "DEN_CHAVE_DE_MAQUINAS=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')" >>"$DESTINO/.env"
  grep -q "^DEN_PATRONI_SENHA=" "$DESTINO/.env" || echo "DEN_PATRONI_SENHA=$(gerar 40)" >>"$DESTINO/.env"
  PUBLICO="https://$DOMINIO"
  definir DEN_CLUSTER sim
  definir DEN_MAQUINAS "${LISTA[*]}"
  definir DEN_TESTEMUNHAS "$TESTEMUNHAS"
  definir ETCD_VERSAO "$(valor ETCD_VERSAO || true)"; [ -n "$(valor ETCD_VERSAO)" ] || definir ETCD_VERSAO "$ETCD_VERSAO_PADRAO"
  definir DEN_ENDERECO_PUBLICO "$PUBLICO"
  definir DEN_EMISSOR "$PUBLICO/identidade/realms/den"
  definir DEN_PROVEDOR_INTERNO "http://127.0.0.1:8180/identidade/realms/den"
  definir DEN_BASTION_PUBLICO "$PUBLICO"
  PORTA_DAS_APLICACOES="$(valor DEN_APLICACOES_PORTA || true)"; PORTA_DAS_APLICACOES="${PORTA_DAS_APLICACOES:-8444}"
  definir DEN_APLICACOES_PUBLICO "https://${DOMINIO%%:*}:$PORTA_DAS_APLICACOES"
  # O banco: as máquinas completas, na ordem; quem conecta acha o primário (target_session_attrs) e confere o certificado.
  definir DEN_BANCO_ENDERECO "$(printf '%s:5432,' "${LISTA_COMPLETAS[@]}" | sed 's/,$//')"
  # sslcertmode=disable: os serviços rodam sem /home (ProtectHome), e o libpq falha ao procurar um certificado de cliente lá.
  definir DEN_BANCO_OPCOES "target_session_attrs=read-write&sslmode=verify-full&sslrootcert=$CLUSTER/certificados/ca.crt&sslcertmode=disable&connect_timeout=3"
  definir DEN_COFRE_ENDERECO "http://127.0.0.1:8291"
  definir DEN_FGA_ENDERECO "http://127.0.0.1:8290"
  definir DEN_BASTION_ENDERECO "http://127.0.0.1:8292"
  # Em várias máquinas o selo é a chave estática, levada no pacote de cada máquina. Um HSM de rede, com a biblioteca do
  # fabricante em cada máquina, é o caminho para tirá-la do disco (docs/arquitetura.md).
  definir DEN_COFRE_SELO estatica
  definir DEN_COFRE_SELO_ATUAL estatica
  definir DEN_PRIMEIRO_EMAIL "$EMAIL"
  definir DEN_PRIMEIRO_NOME "$NOME"
  definir DEN_PRIMEIRA_ORGANIZACAO "$ORGANIZACAO"
  definir DEN_PRIMEIRO_APELIDO "$APELIDO"
  MEMBROS=""; n=0; for ip in "${LISTA[@]}"; do n=$((n + 1)); MEMBROS="$MEMBROS,den-etcd-$n=https://$ip:2380"; done
  definir DEN_ETCD_MEMBROS "${MEMBROS#,}"
  definir DEN_ETCD_ENDERECOS "$(printf '%s:2379,' "${LISTA[@]}" | sed 's/,$//')"

  if [ ! -f "$CLUSTER/autoridade/ca.key" ]; then
    (umask 077; openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$CLUSTER/autoridade/ca.key" 2>/dev/null)
    openssl req -x509 -new -key "$CLUSTER/autoridade/ca.key" -sha256 -days 3650 -subj "/O=Panthera Den/CN=Autoridade da célula" \
      -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out "$CLUSTER/autoridade/ca.crt" 2>/dev/null
  fi
  [ -f "$DESTINO/cofre/chave/abertura" ] || (umask 077; head -c 32 /dev/urandom >"$DESTINO/cofre/chave/abertura")
  # A borda de cada máquina completa se apresenta com o mesmo certificado (o balanceador pode mandar a pessoa a qualquer
  # uma). Sem DEN_BORDA_CERTIFICADO, ele sai da autoridade da célula: bom para laboratório; em produção, o da empresa.
  if [ ! -f "$CLUSTER/autoridade/borda.crt" ]; then
    emitir "$CLUSTER/autoridade" borda "DNS:${DOMINIO%%:*}"
  fi
  # A porta web do bastion, que a borda de cada máquina alcança na máquina que tem a vez: um certificado para todas.
  if [ ! -f "$CLUSTER/autoridade/bastion.crt" ]; then
    emitir "$CLUSTER/autoridade" bastion "$(printf 'IP:%s,' "${LISTA_COMPLETAS[@]}")IP:127.0.0.1,DNS:${DOMINIO%%:*}"
  fi
  n=0
  for ip in "${LISTA[@]}"; do
    n=$((n + 1))
    PASTA="$CLUSTER/maquina-$n"
    [ -f "$PASTA/certificados/maquina.crt" ] || emitir "$PASTA/certificados" maquina "IP:$ip,IP:127.0.0.1,DNS:localhost,DNS:den-maquina-$n"
    cp "$CLUSTER/autoridade/ca.crt" "$PASTA/certificados/ca.crt"
    cp "$CLUSTER/autoridade/borda.crt" "$CLUSTER/autoridade/borda.key" "$CLUSTER/autoridade/bastion.crt" "$CLUSTER/autoridade/bastion.key" "$PASTA/certificados/"
    grep -v -E "^($(echo "$LOCAIS" | tr ' ' '|'))=" "$DESTINO/.env" >"$PASTA/.env"
    printf 'DEN_MAQUINA=%s\nDEN_IP=%s\n' "$n" "$ip" >>"$PASTA/.env"
    mkdir -p "$PASTA/cofre/chave"; cp "$DESTINO/cofre/chave/abertura" "$PASTA/cofre/chave/abertura"
    if [ "$n" = 1 ]; then
      mkdir -p "$CLUSTER/certificados"; cp "$PASTA/certificados/"* "$CLUSTER/certificados/"
      definir DEN_MAQUINA 1; definir DEN_IP "$ip"; definir DEN_INICIADORA sim
    else
      (umask 077; tar -czf "$CLUSTER/pacote-$n.tar.gz" -C "$PASTA" .env certificados cofre)
      echo "Pacote da máquina $n ($ip): $CLUSTER/pacote-$n.tar.gz"
    fi
  done
  find "$CLUSTER" -name '*.key' -exec chmod 600 {} +
  chmod 600 "$CLUSTER"/pacote-*.tar.gz 2>/dev/null || true
  echo "Leve cada pacote à sua máquina por um canal seguro, rode nela: subir.sh juntar pacote-N.tar.gz, e depois subir.sh em todas."
  exit 0
fi

if [ "$ACAO" = juntar ]; then
  PACOTE="${1:?Informe o pacote desta máquina (pacote-N.tar.gz).}"
  [ ! -f "$DESTINO/.env" ] || [ "$(valor DEN_CLUSTER || true)" = sim ] || { echo "Esta máquina já tem um Den de uma máquina só." >&2; exit 2; }
  mkdir -p "$CLUSTER"; chmod 711 "$DESTINO" "$CLUSTER" 2>/dev/null || true
  TEMP="$(mktemp -d)"; trap 'rm -rf "$TEMP"' EXIT
  tar -xzf "$PACOTE" -C "$TEMP"
  IP="$(grep -m1 '^DEN_IP=' "$TEMP/.env" | cut -d= -f2-)"
  ip -o addr show | grep -qw "$IP" || { echo "Este pacote é da máquina $IP, não desta." >&2; exit 2; }
  install -m 600 "$TEMP/.env" "$DESTINO/.env"
  mkdir -p "$CLUSTER/certificados" "$DESTINO/cofre/chave"
  cp "$TEMP/certificados/"* "$CLUSTER/certificados/"
  cp "$TEMP/cofre/chave/abertura" "$DESTINO/cofre/chave/abertura"
  chmod 600 "$CLUSTER/certificados/"*.key "$DESTINO/cofre/chave/abertura"
  echo "Máquina $(valor DEN_MAQUINA) ($IP) pronta. Agora: subir.sh. Apague o pacote: ele tem os segredos da célula."
  exit 0
fi

# ------------------------------------------------------------------ subir (cada máquina)

[ "$(valor DEN_CLUSTER || true)" = sim ] || { echo "Esta máquina não foi preparada: rode preparar (máquina 1) ou juntar." >&2; exit 2; }
N="$(valor DEN_MAQUINA)"; IP="$(valor DEN_IP)"
read -r -a LISTA <<<"$(valor DEN_MAQUINAS)"
TESTEMUNHAS="$(valor DEN_TESTEMUNHAS || true)"
COMPLETAS=""; for ip in "${LISTA[@]}"; do case " $TESTEMUNHAS " in *" $ip "*) ;; *) COMPLETAS="$COMPLETAS $ip" ;; esac; done
read -r -a LISTA_COMPLETAS <<<"$COMPLETAS"
case " $TESTEMUNHAS " in *" $IP "*) PAPEL=testemunha ;; *) PAPEL=completa ;; esac
DOMINIO="$(valor DEN_ENDERECO_PUBLICO)"; DOMINIO="${DOMINIO#https://}"
echo "Máquina $N ($IP): $PAPEL."

mkdir -p "$CLUSTER" "$DESTINO/cofre/chave"
chmod 711 "$DESTINO" "$CLUSTER"
cp "$BASE/compose.yml" "$DESTINO/docker-compose.yml"
install -m 755 "$BASE/depois_de_criar.sh" "$CLUSTER/depois_de_criar.sh"
chmod 755 "$CLUSTER/certificados"; chmod 644 "$CLUSTER/certificados/"*.crt; chmod 600 "$CLUSTER/certificados/"*.key

# O cofre roda como o usuário openbao (100): a cópia dele dos certificados e a chave de abertura são dele.
mkdir -p "$CLUSTER/certificados-cofre"
cp "$CLUSTER/certificados/ca.crt" "$CLUSTER/certificados/maquina.crt" "$CLUSTER/certificados/maquina.key" "$CLUSTER/certificados-cofre/"
chown -R 100:1000 "$CLUSTER/certificados-cofre" "$DESTINO/cofre"
chmod 700 "$CLUSTER/certificados-cofre" "$DESTINO/cofre/chave"; chmod 400 "$CLUSTER/certificados-cofre/maquina.key" "$DESTINO/cofre/chave/abertura"

{
  echo "# Escrito pelo infra/cluster/subir.sh. O cofre da célula: um nó por máquina, no mesmo Raft."
  echo 'storage "raft" {'
  echo '  path    = "/openbao/file"'
  echo "  node_id = \"den-cofre-$N\""
  for ip in "${LISTA[@]}"; do
    [ "$ip" = "$IP" ] && continue
    printf '  retry_join {\n    leader_api_addr         = "https://%s:8200"\n    leader_ca_cert_file     = "/certificados/ca.crt"\n    leader_client_cert_file = "/certificados/maquina.crt"\n    leader_client_key_file  = "/certificados/maquina.key"\n  }\n' "$ip"
  done
  echo '}'
  printf 'listener "tcp" {\n  address         = "%s:8200"\n  cluster_address = "%s:8201"\n  tls_cert_file   = "/certificados/maquina.crt"\n  tls_key_file    = "/certificados/maquina.key"\n}\n' "$IP" "$IP"
  printf 'listener "tcp" {\n  address       = "127.0.0.1:8200"\n  tls_cert_file = "/certificados/maquina.crt"\n  tls_key_file  = "/certificados/maquina.key"\n}\n'
  printf 'seal "static" {\n  current_key_id = "den-1"\n  current_key    = "file:///openbao/chave/abertura"\n}\n'
  printf 'api_addr      = "https://%s:8200"\ncluster_addr  = "https://%s:8201"\ndisable_mlock = true\nui            = false\n' "$IP" "$IP"
} >"$CLUSTER/cofre.hcl"
chown 100:1000 "$CLUSTER/cofre.hcl"; chmod 644 "$CLUSTER/cofre.hcl"

if [ "$PAPEL" = completa ]; then
  SINCRONO=true; [ "$(valor DEN_BANCO_SINCRONO || true)" = nao ] && SINCRONO=false
  ETCD_HOSTS="$(for ip in "${LISTA[@]}"; do printf '%s:2379,' "$ip"; done | sed 's/,$//')"
  (umask 077; cat >"$CLUSTER/patroni.yml" <<YAML
# Escrito pelo infra/cluster/subir.sh. Um nó do banco da célula, com o Patroni: o etcd decide quem é o primário.
scope: den
namespace: /den/patroni/
name: den-banco-$N
log:
  level: INFO
restapi:
  listen: $IP:8008
  connect_address: $IP:8008
  certfile: /den/certificados/maquina.crt
  keyfile: /den/certificados/maquina.key
  cafile: /den/certificados/ca.crt
  authentication:
    username: den-patroni
    password: $(valor DEN_PATRONI_SENHA)
ctl:
  cacert: /den/certificados/ca.crt
  certfile: /den/certificados/maquina.crt
  keyfile: /den/certificados/maquina.key
etcd3:
  hosts: $ETCD_HOSTS
  protocol: https
  cacert: /den/certificados/ca.crt
  cert: /den/certificados/maquina.crt
  key: /den/certificados/maquina.key
bootstrap:
  dcs:
    # O primário que some do etcd por 20 s perde o posto; o que fica isolado se rebaixa sozinho (sem dois primários).
    ttl: 20
    loop_wait: 5
    retry_timeout: 5
    maximum_lag_on_failover: 16777216
    # Síncrono (o padrão): a escrita só é confirmada depois de chegar à outra máquina, e a troca não perde nada. Sem a
    # outra máquina, o primário segue sozinho (não é o modo estrito), para o Den não parar.
    synchronous_mode: $SINCRONO
    postgresql:
      use_pg_rewind: true
      use_slots: true
      parameters:
        max_connections: 400
        shared_buffers: $(valor DEN_BANCO_MEMORIA || echo 512MB)
        wal_compression: "on"
        wal_keep_size: 2GB
        wal_log_hints: "on"
        hot_standby: "on"
        log_min_duration_statement: 500
        password_encryption: scram-sha-256
        ssl: "on"
        ssl_cert_file: /den/certificados/maquina.crt
        ssl_key_file: /den/certificados/maquina.key
        ssl_ca_file: /den/certificados/ca.crt
  initdb:
    - encoding: UTF8
    - data-checksums
    - auth-local: trust
    - auth-host: scram-sha-256
  post_bootstrap: /den/depois_de_criar.sh
postgresql:
  listen: $IP,127.0.0.1:5432
  connect_address: $IP:5432
  data_dir: /var/lib/postgresql/data/den
  bin_dir: /usr/lib/postgresql/18/bin
  pgpass: /tmp/pgpass
  authentication:
    superuser:
      username: den_admin
      password: $(valor BANCO_SENHA)
    replication:
      username: den_replicacao
      password: $(valor DEN_REPLICACAO_SENHA)
      sslmode: verify-full
      sslrootcert: /den/certificados/ca.crt
    rewind:
      username: den_admin
      password: $(valor BANCO_SENHA)
  # De fora da máquina, só com TLS e senha.
  pg_hba:
    - local all all trust
    - host all all 127.0.0.1/32 scram-sha-256
    - hostssl replication den_replicacao 0.0.0.0/0 scram-sha-256
    - hostssl all all 0.0.0.0/0 scram-sha-256
  parameters:
    unix_socket_directories: /var/run/postgresql
YAML
  )

  COPIAS="$(valor DEN_COPIAS || true)"; COPIAS="${COPIAS:-2}"
  API_ENDERECOS="$(for n in $(seq 1 "$COPIAS"); do printf '127.0.0.1:%s ' $((8699 + n)); done)"
  COFRES="$(for ip in "${LISTA[@]}"; do printf 'https://%s:8200 ' "$ip"; done)"
  BASTIONS="$(for ip in "${LISTA_COMPLETAS[@]}"; do printf 'https://%s:8889 ' "$ip"; done)"
  PORTA_DAS_APLICACOES="$(valor DEN_APLICACOES_PORTA || true)"; PORTA_DAS_APLICACOES="${PORTA_DAS_APLICACOES:-8444}"
  REDIRECIONAR=""; case "$DOMINIO" in *:*) REDIRECIONAR="auto_https disable_redirects" ;; esac
  # DEN_FIPS=sim: a borda com o módulo FIPS 140-3 do Go (ver infra/subir.sh).
  if [ "$(valor DEN_FIPS || true)" = "sim" ]; then definir DEN_BORDA_GODEBUG "fips140=on"; else definir DEN_BORDA_GODEBUG ""; fi
  # Como a borda de uma máquina só (infra/subir.sh), com três diferenças: o certificado é o da célula (igual nas
  # bordas), a API e o provedor são os desta máquina (o balanceador já escolheu a máquina), e o cofre e o bastion são
  # os de todas as máquinas, pela autoridade da célula.
  cat >"$DESTINO/Caddyfile" <<CADDY
{
  admin off
  $REDIRECIONAR
  servers {
    strict_sni_host on
  }
}

$DOMINIO {
  tls /certificados/borda.crt /certificados/borda.key
  header {
    Strict-Transport-Security "max-age=31536000"
    -Server
  }
  request_body {
    max_size 2MB
  }
  route {
    @bastion_api path /@warpgate/api/*
    reverse_proxy @bastion_api http://127.0.0.1:8292
    @bastion_tela path /@warpgate /@warpgate/*
    redir @bastion_tela /servidores 302
    @administracao path /identidade/admin* /identidade/realms/master*
    respond @administracao 404
    @provedor path /identidade/realms/* /identidade/resources/*
    reverse_proxy @provedor 127.0.0.1:8180
    @resto_do_provedor path /identidade/*
    respond @resto_do_provedor 404
    reverse_proxy $API_ENDERECOS {
      lb_policy round_robin
      lb_try_duration 10s
      lb_try_interval 250ms
      health_uri /api/saude
      health_interval 3s
      health_timeout 2s
      fail_duration 30s
    }
  }
}

${DOMINIO%%:*}:$PORTA_DAS_APLICACOES {
  tls /certificados/borda.crt /certificados/borda.key
  header {
    Strict-Transport-Security "max-age=31536000"
    -Server
  }
  route {
    @bastion_tela {
      path /@warpgate /@warpgate/*
      not path /@warpgate/api/*
    }
    redir @bastion_tela https://$DOMINIO/servidores 302
    reverse_proxy http://127.0.0.1:8292
  }
}

# O cofre: os nós de todas as máquinas; a saúde só diz sim no ativo.
http://127.0.0.1:8291 {
  bind 127.0.0.1
  reverse_proxy $COFRES {
    transport http {
      tls_trust_pool file /certificados/ca.crt
    }
    lb_try_duration 15s
    lb_try_interval 250ms
    health_uri /v1/sys/health
    health_interval 2s
    fail_duration 30s
  }
}

# O motor de autorização desta máquina.
http://127.0.0.1:8290 {
  bind 127.0.0.1
  reverse_proxy 127.0.0.1:8280 {
    lb_try_duration 5s
    health_uri /healthz
    health_interval 3s
  }
}

# O bastion: só a máquina que tem a vez responde; quando a vez muda, a borda acha o novo em segundos.
http://127.0.0.1:8292 {
  bind 127.0.0.1
  reverse_proxy $BASTIONS {
    transport http {
      tls_trust_pool file /certificados/ca.crt
    }
    lb_try_duration 20s
    lb_try_interval 500ms
    health_uri /@warpgate/api/info
    health_interval 2s
    fail_duration 10s
  }
}
CADDY
fi

compose() {
  local perfis=()
  [ "$PAPEL" = completa ] && perfis=(--profile completa)
  docker compose --env-file "$DESTINO/.env" -p panthera-den -f "$DESTINO/docker-compose.yml" "${perfis[@]}" "$@"
}
etcd() { docker exec -i den-etcd etcdctl --endpoints=https://127.0.0.1:2379 --cacert=/certificados/ca.crt --cert=/certificados/maquina.crt --key=/certificados/maquina.key "$@"; }
saudavel() {
  for _ in $(seq 1 "${2:-300}"); do
    [ "$(docker inspect -f '{{.State.Health.Status}}' "$1" 2>/dev/null)" = healthy ] && return 0
    sleep 2
  done
  echo "$1 não ficou de pé. Veja: docker logs $1" >&2; exit 1
}

# As imagens próprias: o cofre com o plugin do HSM e o banco com o Patroni. Só constrói a que falta.
docker image inspect "den-cofre:$(valor OPENBAO_VERSAO)" >/dev/null 2>&1 \
  || docker build -q --build-arg OPENBAO_VERSAO="$(valor OPENBAO_VERSAO)" -t "den-cofre:$(valor OPENBAO_VERSAO)" "$INFRA/cofre" >/dev/null
if [ "$PAPEL" = completa ]; then
  docker image inspect den-banco-ha:18 >/dev/null 2>&1 || docker build -q -t den-banco-ha:18 "$BASE/banco" >/dev/null
fi

if [ "$PAPEL" = completa ]; then compose up -d etcd cofre banco; else compose up -d etcd cofre; fi
echo "Esperando o etcd: ele só responde com a maioria das máquinas de pé (rode o subir.sh nas outras)."
saudavel den-etcd 900

if [ "$PAPEL" = testemunha ]; then
  # O nó do cofre daqui entra no Raft sozinho quando a máquina 1 iniciar o cofre (retry_join), e destranca pela chave.
  echo "Testemunha $N ($IP) no ar: etcd e cofre (o nó do cofre entra no cluster quando a máquina 1 o iniciar)."
  exit 0
fi

# A configuração da célula vive no etcd: a máquina 1 a publica no fim da primeira subida, e as outras completas a leem.
publicada() { etcd get /den/env --print-value-only 2>/dev/null; }
if [ -z "$(publicada)" ]; then
  if [ "$(valor DEN_INICIADORA || true)" != sim ]; then
    echo "Esperando a máquina 1 terminar a primeira subida (ela publica a configuração da célula no etcd)."
    for _ in $(seq 1 720); do [ -n "$(publicada)" ] && break; sleep 5; done
    [ -n "$(publicada)" ] || { echo "A máquina 1 não publicou a configuração." >&2; exit 1; }
  fi
fi
# A máquina 1 é onde se muda a configuração da célula: ela só pega do etcd o que não tem; as outras pegam tudo.
if [ -n "$(publicada)" ]; then
  publicada | while IFS='=' read -r chave conteudo; do
    case "$chave" in ''|\#*) continue ;; esac
    case " $LOCAIS " in *" $chave "*) continue ;; esac
    if [ "$(valor DEN_INICIADORA || true)" = sim ]; then grep -q "^$chave=" "$DESTINO/.env" && continue; fi
    [ "$(valor "$chave" || true)" = "$conteudo" ] || definir "$chave" "$conteudo"
  done
fi

# O banco: espera o Patroni ter um primário (na primeira vez, um dos nós cria o banco e o outro copia dele).
export PGPASSWORD; PGPASSWORD="$(valor BANCO_SENHA)"
CONEXAO="host=$(echo "$(valor DEN_BANCO_ENDERECO)" | sed 's/:5432//g') port=5432 user=den_admin dbname=den target_session_attrs=read-write sslmode=verify-full sslrootcert=/den/certificados/ca.crt connect_timeout=3"
psql_primario() { docker exec -i -e PGPASSWORD den-banco psql "$CONEXAO" -q -v ON_ERROR_STOP=1 "$@"; }
echo "Esperando o primário do banco."
for _ in $(seq 1 300); do psql_primario -Atc 'SELECT 1' >/dev/null 2>&1 && break; sleep 2; done
psql_primario -Atc 'SELECT 1' >/dev/null

if [ "$(valor DEN_FGA_ESQUEMA_VERSAO || true)" != "$(valor OPENFGA_VERSAO)" ]; then
  compose run --rm autorizacao-esquema >/dev/null
  definir DEN_FGA_ESQUEMA_VERSAO "$(valor OPENFGA_VERSAO)"
fi

# O reino do provedor: a máquina 1 o cria na primeira subida, com a pessoa administradora e uma senha temporária; nas
# outras, o arquivo existe só para o contêiner subir igual (o reino já está no banco, e a importação o deixa como está).
if [ ! -f "$DESTINO/keycloak/den.json" ]; then
  mkdir -p "$DESTINO/keycloak"
  EMAIL="$(valor DEN_PRIMEIRO_EMAIL)"; NOME="$(valor DEN_PRIMEIRO_NOME)"
  PRIMEIRO="${NOME%% *}"; SOBRENOME="${NOME#* }"; [ "$SOBRENOME" = "$NOME" ] && SOBRENOME="Den"
  SENHA_INICIAL="$(gerar 20)Aa1"  # letra maiúscula, minúscula e número: a política do provedor pede
  SEGREDO="$(valor DEN_CLIENTE_SEGREDO)" PUBLICO="$(valor DEN_ENDERECO_PUBLICO)" EMAIL="$EMAIL" PRIMEIRO="$PRIMEIRO" SOBRENOME="$SOBRENOME" SENHA="$SENHA_INICIAL" \
    python3.12 - "$INFRA/keycloak/den.modelo.json" "$DESTINO/keycloak/den.json" <<'PY'
import json, os, sys
texto = open(sys.argv[1], encoding="utf-8").read()
for marca, chave in (("__SEGREDO__", "SEGREDO"), ("__PUBLICO__", "PUBLICO"), ("__EMAIL__", "EMAIL"),
                     ("__PRIMEIRO_NOME__", "PRIMEIRO"), ("__SOBRENOME__", "SOBRENOME"), ("__SENHA__", "SENHA")):
    texto = texto.replace(marca, json.dumps(os.environ[chave])[1:-1])
json.loads(texto)
open(sys.argv[2], "w", encoding="utf-8").write(texto)
PY
  chmod 600 "$DESTINO/keycloak/den.json"
  if [ "$(valor DEN_INICIADORA || true)" = sim ] && [ -z "$(publicada)" ]; then
    (umask 077; printf 'Endereço: %s\nE-mail:   %s\nSenha temporária: %s\n\nNa primeira entrada o provedor pede uma senha nova e o autenticador. Apague este arquivo depois.\n' \
      "$(valor DEN_ENDERECO_PUBLICO)" "$EMAIL" "$SENHA_INICIAL" >"$DESTINO/primeiro-acesso.txt")
    echo "Primeiro acesso em $DESTINO/primeiro-acesso.txt"
  fi
fi
mkdir -p "$DESTINO/keycloak/temas/den"
find "$DESTINO/keycloak/temas/den" -mindepth 1 -delete
cp -r "$INFRA/keycloak/temas/den/." "$DESTINO/keycloak/temas/den/"
chown -R 1000:0 "$DESTINO/keycloak"; chmod 700 "$DESTINO/keycloak"
RESUMO_DO_TEMA="$(find "$INFRA/keycloak/temas" -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum | cut -c1-64)"

# O bastion nasce na máquina 1; nas outras, ele vem da cópia que a máquina com a vez guarda no banco.
if [ "$(valor DEN_INICIADORA || true)" = sim ] && [ -z "$(publicada)" ]; then
  bash "$INFRA/bastion.sh" "$DESTINO" antes
fi
mkdir -p "$DESTINO/bastion"; chown 1000:1000 "$DESTINO/bastion"; chmod 700 "$DESTINO/bastion"

compose up -d etcd cofre banco identidade autorizacao borda
RESUMO_DA_BORDA="$(sha256sum "$DESTINO/Caddyfile" | cut -c1-64)"
if [ "$(valor DEN_BORDA_RESUMO || true)" != "$RESUMO_DA_BORDA" ]; then
  docker restart den-borda >/dev/null
  definir DEN_BORDA_RESUMO "$RESUMO_DA_BORDA"
fi
if [ "$(valor DEN_TEMA_RESUMO || true)" != "$RESUMO_DO_TEMA" ]; then
  docker exec den-identidade rm -rf /opt/keycloak/data/tmp/kc-gzip-cache 2>/dev/null || true
  docker restart den-identidade >/dev/null
  definir DEN_TEMA_RESUMO "$RESUMO_DO_TEMA"
fi
# O cofre não entra aqui: ele só fica pronto depois de iniciado (configurar_cofre.py, mais abaixo).
saudavel den-autorizacao
saudavel den-identidade 600

bash "$INFRA/migrar.sh" "$DESTINO/.env"

# O Python dos serviços e o vigia do bastion, antes do resto: é o vigia que liga o bastion.
[ -x "$DESTINO/venv/bin/python" ] || python3.12 -m venv "$DESTINO/venv"
"$DESTINO/venv/bin/python" -m pip install -q -r "$RAIZ/api/requirements.txt" -r "$RAIZ/trabalhador/requirements.txt"
mkdir -p "$DESTINO/app/infra"
install -m 700 "$BASE/vigia_do_bastion.py" "$DESTINO/app/infra/vigia_do_bastion.py"
cat >/etc/systemd/system/den-vigia-do-bastion.service <<UNIDADE
[Unit]
Description=Panthera Den: vigia do bastion (liga o bastion só na máquina que tem a vez no etcd)
After=docker.service
Requires=docker.service

[Service]
Environment=PYTHONDONTWRITEBYTECODE=1
ExecStart=$DESTINO/venv/bin/python -u $DESTINO/app/infra/vigia_do_bastion.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
UNIDADE
systemctl daemon-reload
systemctl enable den-vigia-do-bastion >/dev/null
systemctl restart den-vigia-do-bastion

# A configuração do bastion (login pelo provedor, portas) é escrita na máquina que o está rodando.
if [ "$(valor DEN_INICIADORA || true)" = sim ] && [ -z "$(publicada)" ]; then
  echo "Esperando o vigia ligar o bastion nesta máquina."
  for _ in $(seq 1 60); do [ "$(docker inspect -f '{{.State.Running}}' den-bastion 2>/dev/null)" = true ] && break; sleep 2; done
fi
if [ "$(docker inspect -f '{{.State.Running}}' den-bastion 2>/dev/null)" = true ]; then
  bash "$INFRA/bastion.sh" "$DESTINO" depois
fi

# O cofre: a primeira máquina o inicia. Nas outras, o nó entra no Raft sozinho (retry_join) e destranca pela chave; só
# depois disso a configuração é conferida, para nenhuma outra máquina iniciar um segundo cofre.
if [ "$(valor DEN_INICIADORA || true)" != sim ]; then
  echo "Esperando o nó do cofre desta máquina entrar no cluster."
  for _ in $(seq 1 150); do
    curl -sf --cacert "$CLUSTER/certificados/ca.crt" 'https://127.0.0.1:8200/v1/sys/health?standbyok=true' >/dev/null && break
    sleep 2
  done
  curl -sf --cacert "$CLUSTER/certificados/ca.crt" 'https://127.0.0.1:8200/v1/sys/health?standbyok=true' >/dev/null     || { echo "O nó do cofre não entrou no cluster. Veja: docker logs den-cofre" >&2; exit 1; }
fi
# O configurar_cofre.py fala com o nó daqui (DEN_COFRE_NO_1, só desta máquina), com TLS da célula.
definir DEN_COFRE_NO_1 https://127.0.0.1:8200
SSL_CERT_FILE="$CLUSTER/certificados/ca.crt" python3.12 "$INFRA/configurar_cofre.py" "$DESTINO"
python3.12 "$INFRA/configurar_provedor.py" "$DESTINO/.env"

FGA="$(valor DEN_FGA_ENDERECO)"
CABECALHO_FGA="$(mktemp /run/den-cab-XXXXXX)"
printf 'Authorization: Bearer %s\n' "$(valor DEN_FGA_CHAVE)" >"$CABECALHO_FGA"
trap 'rm -f "$CABECALHO_FGA"' EXIT
fga() { curl -fsS -H @"$CABECALHO_FGA" -H "Content-Type: application/json" "$@"; }
for _ in $(seq 1 60); do curl -fsS "$FGA/healthz" >/dev/null 2>&1 && break; sleep 2; done
if [ -z "$(valor DEN_FGA_LOJA || true)" ]; then
  definir DEN_FGA_LOJA "$(fga -X POST "$FGA/stores" -d '{"name":"den-c1"}' | python3.12 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
fi
RESUMO_DO_MODELO="$(sha256sum "$INFRA/openfga/modelo.json" | cut -c1-64)"
if [ "$(valor DEN_FGA_MODELO_RESUMO || true)" != "$RESUMO_DO_MODELO" ]; then
  definir DEN_FGA_MODELO "$(fga -X POST "$FGA/stores/$(valor DEN_FGA_LOJA)/authorization-models" -d @"$INFRA/openfga/modelo.json" \
    | python3.12 -c 'import json,sys; print(json.load(sys.stdin)["authorization_model_id"])')"
  definir DEN_FGA_MODELO_RESUMO "$RESUMO_DO_MODELO"
fi

psql_primario -v apelido="$(valor DEN_PRIMEIRO_APELIDO)" -v nome="$(valor DEN_PRIMEIRA_ORGANIZACAO)" -v email="$(valor DEN_PRIMEIRO_EMAIL)" \
  -v pessoa="$(valor DEN_PRIMEIRO_NOME)" <<'SQL'
SELECT NOT EXISTS (SELECT 1 FROM organizacoes) AND :'email' <> '' AS vazia \gset
\if :vazia
WITH o AS (INSERT INTO organizacoes (apelido, nome) VALUES (:'apelido', :'nome') RETURNING id),
     p AS (INSERT INTO identidades (organizacao_id, tipo, nome, email, perfil, plataforma)
           SELECT id, 'pessoa', :'pessoa', :'email', 'administrador', true FROM o RETURNING id, organizacao_id)
INSERT INTO auditoria (organizacao_id, ator, acao, alvo_tipo, alvo_id)
SELECT organizacao_id, 'Den: instalação', 'instalacao.criada', 'identidade', id::text FROM p;
\endif
SQL

bash "$INFRA/servicos.sh" "$RAIZ"

# Publica a configuração da célula (sem as chaves desta máquina) para as outras completas.
grep -v -E "^($(echo "$LOCAIS" | tr ' ' '|'))=" "$DESTINO/.env" | etcd put /den/env >/dev/null
echo "Máquina $N ($IP) no ar. Panthera Den em $(valor DEN_ENDERECO_PUBLICO), pelo balanceador na frente das bordas."
