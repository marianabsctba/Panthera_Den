#!/usr/bin/env bash
# Monta (ou desmonta) três "máquinas" para testar o Den em várias máquinas, nesta máquina mesmo: contêineres com
# systemd e Docker próprios, cada um com o seu endereço na rede den-maquinas, mais um balanceador na frente das bordas.
#
#   sudo bash testes/producao/maquinas/montar.sh           monta as máquinas e instala o Den nelas (infra/cluster/subir.sh)
#   sudo bash testes/producao/maquinas/montar.sh desmontar  apaga as máquinas, os discos delas e a rede
#
# Máquinas 1 e 2 são completas; a 3 é a testemunha (só vota no etcd e guarda um nó do cofre). As imagens vão da
# máquina de verdade para as de teste (docker save | docker load): nada é baixado de novo.
set -euo pipefail

RAIZ="$(cd "$(dirname "$0")/../../.." && pwd)"
REDE=den-maquinas
PREFIXO=10.77.0
DOMINIO=den.cluster.test
IMAGEM=den-maquina-teste:24.04
VERSOES="$RAIZ/infra/.env.exemplo"
versao() { grep -m1 "^$1=" "$VERSOES" | cut -d= -f2-; }
COMPLETAS="quay.io/coreos/etcd:v3.6.17 den-banco-ha:18 den-cofre:$(versao OPENBAO_VERSAO) quay.io/keycloak/keycloak:$(versao KEYCLOAK_VERSAO)
 openfga/openfga:$(versao OPENFGA_VERSAO) ghcr.io/warp-tech/warpgate:$(versao WARPGATE_VERSAO) caddy:2.11-alpine"
TESTEMUNHA="quay.io/coreos/etcd:v3.6.17 den-cofre:$(versao OPENBAO_VERSAO)"

if [ "${1:-}" = desmontar ]; then
  for n in 1 2 3; do docker rm -f "den-maquina-$n" >/dev/null 2>&1 || true; docker volume rm "den-maquina-$n-docker" "den-maquina-$n-opt" >/dev/null 2>&1 || true; done
  docker rm -f den-maquinas-balanceador >/dev/null 2>&1 || true
  docker network rm "$REDE" >/dev/null 2>&1 || true
  rm -rf /opt/panthera-den-maquinas
  echo "Máquinas de teste desmontadas."
  exit 0
fi

docker image inspect "$IMAGEM" >/dev/null 2>&1 || docker build -q -t "$IMAGEM" "$RAIZ/testes/producao/maquinas" >/dev/null
docker image inspect den-banco-ha:18 >/dev/null 2>&1 || docker build -q -t den-banco-ha:18 "$RAIZ/infra/cluster/banco" >/dev/null
docker network inspect "$REDE" >/dev/null 2>&1 || docker network create --subnet "$PREFIXO.0/24" "$REDE" >/dev/null

na() { local n="$1"; shift; docker exec -i "den-maquina-$n" "$@"; }
for n in 1 2 3; do
  if ! docker inspect "den-maquina-$n" >/dev/null 2>&1; then
    # O código vem só para leitura; o /var/lib/docker e o /opt de cada máquina são discos dela (volumes).
    docker run -d --name "den-maquina-$n" --hostname "den-maquina-$n" --privileged --cgroupns=private \
      --network "$REDE" --ip "$PREFIXO.1$n" --add-host "$DOMINIO:$PREFIXO.1$n" \
      --tmpfs /run --tmpfs /run/lock -v "den-maquina-$n-docker:/var/lib/docker" -v "den-maquina-$n-opt:/opt" \
      -v "$RAIZ:/den-codigo:ro" --memory 5g "$IMAGEM" >/dev/null
  fi
  for _ in $(seq 1 60); do na "$n" docker info >/dev/null 2>&1 && break; sleep 2; done
  if [ "$n" = 3 ]; then imagens="$TESTEMUNHA"; else imagens="$COMPLETAS"; fi
  # Uma imagem por vez. A que a máquina de verdade não consegue exportar inteira (no armazenamento do containerd, uma
  # imagem de várias plataformas pode faltar um pedaço) vem da máquina 1, que a tem no formato clássico.
  for imagem in $imagens; do
    na "$n" docker image inspect "$imagem" >/dev/null 2>&1 && continue
    echo "Máquina $n: carregando $imagem"
    if ! docker save "$imagem" | na "$n" docker load -q >/dev/null 2>&1; then
      [ "$n" != 1 ] && na 1 docker image inspect "$imagem" >/dev/null 2>&1 || { echo "Não deu para levar $imagem à máquina $n." >&2; exit 1; }
      na 1 docker save "$imagem" | na "$n" docker load -q >/dev/null
    fi
  done
  # O Python dos serviços: o da máquina de verdade (mesmo Ubuntu, mesmo caminho), para não baixar tudo de novo.
  if [ "$n" != 3 ] && ! na "$n" test -x /opt/panthera-den/venv/bin/python; then
    na "$n" mkdir -p /opt/panthera-den
    tar -C /opt/panthera-den -cf - venv | na "$n" tar -C /opt/panthera-den -xf -
  fi
done

# O balanceador: o que a empresa poria na frente das bordas. Confere a saúde de cada uma e manda a pessoa à que responde.
mkdir -p /opt/panthera-den-maquinas
cat >/opt/panthera-den-maquinas/Caddyfile <<CADDY
{
  admin off
  auto_https disable_redirects
}
$DOMINIO {
  tls internal
  reverse_proxy https://$PREFIXO.11 https://$PREFIXO.12 {
    transport http {
      tls_server_name $DOMINIO
      tls_trust_pool file /ca.crt
    }
    header_up Host {host}
    lb_policy first
    lb_try_duration 30s
    lb_try_interval 500ms
    health_uri /api/saude
    health_interval 2s
    health_headers {
      Host $DOMINIO
    }
    health_timeout 5s
    fail_duration 10s
  }
}
CADDY

PACOTES=/opt/panthera-den/cluster
if ! na 1 test -f /opt/panthera-den/.env; then
  na 1 bash /den-codigo/infra/cluster/subir.sh preparar --maquinas "$PREFIXO.11 $PREFIXO.12 $PREFIXO.13" --dominio "$DOMINIO" \
    --email admin@den.test --nome "Admin Cluster" --organizacao "Cluster" --apelido cluster
  # Cópias de 1 por máquina e pouca memória: o teste cabe numa máquina só.
  # (troca as linhas que o modelo já trouxe: quem lê o .env pega a primeira)
  na 1 sed -i "/^DEN_COPIAS=/d; /^DEN_CONEXOES=/d" /opt/panthera-den/.env
  na 1 bash -c 'printf "DEN_COPIAS=1\nDEN_KEYCLOAK_MEMORIA=-Xms128m -Xmx640m\nDEN_BANCO_MEMORIA=128MB\nDEN_CONEXOES=8\n" >>/opt/panthera-den/.env'
  for n in 2 3; do
    na 1 cat "$PACOTES/pacote-$n.tar.gz" | na "$n" bash -c 'cat >/root/pacote.tar.gz'
    na "$n" bash /den-codigo/infra/cluster/subir.sh juntar /root/pacote.tar.gz
    na "$n" rm -f /root/pacote.tar.gz
  done
fi
na 1 cat /opt/panthera-den/cluster/certificados/ca.crt >/opt/panthera-den-maquinas/ca.crt

# A subida: as três ao mesmo tempo (o etcd só responde com a maioria), cada uma com o seu registro.
mkdir -p /opt/panthera-den-maquinas/registros
for n in 1 2 3; do
  (DEN_PROCESSOS_DA_API=1 na "$n" env DEN_PROCESSOS_DA_API=1 bash /den-codigo/infra/cluster/subir.sh >"/opt/panthera-den-maquinas/registros/maquina-$n.log" 2>&1; echo "saída $?" >>"/opt/panthera-den-maquinas/registros/maquina-$n.log") &
done
wait
for n in 1 2 3; do echo "== máquina $n"; tail -3 "/opt/panthera-den-maquinas/registros/maquina-$n.log"; done

docker rm -f den-maquinas-balanceador >/dev/null 2>&1 || true
docker run -d --name den-maquinas-balanceador --network "$REDE" --ip "$PREFIXO.10" \
  -v /opt/panthera-den-maquinas/Caddyfile:/etc/caddy/Caddyfile:ro -v /opt/panthera-den-maquinas/ca.crt:/ca.crt:ro caddy:2.11-alpine >/dev/null
echo "Balanceador em $PREFIXO.10 ($DOMINIO)."
