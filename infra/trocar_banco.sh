#!/usr/bin/env bash
# Troca o banco de papel: a reserva vira o primário, e o primário antigo volta como reserva do novo.
#
#   sudo bash infra/trocar_banco.sh           troca planejada: o primário está de pé, nada se perde
#   sudo bash infra/trocar_banco.sh --caiu    o primário caiu: a reserva assume com o que já tinha recebido
#
# Na troca planejada, os serviços do Den param de escrever, a reserva alcança o primário byte a byte, e só então ela é
# promovida. Com o primário caído, a troca só acontece se ele não responder mesmo: dois primários ao mesmo tempo
# (cada um aceitando escritas que o outro não vê) é pior que alguns segundos fora do ar. O primário antigo nunca volta
# como primário: ao subir de novo, ele apaga o próprio banco e copia o novo primário (infra/banco/no.sh).
set -euo pipefail

BASE="$(cd "$(dirname "$0")" && pwd)"
DESTINO="/opt/panthera-den"
valor() { grep -m1 "^$1=" "$DESTINO/.env" | cut -d= -f2-; }
definir() {
  if grep -q "^$1=" "$DESTINO/.env"; then sed -i "s|^$1=.*|$1=$2|" "$DESTINO/.env"; else echo "$1=$2" >>"$DESTINO/.env"; fi
}
compose() { (cd "$DESTINO" && docker compose --env-file .env -p panthera-den "$@"); }
sql() { docker exec "$1" psql -qAt -U den_admin -d den -c "$2"; }
registrar() {
  docker exec -i "$NOVO" psql -q -U den_admin -d den -v tipo="$1" -v detalhes="$2" <<'SQL' >/dev/null || true
INSERT INTO eventos_da_instalacao (tipo, detalhes) VALUES (:'tipo', :'detalhes'::jsonb);
SQL
}

CAIU=nao
[ "${1:-}" = "--caiu" ] && CAIU=sim
[ "$(id -u)" = 0 ] || { echo "Rode como root." >&2; exit 1; }
# Uma troca por vez; o vigia do banco também respeita esta trava.
exec 9>/run/den-troca-do-banco.lock
flock -n 9 || { echo "Já há uma troca do banco em andamento." >&2; exit 1; }

ATUAL="$(valor DEN_BANCO_CONTEINER || true)"; ATUAL="${ATUAL:-den-banco}"
if [ "$ATUAL" = den-banco ]; then
  NOVO=den-banco-2; PAPEL_1=reserva; PAPEL_2=primario; PORTA="$(valor DEN_BANCO_2_PORTA || true)"; PORTA="${PORTA:-5456}"
else
  NOVO=den-banco; PAPEL_1=primario; PAPEL_2=reserva; PORTA="$(valor DEN_BANCO_PORTA || true)"; PORTA="${PORTA:-5455}"
fi

[ "$(sql "$NOVO" 'SELECT pg_is_in_recovery()' 2>/dev/null || true)" = t ] \
  || { echo "A reserva ($NOVO) não está de pé como reserva: não há para quem passar o banco." >&2; exit 1; }

COMECO="$(date +%s)"
if [ "$CAIU" = nao ]; then
  sql "$ATUAL" 'SELECT 1' >/dev/null 2>&1 || { echo "O primário ($ATUAL) não responde. Se ele caiu, use --caiu." >&2; exit 1; }
  echo "Troca planejada: o primário para de aceitar escritas, e a reserva alcança ele."
  systemctl stop $(systemctl list-unit-files 'den-*.service' --state=enabled --no-legend | awk '{print $1}' | grep -v '^den-copia' | grep -v '^den-vigia')
  # O provedor e o motor ficam de pé: o primário passa a só ler e derruba as conexões abertas; eles reconectam sozinhos
  # quando o nome banco-primario passar para o novo nó.
  sql "$ATUAL" 'ALTER SYSTEM SET default_transaction_read_only = on' >/dev/null
  sql "$ATUAL" 'SELECT pg_reload_conf()' >/dev/null
  sql "$ATUAL" "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE backend_type = 'client backend' AND pid <> pg_backend_pid()" >/dev/null
  POSICAO="$(sql "$ATUAL" 'SELECT pg_current_wal_lsn()')"
  for _ in $(seq 1 120); do
    [ "$(sql "$NOVO" "SELECT pg_last_wal_replay_lsn() >= '$POSICAO'::pg_lsn")" = t ] && break
    sleep 0.5
  done
  [ "$(sql "$NOVO" "SELECT pg_last_wal_replay_lsn() >= '$POSICAO'::pg_lsn")" = t ] \
    || { echo "A reserva não alcançou o primário em 60 s: a troca não foi feita." >&2
         sql "$ATUAL" 'ALTER SYSTEM RESET default_transaction_read_only' >/dev/null; sql "$ATUAL" 'SELECT pg_reload_conf()' >/dev/null
         systemctl start $(systemctl list-unit-files 'den-*.service' --state=enabled --no-legend | awk '{print $1}' | grep -v '^den-copia' | grep -v '^den-vigia'); exit 1; }
  PERDA="nenhuma: a reserva estava na mesma posição do primário ($POSICAO)"
else
  if docker exec "$ATUAL" pg_isready -q -U den_admin 2>/dev/null; then
    echo "O primário ($ATUAL) ainda responde: a troca com --caiu deixaria dois primários. Use a troca planejada." >&2
    exit 1
  fi
  PERDA="o que o primário escreveu e ainda não tinha chegado à reserva (com a replicação síncrona, nada)"
fi

echo "Isolando o primário antigo ($ATUAL) e promovendo a reserva ($NOVO)."
docker stop "$ATUAL" >/dev/null 2>&1 || true
docker exec -u postgres "$NOVO" sh -c 'pg_ctl promote -w -D "$PGDATA"' >/dev/null
[ "$(sql "$NOVO" 'SELECT pg_is_in_recovery()')" = f ] || { echo "A reserva não virou primário." >&2; exit 1; }

definir DEN_BANCO_1_PAPEL "$PAPEL_1"
definir DEN_BANCO_2_PAPEL "$PAPEL_2"
definir DEN_BANCO_CONTEINER "$NOVO"
definir DEN_BANCO_ENDERECO "127.0.0.1:$PORTA"
# O nó novo sobe de novo com o nome banco-primario; os serviços do Den passam a usar a porta dele e voltam na hora.
compose up -d --no-deps "$( [ "$NOVO" = den-banco ] && echo banco || echo banco-2 )" >/dev/null 2>&1
until docker exec "$NOVO" pg_isready -q -U den_admin; do sleep 0.5; done
sed -i "s|^DEN_BANCO_ENDERECO=.*|DEN_BANCO_ENDERECO=127.0.0.1:$PORTA|" "$DESTINO"/segredos/*.env
systemctl restart $(systemctl list-unit-files 'den-*.service' --state=enabled --no-legend | awk '{print $1}' | grep -v '^den-copia' | grep -v '^den-vigia')
FORA="$(( $(date +%s) - COMECO ))"
# O resto, sem pressa: o provedor e o motor reconectam pelo nome, e o nó antigo se refaz como reserva.
compose up -d >/dev/null 2>&1
registrar troca_de_banco "{\"de\": \"$ATUAL\", \"para\": \"$NOVO\", \"motivo\": \"$([ "$CAIU" = sim ] && echo 'o primário caiu' || echo 'planejada')\", \"segundos\": $FORA}"
echo "O primário agora é $NOVO, na porta $PORTA. Escritas paradas por cerca de $FORA s. Perda: $PERDA."
echo "O nó antigo ($ATUAL) está se refazendo como reserva; acompanhe na tela Instalação."
