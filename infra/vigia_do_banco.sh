#!/usr/bin/env bash
# Vigia do banco: se o primário para de responder e não volta, a reserva assume sozinha (infra/trocar_banco.sh --caiu).
#
# O primário que cai quase sempre volta em segundos (o Docker o reinicia): o vigia só troca depois de
# DEN_VIGIA_SEGUNDOS (padrão 20) sem resposta, e só se a reserva estiver de pé, como reserva, e em dia. A própria troca
# confere de novo que o primário não responde antes de promover. Depois de uma troca, o vigia espera o nó antigo
# voltar como reserva antes de vigiar de novo.
set -uo pipefail

DESTINO="/opt/panthera-den"
AQUI="$(cd "$(dirname "$0")" && pwd)"
valor() { grep -m1 "^$1=" "$DESTINO/.env" | cut -d= -f2-; }
LIMITE="$(valor DEN_VIGIA_SEGUNDOS || true)"; LIMITE="${LIMITE:-20}"

sem_resposta=0
while true; do
  sleep 5
  [ "$(valor DEN_TROCA_AUTOMATICA || true)" = nao ] && { sem_resposta=0; continue; }
  # Troca em andamento (planejada ou não): o primário some por uns segundos de propósito.
  flock -n /run/den-troca-do-banco.lock true || { sem_resposta=0; continue; }
  PRIMARIO="$(valor DEN_BANCO_CONTEINER || true)"; PRIMARIO="${PRIMARIO:-den-banco}"
  [ "$PRIMARIO" = den-banco ] && RESERVA=den-banco-2 || RESERVA=den-banco
  if docker exec "$PRIMARIO" pg_isready -q -U den_admin -t 3 2>/dev/null; then
    sem_resposta=0
    continue
  fi
  sem_resposta=$((sem_resposta + 5))
  echo "O primário $PRIMARIO não responde há $sem_resposta s."
  [ "$sem_resposta" -lt "$LIMITE" ] && continue
  if [ "$(docker exec "$RESERVA" psql -qAt -U den_admin -d den -c 'SELECT pg_is_in_recovery()' 2>/dev/null)" != t ]; then
    echo "A reserva $RESERVA não está de pé como reserva: não há para quem passar. Sigo esperando o primário."
    continue
  fi
  echo "Passando o banco para $RESERVA."
  bash "$AQUI/trocar_banco.sh" --caiu
  sem_resposta=0
  # O nó antigo leva um tempo para se refazer como reserva: até lá, não há para onde trocar.
  for _ in $(seq 1 120); do
    [ "$(docker exec "$PRIMARIO" psql -qAt -U den_admin -d den -c 'SELECT pg_is_in_recovery()' 2>/dev/null)" = t ] && break
    sleep 5
  done
done
