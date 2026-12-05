#!/usr/bin/env bash
# Um nó do banco da célula: primário ou reserva, conforme DEN_PAPEL. Os dois nós rodam este mesmo começo.
#
# Reserva: recebe do primário cada mudança, em tempo real (replicação por streaming), e aceita só leitura. Na primeira
# vez, ou quando era o primário antigo e voltou depois de uma troca, tira uma cópia inteira do primário atual. Antes de
# apagar qualquer coisa, confere que o outro nó responde e é mesmo primário: um nó nunca apaga o próprio banco no escuro.
#
# Primário: sobe normal. Se o nó ainda era reserva (a troca, infra/trocar_banco.sh), ele vira primário ao subir.
set -euo pipefail

DADOS="${PGDATA:-/var/lib/postgresql/18/docker}"
PRIMARIO="banco-primario"

if [ "${DEN_PAPEL:-primario}" = reserva ]; then
  if [ ! -f "$DADOS/standby.signal" ]; then
    echo "Reserva sem a cópia do primário atual: esperando o primário para tirar uma." >&2
    export PGPASSWORD="$DEN_REPLICACAO_SENHA"
    until [ "$(psql -h "$PRIMARIO" -U den_replicacao -d postgres -qAtc 'SELECT NOT pg_is_in_recovery()' 2>/dev/null || true)" = t ]; do
      sleep 2
    done
    mkdir -p "$DADOS"
    find "$DADOS" -mindepth 1 -delete
    chown postgres:postgres "$DADOS"
    chmod 700 "$DADOS"
    gosu postgres pg_basebackup -h "$PRIMARIO" -U den_replicacao -D "$DADOS" -X stream -R -c fast
    # A conexão com o primário vai pelo nome que sempre aponta para ele, com o nome deste nó (para a replicação síncrona).
    echo "primary_conninfo = 'host=$PRIMARIO port=5432 user=den_replicacao password=$DEN_REPLICACAO_SENHA application_name=$DEN_NO'" \
      | gosu postgres tee -a "$DADOS/postgresql.auto.conf" >/dev/null
    unset PGPASSWORD
    echo "Cópia do primário tirada: este nó segue como reserva." >&2
  fi
elif [ -f "$DADOS/standby.signal" ]; then
  echo "Este nó era reserva e agora é o primário: sai do modo de recuperação ao subir." >&2
  rm -f "$DADOS/standby.signal"
fi

exec docker-entrypoint.sh "$@"
