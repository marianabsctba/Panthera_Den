#!/usr/bin/env bash
# Aplica as migrações pendentes e define as senhas dos papéis da aplicação.
set -euo pipefail

RAIZ="$(cd "$(dirname "$0")/.." && pwd)"
ENV="${1:-/opt/panthera-den/.env}"

valor() { grep -m1 "^$1=" "$ENV" | cut -d= -f2-; }
# O primário: os dois nós do banco trocam de papel (infra/trocar_banco.sh).
BANCO="$(valor DEN_BANCO_CONTEINER || true)"; BANCO="${BANCO:-den-banco}"
psql_den() { docker exec -i "$BANCO" psql -q -U den_admin -d den -v ON_ERROR_STOP=1 "$@"; }
# Em várias máquinas, o primário é o que o Patroni escolheu, talvez em outra máquina: o psql do nó daqui o acha pelas
# opções da conexão (infra/cluster/subir.sh).
if [ "$(valor DEN_CLUSTER || true)" = sim ]; then
  HOSTS="$(valor DEN_BANCO_ENDERECO | sed 's/:5432//g')"
  psql_den() { docker exec -i -e PGPASSWORD="$(valor BANCO_SENHA)" den-banco psql "host=$HOSTS port=5432 user=den_admin dbname=den target_session_attrs=read-write sslmode=verify-full sslrootcert=/den/certificados/ca.crt connect_timeout=3" -q -v ON_ERROR_STOP=1 "$@"; }
fi

psql_den <<'SQL'
CREATE TABLE IF NOT EXISTS migracoes (
  nome text PRIMARY KEY,
  aplicada_em timestamptz NOT NULL DEFAULT now()
);
SQL

for arquivo in "$RAIZ"/banco/migracoes/*.sql; do
  nome="$(basename "$arquivo")"
  if [ -z "$(psql_den -Atc "SELECT 1 FROM migracoes WHERE nome = '$nome'")" ]; then
    {
      cat "$arquivo"
      echo "INSERT INTO migracoes (nome) VALUES ('$nome');"
    } | psql_den --single-transaction
    echo "Migração aplicada: $nome"
  fi
done

# Pela entrada padrão, para a senha não aparecer na lista de processos.
psql_den <<SQL
ALTER ROLE den_api PASSWORD '$(valor DEN_API_SENHA)';
ALTER ROLE den_trabalhador PASSWORD '$(valor DEN_TRABALHADOR_SENHA)';
SQL
