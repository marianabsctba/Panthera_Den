#!/usr/bin/env bash
# Aplica as migrações pendentes e define as senhas dos papéis da aplicação.
set -euo pipefail

RAIZ="$(cd "$(dirname "$0")/.." && pwd)"
ENV="${1:-/opt/panthera-den/.env}"

valor() { grep -m1 "^$1=" "$ENV" | cut -d= -f2-; }
# O primário: os dois nós do banco trocam de papel (infra/trocar_banco.sh).
BANCO="$(valor DEN_BANCO_CONTEINER || true)"; BANCO="${BANCO:-den-banco}"
psql_den() { docker exec -i "$BANCO" psql -q -U den_admin -d den -v ON_ERROR_STOP=1 "$@"; }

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
