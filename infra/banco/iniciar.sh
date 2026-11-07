#!/usr/bin/env bash
# Roda uma vez, quando o volume do banco nasce: cada serviço de terceiros tem banco e papel próprios,
# e nenhum deles enxerga as tabelas do Den.
set -euo pipefail

psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" <<SQL
CREATE ROLE keycloak LOGIN PASSWORD '${KEYCLOAK_SENHA}';
CREATE ROLE openfga LOGIN PASSWORD '${OPENFGA_SENHA}';
CREATE DATABASE keycloak OWNER keycloak;
CREATE DATABASE openfga OWNER openfga;
REVOKE ALL ON DATABASE den FROM PUBLIC;
SQL
