#!/usr/bin/env bash
# O Patroni roda isto uma vez, no nó que cria o banco da célula (o primeiro primário), com a conexão dele em $1.
# Como no banco de uma máquina só (infra/banco/iniciar.sh): cada serviço de terceiros tem banco e papel próprios, e
# nenhum deles enxerga as tabelas do Den. As senhas vêm do ambiente do contêiner, lidas pelo próprio psql.
set -euo pipefail

psql "$1" -v ON_ERROR_STOP=1 <<'SQL'
\getenv senha_keycloak KEYCLOAK_SENHA
\getenv senha_openfga OPENFGA_SENHA
CREATE DATABASE den OWNER den_admin;
CREATE ROLE keycloak LOGIN PASSWORD :'senha_keycloak';
CREATE ROLE openfga LOGIN PASSWORD :'senha_openfga';
CREATE DATABASE keycloak OWNER keycloak;
CREATE DATABASE openfga OWNER openfga;
REVOKE ALL ON DATABASE den FROM PUBLIC;
SQL
