#!/usr/bin/env bash
# SQL Server e Oracle de laboratório, com as contas que o Den troca e as que a descoberta deve achar.
# Chamado pelo infra/laboratorio.sh: acrescenta as senhas ao arquivo do laboratório ($1).
#
#   SQL Server 2022 (edição Developer, licença de desenvolvimento e teste) em 127.0.0.1:11433, com TLS (certificado próprio)
#     den_dba (troca a própria senha e lê os logins), adm_sql (sysadmin), sec_ops (securityadmin), app_leitura (comum)
#   Oracle Database Free 23 em 127.0.0.1:11521, serviço FREEPDB1
#     DEN_DBA (troca a própria senha e lê o dicionário), ADM_ORA (DBA), SEC_ORA (GRANT ANY PRIVILEGE), APP_ORA (comum)
set -euo pipefail
ARQUIVO="$1"
sorteio() { head -c 512 /dev/urandom | tr -dc 'A-Za-z0-9' | cut -c1-16; }
# As senhas atendem às regras de complexidade do SQL Server e do Oracle.
forte() { echo "Den$(sorteio)#9a"; }
SA="$(forte)"; SQL_DEN="$(forte)"; SQL_OUTRAS="$(forte)"
ORA_SYS="$(forte)"; ORA_DEN="$(forte)"; ORA_OUTRAS="$(forte)"

docker rm -f den-lab-sqlserver den-lab-oracle >/dev/null 2>&1 || true
docker run -d --name den-lab-sqlserver --restart unless-stopped -p 127.0.0.1:11433:1433 -e ACCEPT_EULA=Y -e MSSQL_PID=Developer \
  -e MSSQL_SA_PASSWORD="$SA" mcr.microsoft.com/mssql/server:2022-latest >/dev/null
docker run -d --name den-lab-oracle --restart unless-stopped -p 127.0.0.1:11521:1521 -e ORACLE_PASSWORD="$ORA_SYS" \
  gvenzl/oracle-free:23-slim >/dev/null

# SQL Server: as contas, assim que ele aceitar conexões. A política de senha do Windows vale, sem expirar.
for _ in $(seq 1 90); do
  docker exec den-lab-sqlserver /opt/mssql-tools18/bin/sqlcmd -C -S localhost -U sa -P "$SA" -Q "SELECT 1" >/dev/null 2>&1 && break
  sleep 2
done
docker exec -i den-lab-sqlserver /opt/mssql-tools18/bin/sqlcmd -C -b -S localhost -U sa -P "$SA" >/dev/null <<SQL
CREATE LOGIN den_dba WITH PASSWORD = '$SQL_DEN', CHECK_EXPIRATION = OFF;
GRANT VIEW ANY DEFINITION TO den_dba;
CREATE LOGIN adm_sql WITH PASSWORD = '$SQL_OUTRAS', CHECK_EXPIRATION = OFF;
ALTER SERVER ROLE sysadmin ADD MEMBER adm_sql;
CREATE LOGIN sec_ops WITH PASSWORD = '$SQL_OUTRAS', CHECK_EXPIRATION = OFF;
ALTER SERVER ROLE securityadmin ADD MEMBER sec_ops;
CREATE LOGIN app_leitura WITH PASSWORD = '$SQL_OUTRAS', CHECK_EXPIRATION = OFF;
GO
SQL

# Oracle: leva alguns minutos na primeira partida.
for _ in $(seq 1 180); do
  docker logs den-lab-oracle 2>&1 | grep -q "DATABASE IS READY TO USE" && break
  sleep 2
done
docker exec -i den-lab-oracle sqlplus -s -L "sys/$ORA_SYS@//localhost/FREEPDB1 as sysdba" >/dev/null <<SQL
WHENEVER SQLERROR EXIT FAILURE
CREATE USER den_dba IDENTIFIED BY "$ORA_DEN";
GRANT CREATE SESSION, SELECT_CATALOG_ROLE TO den_dba;
CREATE USER adm_ora IDENTIFIED BY "$ORA_OUTRAS";
GRANT CREATE SESSION, DBA TO adm_ora;
CREATE USER sec_ora IDENTIFIED BY "$ORA_OUTRAS";
GRANT CREATE SESSION, GRANT ANY PRIVILEGE TO sec_ora;
CREATE USER app_ora IDENTIFIED BY "$ORA_OUTRAS";
GRANT CREATE SESSION TO app_ora;
EXIT
SQL

cat >>"$ARQUIVO" <<TXT

SQL Server: 127.0.0.1   Porta: 11433 (TLS, certificado próprio)   Conta: den_dba
Senha do SQL Server: $SQL_DEN
Senha das outras contas do SQL Server (adm_sql, sec_ops, app_leitura): $SQL_OUTRAS
Senha do sa: $SA
Oracle: 127.0.0.1   Porta: 11521   Serviço: FREEPDB1   Conta: den_dba
Senha do Oracle: $ORA_DEN
Senha das outras contas do Oracle (adm_ora, sec_ora, app_ora): $ORA_OUTRAS
Senha do sys do Oracle: $ORA_SYS
TXT
