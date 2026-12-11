#!/usr/bin/env bash
# Prepara a pasta dos dados e os certificados com o dono certo (o postgres não aceita chave legível por outros) e passa
# o comando ao Patroni, como o usuário postgres.
set -euo pipefail
mkdir -p /var/lib/postgresql/data /den/certificados
install -o postgres -g postgres -m 0644 /certificados/ca.crt /den/certificados/ca.crt
install -o postgres -g postgres -m 0644 /certificados/maquina.crt /den/certificados/maquina.crt
install -o postgres -g postgres -m 0600 /certificados/maquina.key /den/certificados/maquina.key
chown postgres:postgres /var/lib/postgresql/data
chmod 700 /var/lib/postgresql/data
# A configuração tem as senhas: chega só para o root, e a cópia que o Patroni lê é só do usuário postgres.
install -o postgres -g postgres -m 0600 /etc/patroni/patroni.yml /den/patroni.yml
exec gosu postgres patroni /den/patroni.yml
