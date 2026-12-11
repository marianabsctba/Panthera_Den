# Um nó do banco em várias máquinas: o PostgreSQL da célula com o Patroni, que decide quem é o primário pelo etcd
# (três votos, em três máquinas): uma rede partida não vira dois primários.
ARG POSTGRES_VERSAO=18
FROM postgres:${POSTGRES_VERSAO}
ARG PATRONI_VERSAO=4.1.5
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-venv \
 && rm -rf /var/lib/apt/lists/* \
 && python3 -m venv /opt/patroni \
 && /opt/patroni/bin/pip install --no-cache-dir "patroni[etcd3,psycopg3]==${PATRONI_VERSAO}" \
 && ln -s /opt/patroni/bin/patroni /usr/local/bin/patroni \
 && ln -s /opt/patroni/bin/patronictl /usr/local/bin/patronictl
COPY entrada.sh /den/entrada.sh
ENTRYPOINT ["bash", "/den/entrada.sh"]
