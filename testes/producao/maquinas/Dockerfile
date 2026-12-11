# Uma "máquina" para o teste da alta disponibilidade entre máquinas: Ubuntu 24.04 com systemd e Docker, como a máquina
# de verdade onde o Den é instalado. Cada uma roda o próprio Docker (as imagens são carregadas nela pelo teste) e tem
# o próprio endereço na rede den-maquinas. O Docker de dentro guarda as imagens no disco da máquina (/var/lib/docker,
# um volume): no armazenamento do containerd, elas ficariam no sistema de arquivos do contêiner, overlay sobre overlay,
# que não monta. Derrubar a máquina é parar o contêiner; partir a rede é tirá-lo da rede.
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends systemd systemd-sysv dbus docker.io docker-compose-v2 python3.12 python3.12-venv \
      curl ca-certificates openssl iproute2 iptables sqlite3 procps less \
 && rm -rf /var/lib/apt/lists/* \
 && systemctl enable docker \
 && mkdir -p /etc/docker && echo '{"features": {"containerd-snapshotter": false}}' >/etc/docker/daemon.json \
 && rm -f /etc/systemd/system/multi-user.target.wants/getty* /lib/systemd/system/sysinit.target.wants/systemd-firstboot.service
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
