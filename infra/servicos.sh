#!/usr/bin/env bash
# Instala o código em /opt/panthera-den/app, separa os segredos por serviço e liga tudo no systemd.
# Cada serviço lê só as chaves de que precisa, e roda como um usuário sem login.
set -euo pipefail
umask 022

RAIZ="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
DESTINO="/opt/panthera-den"
APP="$DESTINO/app"
PY="$DESTINO/venv/bin/python"

# Um usuário por papel: a API (que fala com a rede) não lê os segredos dos trabalhadores, que trocam senhas no cofre.
for usuario in den-api den-trabalhador; do
  id "$usuario" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "$usuario"
done

mkdir -p "$APP"
rm -rf "$APP/api" "$APP/trabalhador"
cp -r "$RAIZ/api" "$RAIZ/trabalhador" "$APP/"
chown -R root:root "$APP"
chmod -R u=rwX,go=rX "$APP"
chmod 711 "$DESTINO"

[ -x "$PY" ] || python3.12 -m venv "$DESTINO/venv"
"$PY" -m pip install -q --upgrade pip
"$PY" -m pip install -q -r "$APP/api/requirements.txt" -r "$APP/trabalhador/requirements.txt"
chmod -R u=rwX,go=rX "$DESTINO/venv"

# Segredos por serviço: a API não tem a senha do trabalhador, e o trabalhador não tem a do login.
mkdir -p "$DESTINO/segredos"
chown root:root "$DESTINO/segredos"
chmod 711 "$DESTINO/segredos"
separar() {
  local destino="$1"; shift
  local padrao
  padrao="^($(IFS='|'; echo "$*"))="
  grep -E "$padrao" "$DESTINO/.env" >"$destino.novo"
  chgrp "den-$(basename "$destino" .env)" "$destino.novo"
  chmod 640 "$destino.novo"
  mv "$destino.novo" "$destino"
}
separar "$DESTINO/segredos/api.env" DEN_API_SENHA DEN_SESSAO_OCIOSA_MINUTOS DEN_BANCO_ENDERECO DEN_BANCO_OPCOES DEN_CLUSTER DEN_MAQUINAS DEN_TESTEMUNHAS DEN_MAQUINA DEN_CONEXOES DEN_ENDERECO_PUBLICO DEN_EMISSOR DEN_PROVEDOR_INTERNO \
  DEN_CLIENTE_ID DEN_CLIENTE_SEGREDO DEN_CHAVE_DE_ENTRADA DEN_FGA_ENDERECO DEN_FGA_LOJA DEN_FGA_MODELO DEN_FGA_CHAVE DEN_PROVEDOR_ADMIN DEN_PROVEDOR_SEGREDO DEN_BASTION_ENDERECO DEN_BASTION_CHAVE DEN_COFRE_ENDERECO DEN_COFRE_API_PAPEL DEN_COFRE_API_SEGREDO DEN_COFRE_RETIRADA_PAPEL DEN_COFRE_RETIRADA_SEGREDO DEN_COFRE_SEGREDOS_PAPEL DEN_COFRE_SEGREDOS_SEGREDO DEN_CHAVE_DE_MAQUINAS DEN_COFRE_INTEGRACOES_PAPEL DEN_COFRE_INTEGRACOES_SEGREDO DEN_DESTINOS_INTERNOS DEN_APLICACOES_PUBLICO
separar "$DESTINO/segredos/trabalhador.env" DEN_TRABALHADOR_SENHA DEN_BANCO_ENDERECO DEN_BANCO_OPCOES DEN_FGA_ENDERECO DEN_FGA_LOJA DEN_FGA_MODELO DEN_FGA_CHAVE DEN_PROVEDOR_ADMIN DEN_PROVEDOR_SEGREDO DEN_BASTION_ENDERECO DEN_BASTION_CHAVE DEN_COFRE_ENDERECO DEN_COFRE_ROTACAO_PAPEL DEN_COFRE_ROTACAO_SEGREDO \
  DEN_COFRE_DESCOBERTA_PAPEL DEN_COFRE_DESCOBERTA_SEGREDO DEN_COFRE_INTEGRACOES_PAPEL DEN_COFRE_INTEGRACOES_SEGREDO DEN_DESTINOS_INTERNOS DEN_APLICACOES_PUBLICO

unidade() {
  local nome="$1" segredos="$2" pasta="$3" comando="$4" extra="${5:-}"
  cat >"/etc/systemd/system/den-$nome.service" <<UNIDADE
[Unit]
Description=Panthera Den: $nome
After=network-online.target docker.service
Wants=network-online.target

[Service]
User=den-$segredos
Group=den-$segredos
Environment=DEN_ENV=$DESTINO/segredos/$segredos.env
Environment=PYTHONPATH=$APP/$pasta
Environment=PYTHONDONTWRITEBYTECODE=1
WorkingDirectory=$APP/$pasta
ExecStart=$comando
$extra
Restart=always
RestartSec=2
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
ProtectProc=invisible
ProcSubset=pid
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
CapabilityBoundingSet=
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
UNIDADE
}

# Cada parte do Den roda em DEN_COPIAS cópias (padrão 2): se uma cai ou trava, a outra segue. A API não guarda estado,
# e cada cópia escuta numa porta, a partir da 8700; a borda divide os pedidos entre elas e tira da roda a que não
# responde à saúde. Os trabalhadores travam no banco o que cada um pega (SKIP LOCKED), então duas cópias não fazem a
# mesma coisa duas vezes. Em mais de uma máquina, cada uma roda as suas cópias, e a borda conhece todas (DEN_API_ENDERECOS).
COPIAS="$(grep -m1 '^DEN_COPIAS=' "$DESTINO/.env" | cut -d= -f2- || true)"; COPIAS="${COPIAS:-2}"
PROCESSOS="${DEN_PROCESSOS_DA_API:-$(( ($(nproc) + COPIAS - 1) / COPIAS ))}"
TRABALHADORES="propagador expirador arquivador rotacionador descobridor analista integrador"
SERVICOS=""
for n in $(seq 1 "$COPIAS"); do
  sufixo=""; [ "$n" -gt 1 ] && sufixo="-$n"
  # Parar uma cópia da API é drenar antes: a saúde dela passa a dizer não, a borda a tira da roda (olha a cada 3 s), e
  # só então o processo recebe o sinal para terminar o que estava fazendo. Ninguém fica com o pedido pendurado.
  unidade "api$sufixo" api api "$PY -m uvicorn den_api.app:app --host 127.0.0.1 --port $((8699 + n)) --workers $PROCESSOS --proxy-headers --forwarded-allow-ips 127.0.0.1 --no-server-header --timeout-graceful-shutdown 20" \
    "RuntimeDirectory=den-api$sufixo
Environment=DEN_DRENO=/run/den-api$sufixo/drenar
ExecStop=/bin/sh -c 'touch /run/den-api$sufixo/drenar; sleep 8'
TimeoutStopSec=40"
  SERVICOS="$SERVICOS api$sufixo"
  for t in $TRABALHADORES; do
    unidade "$t$sufixo" trabalhador trabalhador "$PY -u -m den_trabalhador.$t"
    SERVICOS="$SERVICOS $t$sufixo"
  done
done

systemctl daemon-reload
# Uma cópia por vez: a API só passa para a próxima cópia quando esta responde de novo e a borda já a viu (3 s).
for servico in $SERVICOS; do
  systemctl enable --now "den-$servico" >/dev/null
  systemctl restart "den-$servico"
  case "$servico" in
    api*)
      porta=8700; [ "$servico" != api ] && porta=$((8699 + ${servico#api-}))
      for _ in $(seq 1 60); do curl -sf "http://127.0.0.1:$porta/api/saude" >/dev/null && break; sleep 1; done
      sleep 4 ;;
  esac
done
# Cópias que sobraram de quando DEN_COPIAS era maior saem.
for unidade_velha in /etc/systemd/system/den-*-[0-9]*.service; do
  [ -e "$unidade_velha" ] || continue
  nome="$(basename "$unidade_velha" .service)"; nome="${nome#den-}"
  case " $SERVICOS " in *" $nome "*) ;; *) systemctl disable --now "den-$nome" >/dev/null 2>&1 || true; rm -f "$unidade_velha" ;; esac
done
systemctl daemon-reload

# Cópia de segurança: todo dia, como root (ela lê o banco, o cofre e o bastion pelo Docker). Só liga depois de a
# chave existir (infra/copia.py chave); a hora vem de DEN_COPIA_HORARIO, no formato do systemd.
mkdir -p "$APP/infra"
cp "$RAIZ/infra/copia.py" "$RAIZ/infra/trocar_banco.sh" "$RAIZ/infra/vigia_do_banco.sh" "$APP/infra/"
chmod 700 "$APP/infra/copia.py" "$APP/infra/trocar_banco.sh" "$APP/infra/vigia_do_banco.sh"

# Vigia do banco: troca para a reserva se o primário cair e não voltar (DEN_TROCA_AUTOMATICA=nao desliga). Roda como
# root, porque a troca mexe nos contêineres e nos outros serviços.
cat >/etc/systemd/system/den-vigia-do-banco.service <<UNIDADE
[Unit]
Description=Panthera Den: vigia do banco
After=docker.service

[Service]
ExecStart=/usr/bin/bash $APP/infra/vigia_do_banco.sh
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIDADE
systemctl daemon-reload
# Em várias máquinas, quem troca o primário é o Patroni (infra/cluster/subir.sh): este vigia é só da máquina única.
if grep -q '^DEN_CLUSTER=sim' "$DESTINO/.env"; then
  systemctl disable --now den-vigia-do-banco >/dev/null 2>&1 || true
else
  systemctl enable --now den-vigia-do-banco >/dev/null
  systemctl restart den-vigia-do-banco
fi
HORARIO="$(grep -m1 '^DEN_COPIA_HORARIO=' "$DESTINO/.env" | cut -d= -f2- || true)"
cat >/etc/systemd/system/den-copia.service <<UNIDADE
[Unit]
Description=Panthera Den: cópia de segurança
After=docker.service

[Service]
Type=oneshot
Environment=PYTHONDONTWRITEBYTECODE=1
ExecStart=$PY $APP/infra/copia.py fazer
UNIDADE
cat >/etc/systemd/system/den-copia.timer <<UNIDADE
[Unit]
Description=Panthera Den: cópia de segurança diária

[Timer]
OnCalendar=${HORARIO:-*-*-* 03:30:00}
RandomizedDelaySec=10min
Persistent=true

[Install]
WantedBy=timers.target
UNIDADE
systemctl daemon-reload
if grep -q '^DEN_COPIA_CHAVE_PUBLICA=' "$DESTINO/.env"; then
  systemctl enable --now den-copia.timer >/dev/null
else
  echo "Cópia de segurança desligada: gere a chave com $PY $RAIZ/infra/copia.py chave e rode este script de novo." >&2
fi
