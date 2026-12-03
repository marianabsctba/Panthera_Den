#!/usr/bin/env bash
# Instala o código em /opt/panthera-den/app, separa os segredos por serviço e liga tudo no systemd.
# Cada serviço lê só as chaves de que precisa, e roda como um usuário sem login.
set -euo pipefail
umask 022

RAIZ="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
DESTINO="/opt/panthera-den"
APP="$DESTINO/app"
PY="$DESTINO/venv/bin/python"

id den-svc >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin den-svc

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
chmod 750 "$DESTINO/segredos"
chgrp den-svc "$DESTINO/segredos"
separar() {
  local destino="$1"; shift
  local padrao
  padrao="^($(IFS='|'; echo "$*"))="
  grep -E "$padrao" "$DESTINO/.env" >"$destino.novo"
  chgrp den-svc "$destino.novo"
  chmod 640 "$destino.novo"
  mv "$destino.novo" "$destino"
}
separar "$DESTINO/segredos/api.env" DEN_API_SENHA DEN_BANCO_ENDERECO DEN_CONEXOES DEN_ENDERECO_PUBLICO DEN_EMISSOR DEN_PROVEDOR_INTERNO \
  DEN_CLIENTE_ID DEN_CLIENTE_SEGREDO DEN_CHAVE_DE_ENTRADA DEN_FGA_ENDERECO DEN_FGA_LOJA DEN_FGA_MODELO DEN_FGA_CHAVE   DEN_PROVEDOR_ADMIN DEN_PROVEDOR_SEGREDO DEN_BASTION_ENDERECO DEN_BASTION_CHAVE DEN_COFRE_ENDERECO DEN_COFRE_API_PAPEL DEN_COFRE_API_SEGREDO DEN_COFRE_RETIRADA_PAPEL DEN_COFRE_RETIRADA_SEGREDO DEN_COFRE_SEGREDOS_PAPEL DEN_COFRE_SEGREDOS_SEGREDO DEN_CHAVE_DE_MAQUINAS DEN_COFRE_INTEGRACOES_PAPEL DEN_COFRE_INTEGRACOES_SEGREDO
separar "$DESTINO/segredos/trabalhador.env" DEN_TRABALHADOR_SENHA DEN_BANCO_ENDERECO DEN_FGA_ENDERECO DEN_FGA_LOJA DEN_FGA_MODELO DEN_FGA_CHAVE   DEN_PROVEDOR_ADMIN DEN_PROVEDOR_SEGREDO DEN_BASTION_ENDERECO DEN_BASTION_CHAVE DEN_COFRE_ENDERECO DEN_COFRE_ROTACAO_PAPEL DEN_COFRE_ROTACAO_SEGREDO \n  DEN_COFRE_DESCOBERTA_PAPEL DEN_COFRE_DESCOBERTA_SEGREDO DEN_COFRE_INTEGRACOES_PAPEL DEN_COFRE_INTEGRACOES_SEGREDO

unidade() {
  local nome="$1" segredos="$2" pasta="$3" comando="$4"
  cat >"/etc/systemd/system/den-$nome.service" <<UNIDADE
[Unit]
Description=Panthera Den: $nome
After=network-online.target docker.service
Wants=network-online.target

[Service]
User=den-svc
Group=den-svc
Environment=DEN_ENV=$DESTINO/segredos/$segredos.env
Environment=PYTHONPATH=$APP/$pasta
Environment=PYTHONDONTWRITEBYTECODE=1
WorkingDirectory=$APP/$pasta
ExecStart=$comando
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
CapabilityBoundingSet=
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
UNIDADE
}

# Um processo da API por núcleo. Para mais vazão, mais máquinas atrás da borda: a API não guarda estado.
PROCESSOS="${DEN_PROCESSOS_DA_API:-$(nproc)}"
unidade api api api "$PY -m uvicorn den_api.app:app --host 127.0.0.1 --port 8700 --workers $PROCESSOS --proxy-headers --forwarded-allow-ips 127.0.0.1 --no-server-header"
unidade propagador trabalhador trabalhador "$PY -u -m den_trabalhador.propagador"
unidade expirador trabalhador trabalhador "$PY -u -m den_trabalhador.expirador"
unidade arquivador trabalhador trabalhador "$PY -u -m den_trabalhador.arquivador"
unidade rotacionador trabalhador trabalhador "$PY -u -m den_trabalhador.rotacionador"
unidade descobridor trabalhador trabalhador "$PY -u -m den_trabalhador.descobridor"
unidade analista trabalhador trabalhador "$PY -u -m den_trabalhador.analista"
unidade integrador trabalhador trabalhador "$PY -u -m den_trabalhador.integrador"

systemctl daemon-reload
for servico in api propagador expirador arquivador rotacionador descobridor analista integrador; do
  systemctl enable --now "den-$servico" >/dev/null
  systemctl restart "den-$servico"
done
