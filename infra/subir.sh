#!/usr/bin/env bash
# Instala ou atualiza uma célula do Den. Roda em Linux com Docker, systemd e Python 3.12. Na primeira vez gera os segredos em .env.
#
#   sudo bash infra/subir.sh --email pessoa@exemplo.test [--nome "Nome da pessoa"] [--dominio den.exemplo.test] [--organizacao "Minha empresa"] [--apelido minha-empresa]
#
# Sem domínio, usa localhost com certificado próprio.
set -euo pipefail

DOMINIO=localhost; EMAIL=""; NOME="Administração"; ORGANIZACAO="Minha organização"; APELIDO="principal"
while [ $# -gt 0 ]; do
  case "$1" in
    --dominio) DOMINIO="$2"; shift 2 ;;
    --email) EMAIL="$2"; shift 2 ;;
    --nome) NOME="$2"; shift 2 ;;
    --organizacao) ORGANIZACAO="$2"; shift 2 ;;
    --apelido) APELIDO="$2"; shift 2 ;;
    *) echo "Opção desconhecida: $1" >&2; exit 2 ;;
  esac
done
case "$DOMINIO" in *[!A-Za-z0-9.:-]*) echo "Domínio inválido." >&2; exit 2 ;; esac
case "$APELIDO" in *[!a-z0-9-]*|"") echo "Apelido inválido: use letras minúsculas, números e hífen." >&2; exit 2 ;; esac

BASE="$(cd "$(dirname "$0")" && pwd)"
RAIZ="$(dirname "$BASE")"
DESTINO="/opt/panthera-den"
PUBLICO="https://$DOMINIO"

gerar() { head -c 1024 /dev/urandom | tr -dc 'A-Za-z0-9' | cut -c1-"$1"; }
valor() { grep -m1 "^$1=" "$DESTINO/.env" | cut -d= -f2-; }
definir() {
  if grep -q "^$1=" "$DESTINO/.env"; then sed -i "s|^$1=.*|$1=$2|" "$DESTINO/.env"; else echo "$1=$2" >>"$DESTINO/.env"; fi
}

for comando in docker python3.12 systemctl curl; do
  command -v "$comando" >/dev/null || { echo "Falta $comando nesta máquina." >&2; exit 1; }
done

mkdir -p "$DESTINO"
chmod 700 "$DESTINO"
cp -r "$BASE/docker-compose.yml" "$BASE/banco" "$DESTINO/"

# Acrescenta só as chaves que faltam, para instalações existentes manterem as senhas.
touch "$DESTINO/.env"
chmod 600 "$DESTINO/.env"
while IFS='=' read -r chave conteudo; do
  case "$chave" in ''|\#*) continue ;; esac
  grep -q "^$chave=" "$DESTINO/.env" && continue
  [ "$conteudo" = "TROCAR" ] && conteudo="$(gerar 40)"
  echo "$chave=$conteudo" >>"$DESTINO/.env"
done <"$BASE/.env.exemplo"
grep -q "^DEN_CHAVE_DE_ENTRADA=" "$DESTINO/.env" || echo "DEN_CHAVE_DE_ENTRADA=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')" >>"$DESTINO/.env"
# Assina os tokens curtos que o Den entrega às máquinas e aos pipelines de CI/CD.
grep -q "^DEN_CHAVE_DE_MAQUINAS=" "$DESTINO/.env" || echo "DEN_CHAVE_DE_MAQUINAS=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')" >>"$DESTINO/.env"
definir DEN_ENDERECO_PUBLICO "$PUBLICO"
definir DEN_EMISSOR "$PUBLICO/identidade/realms/den"
definir DEN_PROVEDOR_INTERNO "http://127.0.0.1:8180/identidade/realms/den"
# O bastion fica atrás da mesma borda da console: para quem usa, é tudo o Den.
definir DEN_BASTION_PUBLICO "$PUBLICO"

# Domínio de verdade tira certificado público; endereço local usa a autoridade própria da borda.
case "${DOMINIO%%:*}" in
  localhost|*.local|*.test|*.internal|[0-9]*.[0-9]*.[0-9]*.[0-9]*) TLS="tls internal" ;;
  *) TLS="" ;;
esac
# Com porta própria (outra instalação na mesma máquina já usa a 443), a borda não abre a 80 para redirecionar.
REDIRECIONAR=""
case "$DOMINIO" in *:*) REDIRECIONAR="auto_https disable_redirects" ;; esac
cat >"$DESTINO/Caddyfile" <<CADDY
{
  # A administração da borda fica numa porta só dela, para não disputar com outra borda na mesma máquina.
  admin 127.0.0.1:2039
  $REDIRECIONAR
}

$DOMINIO {
  $TLS
  header {
    Strict-Transport-Security "max-age=31536000"
    -Server
  }
  # Do provedor de identidade, só o que o navegador precisa. O console de administração e o reino master
  # ficam fora da borda: só se chega a eles pela própria máquina. Em route, a ordem é a escrita.
  route {
    # Do bastion, só a API que o navegador usa (login e aprovação do SSH). As telas dele, inclusive a de
    # administração, não existem para fora: qualquer endereço delas cai na tela Meus servidores do Den,
    # levando junto o que vem depois do # (o pedido de aprovação).
    @bastion_api path /@warpgate/api/*
    reverse_proxy @bastion_api https://127.0.0.1:8889 {
      transport http {
        tls_insecure_skip_verify
      }
    }
    @bastion_tela path /@warpgate /@warpgate/*
    redir @bastion_tela /servidores 302
    @administracao path /identidade/admin* /identidade/realms/master*
    respond @administracao 404
    @provedor path /identidade/realms/* /identidade/resources/*
    reverse_proxy @provedor 127.0.0.1:8180
    @resto_do_provedor path /identidade/*
    respond @resto_do_provedor 404
    reverse_proxy 127.0.0.1:8700
  }
}
CADDY

# O reino do provedor nasce na primeira subida, com a pessoa administradora e uma senha temporária.
if [ ! -f "$DESTINO/keycloak/den.json" ]; then
  [ -n "$EMAIL" ] || { echo "Na primeira instalação, informe --email da pessoa administradora." >&2; exit 2; }
  SENHA_INICIAL="$(gerar 20)"
  PRIMEIRO="${NOME%% *}"; SOBRENOME="${NOME#* }"; [ "$SOBRENOME" = "$NOME" ] && SOBRENOME="Den"
  mkdir -p "$DESTINO/keycloak"
  # Os valores vão pelo ambiente, nunca colados no código: nome com aspas não quebra nada.
  SEGREDO="$(valor DEN_CLIENTE_SEGREDO)" PUBLICO="$PUBLICO" EMAIL="$EMAIL" PRIMEIRO="$PRIMEIRO" SOBRENOME="$SOBRENOME" SENHA="$SENHA_INICIAL" \
    python3.12 - "$BASE/keycloak/den.modelo.json" "$DESTINO/keycloak/den.json" <<'PY'
import json, os, sys
texto = open(sys.argv[1], encoding="utf-8").read()
for marca, chave in (("__SEGREDO__", "SEGREDO"), ("__PUBLICO__", "PUBLICO"), ("__EMAIL__", "EMAIL"),
                     ("__PRIMEIRO_NOME__", "PRIMEIRO"), ("__SOBRENOME__", "SOBRENOME"), ("__SENHA__", "SENHA")):
    texto = texto.replace(marca, json.dumps(os.environ[chave])[1:-1])
json.loads(texto)
open(sys.argv[2], "w", encoding="utf-8").write(texto)
PY
  # O provedor roda como o usuário 1000 do contêiner.
  chown -R 1000:0 "$DESTINO/keycloak"
  chmod 700 "$DESTINO/keycloak"
  chmod 600 "$DESTINO/keycloak/den.json"
  # Só este arquivo nasce fechado: a máscara não pode vazar para o resto da instalação.
  (umask 077; cat >"$DESTINO/primeiro-acesso.txt" <<TXT
Endereço: $PUBLICO
E-mail:   $EMAIL
Senha temporária: $SENHA_INICIAL

Na primeira entrada o provedor pede uma senha nova e o autenticador. Apague este arquivo depois.
TXT
  )
  echo "Primeiro acesso em $DESTINO/primeiro-acesso.txt"
fi

# O tema das telas do provedor vem sempre do código, e o provedor só o relê ao reiniciar.
mkdir -p "$DESTINO/keycloak"
rm -rf "$DESTINO/keycloak/temas"
cp -r "$BASE/keycloak/temas" "$DESTINO/keycloak/temas"
chown -R 1000:0 "$DESTINO/keycloak"
RESUMO_DO_TEMA="$(find "$BASE/keycloak/temas" -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum | cut -c1-64)"

bash "$BASE/bastion.sh" "$DESTINO" antes

# Cofre: configuração e chave de abertura. A chave nasce uma vez e nunca é trocada por este script.
mkdir -p "$DESTINO/cofre/chave"
cp "$BASE/cofre/den.hcl" "$DESTINO/cofre/den.hcl"
[ -f "$DESTINO/cofre/chave/abertura" ] || head -c 32 /dev/urandom >"$DESTINO/cofre/chave/abertura"
chown -R 100:1000 "$DESTINO/cofre"
chmod 700 "$DESTINO/cofre/chave"
chmod 400 "$DESTINO/cofre/chave/abertura"

cd "$DESTINO"
compose() { docker compose --env-file .env -p panthera-den "$@"; }
# Contêiner novo que não alcança o banco é sinal de regras de rede apagadas por outro Docker na mesma máquina
# (como várias distros WSL dividindo a rede). Reiniciar o Docker desta instalação as recoloca.
rede_ok() { docker run --rm --network panthera-den_den "postgres:18" pg_isready -q -h banco -t 5; }
for tentativa in 1 2 3; do
  compose up -d banco && break
  sleep 5
done
for tentativa in 1 2; do
  rede_ok && break
  echo "A rede dos contêineres não responde: reiniciando o Docker desta instalação." >&2
  systemctl restart docker; sleep 10; compose up -d banco
done
# O esquema do motor só muda com a versão dele.
if [ "$(valor DEN_FGA_ESQUEMA_VERSAO)" != "$(valor OPENFGA_VERSAO)" ]; then
  until docker exec den-banco pg_isready -q -U den_admin; do sleep 2; done
  compose run --rm autorizacao-esquema >/dev/null
  definir DEN_FGA_ESQUEMA_VERSAO "$(valor OPENFGA_VERSAO)"
fi
compose up -d
# A borda só lê o Caddyfile ao subir: se ele mudou (outro domínio, uma restauração), ela reinicia, ou segue com o antigo.
RESUMO_DA_BORDA="$(sha256sum "$DESTINO/Caddyfile" | cut -c1-64)"
if [ "$(valor DEN_BORDA_RESUMO)" != "$RESUMO_DA_BORDA" ]; then
  docker restart den-borda >/dev/null
  definir DEN_BORDA_RESUMO "$RESUMO_DA_BORDA"
fi
if [ "$(valor DEN_TEMA_RESUMO)" != "$RESUMO_DO_TEMA" ]; then
  # A cópia compactada dos arquivos do tema sobrevive ao reinício e seria servida no lugar da nova.
  docker exec den-identidade rm -rf /opt/keycloak/data/tmp/kc-gzip-cache 2>/dev/null || true
  docker restart den-identidade >/dev/null
  definir DEN_TEMA_RESUMO "$RESUMO_DO_TEMA"
fi
esperar() {
  for _ in $(seq 1 180); do
    [ "$(docker inspect -f '{{.State.Health.Status}}' "$1" 2>/dev/null)" = "healthy" ] && return 0
    sleep 2
  done
  echo "$1 não ficou de pé. Veja: docker logs $1" >&2; exit 1
}
esperar den-banco
esperar den-autorizacao
esperar den-identidade

bash "$BASE/migrar.sh" "$DESTINO/.env"

bash "$BASE/bastion.sh" "$DESTINO" depois
python3.12 "$BASE/configurar_provedor.py" "$DESTINO/.env"
python3.12 "$BASE/configurar_cofre.py" "$DESTINO"

# Loja e modelo do motor de autorização. O modelo é imutável lá: só grava outro se o arquivo mudou.
FGA="$(valor DEN_FGA_ENDERECO)"; CHAVE_FGA="$(valor DEN_FGA_CHAVE)"
fga() { curl -fsS -H "Authorization: Bearer $CHAVE_FGA" -H "Content-Type: application/json" "$@"; }
if [ -z "$(valor DEN_FGA_LOJA)" ]; then
  definir DEN_FGA_LOJA "$(fga -X POST "$FGA/stores" -d '{"name":"den-c1"}' | python3.12 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
fi
RESUMO_DO_MODELO="$(sha256sum "$BASE/openfga/modelo.json" | cut -c1-64)"
if [ "$(valor DEN_FGA_MODELO_RESUMO)" != "$RESUMO_DO_MODELO" ]; then
  definir DEN_FGA_MODELO "$(fga -X POST "$FGA/stores/$(valor DEN_FGA_LOJA)/authorization-models" -d @"$BASE/openfga/modelo.json" \
    | python3.12 -c 'import json,sys; print(json.load(sys.stdin)["authorization_model_id"])')"
  definir DEN_FGA_MODELO_RESUMO "$RESUMO_DO_MODELO"
fi

# A primeira organização é a da instalação: quem administra a plataforma mora nela.
docker exec -i den-banco psql -q -U den_admin -d den -v ON_ERROR_STOP=1 \
  -v apelido="$APELIDO" -v nome="$ORGANIZACAO" -v email="$EMAIL" -v pessoa="$NOME" <<'SQL'
SELECT NOT EXISTS (SELECT 1 FROM organizacoes) AND :'email' <> '' AS vazia \gset
\if :vazia
WITH o AS (INSERT INTO organizacoes (apelido, nome) VALUES (:'apelido', :'nome') RETURNING id),
     p AS (INSERT INTO identidades (organizacao_id, tipo, nome, email, perfil, plataforma)
           SELECT id, 'pessoa', :'pessoa', :'email', 'administrador', true FROM o RETURNING id, organizacao_id)
INSERT INTO auditoria (organizacao_id, ator, acao, alvo_tipo, alvo_id)
SELECT organizacao_id, 'Den: instalação', 'instalacao.criada', 'identidade', id::text FROM p;
\endif
SQL

bash "$BASE/servicos.sh" "$RAIZ"
echo "Panthera Den no ar em $PUBLICO"
