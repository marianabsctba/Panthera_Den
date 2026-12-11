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
# Só o root lista a pasta; os serviços (den-api, den-trabalhador) atravessam até o que é deles. O servicos.sh repete isto no fim.
chmod 711 "$DESTINO"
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

# Com DEN_FIPS=sim, a borda (a única porta para fora) roda o módulo FIPS 140-3 do Go: TLS 1.2 e 1.3 só com AES-GCM,
# curvas P-256/P-384 e certificados RSA/ECDSA aprovados. Ver docs/conformidade/criptografia.md.
if [ "$(valor DEN_FIPS || true)" = "sim" ]; then definir DEN_BORDA_GODEBUG "fips140=on"; else definir DEN_BORDA_GODEBUG ""; fi

# Domínio de verdade tira certificado público; endereço local usa a autoridade própria da borda.
case "${DOMINIO%%:*}" in
  localhost|*.local|*.test|*.internal|[0-9]*.[0-9]*.[0-9]*.[0-9]*) TLS="tls internal" ;;
  *) TLS="" ;;
esac
# Com porta própria (outra instalação na mesma máquina já usa a 443), a borda não abre a 80 para redirecionar.
REDIRECIONAR=""
case "$DOMINIO" in *:*) REDIRECIONAR="auto_https disable_redirects" ;; esac
# A API roda em DEN_COPIAS cópias (infra/servicos.sh), a partir da porta 8700; em mais de uma máquina, DEN_API_ENDERECOS
# lista todas. A borda divide os pedidos e tira da roda a cópia que não responde à saúde.
COPIAS="$(valor DEN_COPIAS || true)"; COPIAS="${COPIAS:-2}"
API_ENDERECOS="$(valor DEN_API_ENDERECOS || true)"
[ -n "$API_ENDERECOS" ] || API_ENDERECOS="$(for n in $(seq 1 "$COPIAS"); do printf '127.0.0.1:%s ' $((8699 + n)); done)"
# As aplicações web atrás do bastion têm uma porta só delas (DEN_APLICACOES_PORTA), no mesmo nome da console.
PORTA_DAS_APLICACOES="$(valor DEN_APLICACOES_PORTA || true)"; PORTA_DAS_APLICACOES="${PORTA_DAS_APLICACOES:-8444}"
definir DEN_APLICACOES_PUBLICO "https://${DOMINIO%%:*}:$PORTA_DAS_APLICACOES"
cat >"$DESTINO/Caddyfile" <<CADDY
{
  # Sem a API de administração da borda: ela não tem senha, e qualquer conta da máquina (ou um pedido forjado de dentro)
  # reescreveria a borda. O Den muda a borda pelo Caddyfile e reinicia.
  admin off
  $REDIRECIONAR
  # O nome no cabeçalho Host tem de ser o mesmo que o navegador pediu no TLS: outro nome não é atendido.
  servers {
    strict_sni_host on
  }
}

$DOMINIO {
  $TLS
  header {
    Strict-Transport-Security "max-age=31536000"
    -Server
  }
  # Do provedor de identidade, só o que o navegador precisa. O console de administração e o reino master
  # ficam fora da borda: só se chega a eles pela própria máquina. Em route, a ordem é a escrita.
  # Nenhum pedido do Den passa de 2 MB: corpo maior é recusado aqui, antes de chegar à API.
  request_body {
    max_size 2MB
  }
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
    reverse_proxy $API_ENDERECOS {
      lb_policy round_robin
      # Cópia que caiu no meio: o pedido tenta a próxima, até 10 segundos.
      lb_try_duration 10s
      lb_try_interval 250ms
      health_uri /api/saude
      health_interval 3s
      health_timeout 2s
      fail_duration 30s
    }
  }
}

# Aplicações web atrás do bastion. Esta porta é toda do bastion: ele mostra a aplicação escolhida (?warpgate-target=)
# com o login dela preenchido pelo cofre, e só para quem tem o acesso valendo. A sessão do bastion é a mesma da porta da
# console (o cookie vale para o nome, não para a porta). As telas dele não existem aqui: caem em Meus servidores do Den.
${DOMINIO%%:*}:$PORTA_DAS_APLICACOES {
  $TLS
  header {
    Strict-Transport-Security "max-age=31536000"
    -Server
  }
  route {
    @bastion_tela {
      path /@warpgate /@warpgate/*
      not path /@warpgate/api/*
    }
    redir @bastion_tela https://$DOMINIO/servidores 302
    reverse_proxy https://127.0.0.1:8889 {
      transport http {
        tls_insecure_skip_verify
      }
    }
  }
}

# Por dentro, só na própria máquina: os três nós do cofre atrás de um endereço só, que leva sempre ao nó ativo. Os outros
# respondem leituras com a cópia deles, que pode estar um instante atrás (uma senha recém-trocada, recém-apagada): a
# saúde só diz sim no ativo (200; o seguidor responde 429), e quando o líder muda, a borda acha o novo em segundos.
http://127.0.0.1:8291 {
  bind 127.0.0.1
  reverse_proxy 127.0.0.1:8210 127.0.0.1:8212 127.0.0.1:8214 {
    lb_try_duration 10s
    lb_try_interval 250ms
    health_uri /v1/sys/health
    health_interval 3s
    fail_duration 30s
  }
}

# Por dentro, só na própria máquina: o motor de autorização em duas cópias, atrás de um endereço só.
http://127.0.0.1:8290 {
  bind 127.0.0.1
  reverse_proxy 127.0.0.1:8280 127.0.0.1:8282 {
    lb_try_duration 5s
    health_uri /healthz
    health_interval 3s
    fail_duration 30s
  }
}
CADDY
# O agente do EPM em máquinas que não enxergam o nome da console (um laboratório, uma rede só de estações) chega por
# outro nome (DEN_AGENTES_NOME, na mesma porta). Por ele, só o caminho do agente: a console e o resto do Den não existem.
AGENTES="$(valor DEN_AGENTES_NOME || true)"
if [ -n "$AGENTES" ]; then
  case "${AGENTES%%:*}" in
    localhost|*.local|*.test|*.internal|[0-9]*.[0-9]*.[0-9]*.[0-9]*) TLS_AGENTES="tls internal" ;;
    *) TLS_AGENTES="" ;;
  esac
  PORTA_DA_BORDA=443; case "$DOMINIO" in *:*) PORTA_DA_BORDA="${DOMINIO##*:}" ;; esac
  cat >>"$DESTINO/Caddyfile" <<CADDY

${AGENTES%%:*}:$PORTA_DA_BORDA {
  $TLS_AGENTES
  request_body {
    max_size 2MB
  }
  route {
    @agente path /api/v1/epm/*
    reverse_proxy @agente $API_ENDERECOS {
      lb_policy round_robin
      lb_try_duration 10s
      health_uri /api/saude
      health_interval 3s
    }
    respond 404
  }
}
CADDY
fi

# O reino do provedor nasce na primeira subida, com a pessoa administradora e uma senha temporária.
if [ ! -f "$DESTINO/keycloak/den.json" ]; then
  [ -n "$EMAIL" ] || { echo "Na primeira instalação, informe --email da pessoa administradora." >&2; exit 2; }
  SENHA_INICIAL="$(gerar 20)Aa1"  # letra maiúscula, minúscula e número: a política do provedor pede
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
# A pasta do tema é montada no contêiner: ela fica (só o conteúdo é trocado). Apagar e recriar a pasta deixaria o
# contêiner olhando para a antiga, vazia, e a tela de entrada voltaria às cores padrão do provedor.
mkdir -p "$DESTINO/keycloak/temas/den"
find "$DESTINO/keycloak/temas/den" -mindepth 1 -delete
cp -r "$BASE/keycloak/temas/den/." "$DESTINO/keycloak/temas/den/"
chown -R 1000:0 "$DESTINO/keycloak"
RESUMO_DO_TEMA="$(find "$BASE/keycloak/temas" -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum | cut -c1-64)"

bash "$BASE/bastion.sh" "$DESTINO" antes

# Cofre: configuração e chave de abertura. A chave nasce uma vez e nunca é trocada por este script.
mkdir -p "$DESTINO/cofre/chave"
rm -f "$DESTINO/cofre/den.hcl"
# A imagem do cofre: o OpenBao com o plugin de PKCS#11 e o SoftHSM do laboratório (infra/cofre/Dockerfile).
docker build -q --build-arg OPENBAO_VERSAO="$(valor OPENBAO_VERSAO)" -t "den-cofre:$(valor OPENBAO_VERSAO)" "$BASE/cofre" >/dev/null
# Um arquivo de configuração por nó, com o selo de agora; no SoftHSM, o token e a chave nascem aqui na primeira vez.
python3.12 "$BASE/selo_do_cofre.py" configurar
# A chave estática só nasce para o cofre que vai usá-la: com o HSM, a chave mora nele.
if [ ! -f "$DESTINO/cofre/chave/abertura" ] && [ "$(valor DEN_COFRE_SELO_ATUAL || valor DEN_COFRE_SELO || true)" = estatica ]; then
  head -c 32 /dev/urandom >"$DESTINO/cofre/chave/abertura"
fi
chown -R 100:1000 "$DESTINO/cofre"
chmod 700 "$DESTINO/cofre/chave"
[ -f "$DESTINO/cofre/chave/abertura" ] && chmod 400 "$DESTINO/cofre/chave/abertura"
true

cd "$DESTINO"
compose() { docker compose --env-file .env -p panthera-den "$@"; }
# Contêiner novo que não alcança o banco é sinal de regras de rede apagadas por outro Docker na mesma máquina
# (como várias distros WSL dividindo a rede). Reiniciar o Docker desta instalação as recoloca.
rede_ok() { docker run --rm --network panthera-den_den "postgres:18" pg_isready -q -h banco -t 5; }
# O banco tem dois nós (infra/banco/no.sh); qual é o primário fica no .env e muda na troca (infra/trocar_banco.sh).
BANCO="$(valor DEN_BANCO_CONTEINER || true)"; BANCO="${BANCO:-den-banco}"
if [ "$BANCO" = den-banco-2 ]; then SERVICO_DO_PRIMARIO=banco-2; RESERVA=den-banco; else SERVICO_DO_PRIMARIO=banco; RESERVA=den-banco-2; fi
# Cofre que era de um nó só: o endereço de cluster dele era 127.0.0.1, que os outros nós não alcançam. Uma vez, pelo
# caminho de recuperação do próprio Raft (peers.json), ele passa a se anunciar como cofre:8201.
if docker volume inspect panthera-den_den-cofre >/dev/null 2>&1 && [ ! -f "$DESTINO/cofre/cluster" ]; then
  compose stop cofre >/dev/null 2>&1 || true
  docker run --rm --user 0 --entrypoint sh -v panthera-den_den-cofre:/dados "openbao/openbao:$(valor OPENBAO_VERSAO)" -c \
    '[ -d /dados/raft ] && echo "[{\"id\": \"den-cofre-1\", \"address\": \"cofre:8201\", \"non_voter\": false}]" >/dados/raft/peers.json && chown openbao:openbao /dados/raft/peers.json || true'
fi
touch "$DESTINO/cofre/cluster"
for tentativa in 1 2 3; do
  compose up -d "$SERVICO_DO_PRIMARIO" && break
  sleep 5
done
for tentativa in 1 2; do
  rede_ok && break
  echo "A rede dos contêineres não responde: reiniciando o Docker desta instalação." >&2
  systemctl restart docker; sleep 10; compose up -d "$SERVICO_DO_PRIMARIO"
done
# O papel de replicação e a entrada dele no pg_hba, para a reserva copiar o primário (instalações de antes da reserva).
until docker exec "$BANCO" pg_isready -q -U den_admin; do sleep 2; done
docker exec "$BANCO" sh -c 'grep -q den_replicacao "$PGDATA/pg_hba.conf" || echo "host replication den_replicacao all scram-sha-256" >>"$PGDATA/pg_hba.conf"'
# A senha vai pela entrada padrão (no -v do psql, ela apareceria no ps). Ela só tem letras e números.
{ printf "\\set senha '%s'\n" "$(valor DEN_REPLICACAO_SENHA)"; cat <<'SQL'; } | docker exec -i "$BANCO" psql -q -U den_admin -d den -v ON_ERROR_STOP=1 >/dev/null
SELECT NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'den_replicacao') AS falta \gset
\if :falta
CREATE ROLE den_replicacao REPLICATION LOGIN;
\endif
ALTER ROLE den_replicacao PASSWORD :'senha';
SELECT pg_reload_conf();
SQL
# O esquema do motor só muda com a versão dele.
if [ "$(valor DEN_FGA_ESQUEMA_VERSAO)" != "$(valor OPENFGA_VERSAO)" ]; then
  until docker exec "$BANCO" pg_isready -q -U den_admin; do sleep 2; done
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
esperar "$BANCO"
esperar "$RESERVA"
esperar den-cofre
esperar den-cofre-2
esperar den-cofre-3
definir DEN_COFRE_ENDERECO "http://127.0.0.1:8291"
esperar den-autorizacao
esperar den-autorizacao-2
definir DEN_FGA_ENDERECO "http://127.0.0.1:8290"
esperar den-identidade

bash "$BASE/migrar.sh" "$DESTINO/.env"

bash "$BASE/bastion.sh" "$DESTINO" depois
python3.12 "$BASE/configurar_provedor.py" "$DESTINO/.env"
python3.12 "$BASE/configurar_cofre.py" "$DESTINO"
# A instalação quer o cofre no HSM e ele ainda abre pela chave estática: passa, sem parar (infra/selo_do_cofre.py).
if [ "$(valor DEN_COFRE_SELO || true)" = hsm ] && [ "$(valor DEN_COFRE_SELO_ATUAL || true)" = estatica ]; then
  python3.12 "$BASE/selo_do_cofre.py" migrar
fi

# Loja e modelo do motor de autorização. O modelo é imutável lá: só grava outro se o arquivo mudou.
FGA="$(valor DEN_FGA_ENDERECO)"; CHAVE_FGA="$(valor DEN_FGA_CHAVE)"
CABECALHO_FGA="$(mktemp /run/den-cab-XXXXXX)"
printf 'Authorization: Bearer %s\n' "$CHAVE_FGA" >"$CABECALHO_FGA"
trap 'rm -f "$CABECALHO_FGA"' EXIT
fga() { curl -fsS -H @"$CABECALHO_FGA" -H "Content-Type: application/json" "$@"; }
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
docker exec -i "$BANCO" psql -q -U den_admin -d den -v ON_ERROR_STOP=1 \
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
