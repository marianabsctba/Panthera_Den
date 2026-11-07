-- Base do Den. Cada organização isolada por RLS, valendo também para o dono das tabelas.
-- O papel den_admin é superusuário só para migrações; a aplicação nunca o usa.

CREATE ROLE den_api LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
CREATE ROLE den_trabalhador LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;

-- Sem organização definida na transação, devolve NULL e nenhuma linha passa.
CREATE FUNCTION den_organizacao_atual() RETURNS uuid
  LANGUAGE sql STABLE
  AS $$ SELECT NULLIF(current_setting('den.organizacao', true), '')::uuid $$;

-- Só quem administra a instalação cria organizações. Vem da sessão, nunca da requisição.
CREATE FUNCTION den_plataforma() RETURNS boolean
  LANGUAGE sql STABLE
  AS $$ SELECT coalesce(current_setting('den.plataforma', true), '') = '1' $$;

CREATE TABLE organizacoes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  apelido text NOT NULL UNIQUE CHECK (apelido ~ '^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$'),
  nome text NOT NULL CHECK (length(nome) BETWEEN 2 AND 120),
  -- A célula que guarda os dados dela: escalar é acrescentar células (docs/arquitetura.md).
  celula text NOT NULL DEFAULT 'c1' CHECK (celula ~ '^c[0-9]{1,4}$'),
  estado text NOT NULL DEFAULT 'ativa' CHECK (estado IN ('ativa', 'suspensa')),
  criada_em timestamptz NOT NULL DEFAULT now()
);

-- Pessoa, máquina ou agente de IA. Toda identidade que não é pessoa tem uma pessoa responsável,
-- da mesma organização: a chave composta impede apontar para o dono de outra.
CREATE TABLE identidades (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organizacao_id uuid NOT NULL REFERENCES organizacoes (id),
  tipo text NOT NULL CHECK (tipo IN ('pessoa', 'maquina', 'agente')),
  nome text NOT NULL CHECK (length(nome) BETWEEN 1 AND 200),
  email text CHECK (email IS NULL OR length(email) <= 254),
  -- Quem a identidade é lá fora: o sujeito do login, o SPIFFE ID ou o client_id.
  externo_id text CHECK (externo_id IS NULL OR length(externo_id) <= 512),
  dono_id uuid,
  perfil text NOT NULL DEFAULT 'membro' CHECK (perfil IN ('administrador', 'aprovador', 'auditor', 'membro')),
  plataforma boolean NOT NULL DEFAULT false,
  estado text NOT NULL DEFAULT 'ativa' CHECK (estado IN ('ativa', 'suspensa', 'desligada')),
  expira_em timestamptz,
  finalidade text CHECK (finalidade IS NULL OR length(finalidade) <= 500),
  criada_em timestamptz NOT NULL DEFAULT now(),
  atualizada_em timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organizacao_id, id),
  FOREIGN KEY (organizacao_id, dono_id) REFERENCES identidades (organizacao_id, id),
  CHECK (tipo = 'pessoa' OR dono_id IS NOT NULL),
  CHECK (tipo = 'pessoa' OR email IS NULL),
  -- Agente de IA sempre tem finalidade e prazo: não existe agente "para sempre".
  CHECK (tipo <> 'agente' OR (finalidade IS NOT NULL AND expira_em IS NOT NULL)),
  -- Só pessoa entra na console, então só pessoa tem perfil diferente de membro.
  CHECK (tipo = 'pessoa' OR (perfil = 'membro' AND NOT plataforma))
);
CREATE UNIQUE INDEX ON identidades (organizacao_id, tipo, externo_id) WHERE externo_id IS NOT NULL;
CREATE UNIQUE INDEX ON identidades (organizacao_id, lower(email)) WHERE email IS NOT NULL;
CREATE INDEX ON identidades (organizacao_id, tipo, nome, id);
CREATE INDEX ON identidades (organizacao_id, dono_id);
CREATE INDEX ON identidades (lower(email)) WHERE email IS NOT NULL AND tipo = 'pessoa';

CREATE TABLE recursos (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organizacao_id uuid NOT NULL REFERENCES organizacoes (id),
  tipo text NOT NULL CHECK (tipo IN ('aplicacao', 'servidor', 'banco', 'nuvem', 'rede')),
  nome text NOT NULL CHECK (length(nome) BETWEEN 1 AND 200),
  criado_em timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organizacao_id, nome),
  UNIQUE (organizacao_id, id)
);

-- O que se pede: "administrador do banco de vendas", "leitura no ERP".
CREATE TABLE direitos (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organizacao_id uuid NOT NULL,
  recurso_id uuid NOT NULL,
  nome text NOT NULL CHECK (length(nome) BETWEEN 1 AND 120),
  privilegiado boolean NOT NULL DEFAULT false,
  exige_aprovacao boolean NOT NULL DEFAULT true,
  -- NULL é acesso sem prazo, que direito privilegiado nunca tem.
  duracao_maxima interval CHECK (duracao_maxima IS NULL OR duracao_maxima BETWEEN interval '5 minutes' AND interval '400 days'),
  criado_em timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (organizacao_id, recurso_id) REFERENCES recursos (organizacao_id, id),
  UNIQUE (organizacao_id, recurso_id, nome),
  UNIQUE (organizacao_id, id),
  CHECK (NOT privilegiado OR (exige_aprovacao AND duracao_maxima IS NOT NULL AND duracao_maxima <= interval '12 hours'))
);

CREATE TABLE pedidos (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organizacao_id uuid NOT NULL,
  identidade_id uuid NOT NULL,
  direito_id uuid NOT NULL,
  solicitante_id uuid NOT NULL,
  motivo text NOT NULL CHECK (length(motivo) BETWEEN 3 AND 1000),
  duracao interval CHECK (duracao IS NULL OR duracao > interval '0'),
  estado text NOT NULL DEFAULT 'pendente' CHECK (estado IN ('pendente', 'aprovado', 'negado', 'cancelado')),
  decidido_por uuid,
  decidido_em timestamptz,
  motivo_da_decisao text CHECK (motivo_da_decisao IS NULL OR length(motivo_da_decisao) <= 1000),
  chave_de_idempotencia text CHECK (chave_de_idempotencia IS NULL OR length(chave_de_idempotencia) BETWEEN 8 AND 128),
  criado_em timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (organizacao_id, identidade_id) REFERENCES identidades (organizacao_id, id),
  FOREIGN KEY (organizacao_id, direito_id) REFERENCES direitos (organizacao_id, id),
  FOREIGN KEY (organizacao_id, solicitante_id) REFERENCES identidades (organizacao_id, id),
  FOREIGN KEY (organizacao_id, decidido_por) REFERENCES identidades (organizacao_id, id),
  UNIQUE (organizacao_id, id),
  UNIQUE (organizacao_id, chave_de_idempotencia),
  -- Quem pede ou recebe não aprova o próprio acesso.
  CHECK (decidido_por IS NULL OR (decidido_por <> solicitante_id AND decidido_por <> identidade_id)),
  CHECK ((estado = 'pendente') = (decidido_em IS NULL))
);
CREATE INDEX ON pedidos (organizacao_id, estado, criado_em DESC, id);
-- Um pedido pendente por identidade e direito: clicar duas vezes não gera duas aprovações para alguém dar.
CREATE UNIQUE INDEX ON pedidos (organizacao_id, identidade_id, direito_id) WHERE estado = 'pendente';

CREATE TABLE concessoes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organizacao_id uuid NOT NULL,
  identidade_id uuid NOT NULL,
  direito_id uuid NOT NULL,
  pedido_id uuid,
  inicio timestamptz NOT NULL DEFAULT now(),
  expira_em timestamptz,
  revogada_em timestamptz,
  revogada_por uuid,
  motivo_da_revogacao text CHECK (motivo_da_revogacao IS NULL OR length(motivo_da_revogacao) <= 1000),
  FOREIGN KEY (organizacao_id, identidade_id) REFERENCES identidades (organizacao_id, id),
  FOREIGN KEY (organizacao_id, direito_id) REFERENCES direitos (organizacao_id, id),
  FOREIGN KEY (organizacao_id, pedido_id) REFERENCES pedidos (organizacao_id, id),
  FOREIGN KEY (organizacao_id, revogada_por) REFERENCES identidades (organizacao_id, id),
  CHECK (expira_em IS NULL OR expira_em > inicio)
);
-- Um acesso vigente por pessoa e direito: pedir de novo não empilha concessões.
CREATE UNIQUE INDEX ON concessoes (organizacao_id, identidade_id, direito_id) WHERE revogada_em IS NULL;
CREATE INDEX ON concessoes (expira_em) WHERE revogada_em IS NULL AND expira_em IS NOT NULL;
CREATE INDEX ON concessoes (organizacao_id, inicio DESC, id);

-- O que precisa sair do Den para outro sistema (hoje, o motor de autorização). Gravado na mesma
-- transação da mudança, e entregue depois: nada se perde se o destino estiver fora, e nada sai sem ter sido gravado.
CREATE TABLE saida (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  organizacao_id uuid NOT NULL REFERENCES organizacoes (id),
  tipo text NOT NULL CHECK (tipo IN ('autorizacao.conceder', 'autorizacao.retirar')),
  -- Mudanças da mesma chave saem em ordem: retirar nunca passa na frente de conceder.
  chave text NOT NULL,
  dados jsonb NOT NULL,
  criada_em timestamptz NOT NULL DEFAULT now(),
  tentativas integer NOT NULL DEFAULT 0,
  proxima_em timestamptz NOT NULL DEFAULT now(),
  concluida_em timestamptz,
  erro text
);
CREATE INDEX ON saida (proxima_em, id) WHERE concluida_em IS NULL;
CREATE INDEX ON saida (chave, id) WHERE concluida_em IS NULL;
-- Acorda o propagador assim que algo entra, sem ele precisar perguntar o tempo todo.
CREATE FUNCTION den_avisar_saida() RETURNS trigger
  LANGUAGE plpgsql
  AS $$ BEGIN PERFORM pg_notify('den_saida', ''); RETURN NULL; END $$;
CREATE TRIGGER avisar AFTER INSERT ON saida FOR EACH STATEMENT EXECUTE FUNCTION den_avisar_saida();

-- Trilha de auditoria: só acrescenta. Cada linha leva o resumo da anterior da mesma organização,
-- e a cadeia é por organização para uma não esperar pela outra.
CREATE TABLE auditoria (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  organizacao_id uuid NOT NULL REFERENCES organizacoes (id),
  posicao bigint NOT NULL,
  ocorrido_em timestamptz NOT NULL,
  ator_id uuid,
  ator text NOT NULL,
  acao text NOT NULL CHECK (acao ~ '^[a-z_.]{3,60}$'),
  alvo_tipo text,
  alvo_id text,
  dados jsonb NOT NULL DEFAULT '{}',
  origem inet,
  hash_anterior bytea NOT NULL,
  hash bytea NOT NULL,
  UNIQUE (organizacao_id, posicao)
);
CREATE INDEX ON auditoria (organizacao_id, ocorrido_em DESC);

-- O texto que entra no resumo. Data em UTC e com formato fixo, para não depender do fuso da sessão.
CREATE FUNCTION den_conteudo_auditado(a auditoria) RETURNS bytea
  LANGUAGE sql IMMUTABLE
  AS $$ SELECT convert_to(jsonb_build_object(
    'organizacao', a.organizacao_id, 'posicao', a.posicao,
    'ocorrido_em', to_char(a.ocorrido_em AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    'ator_id', a.ator_id, 'ator', a.ator, 'acao', a.acao, 'alvo_tipo', a.alvo_tipo, 'alvo_id', a.alvo_id,
    'dados', a.dados, 'origem', host(a.origem))::text, 'UTF8') $$;

CREATE FUNCTION den_encadear_auditoria() RETURNS trigger
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = public
  AS $$
DECLARE
  ultima record;
BEGIN
  -- A trava vale até o fim da transação: duas gravações da mesma organização nunca pegam a mesma posição.
  PERFORM pg_advisory_xact_lock(hashtextextended('den.auditoria:' || NEW.organizacao_id::text, 0));
  SELECT posicao, hash INTO ultima FROM auditoria WHERE organizacao_id = NEW.organizacao_id ORDER BY posicao DESC LIMIT 1;
  NEW.posicao := coalesce(ultima.posicao, 0) + 1;
  NEW.ocorrido_em := clock_timestamp();
  NEW.hash_anterior := coalesce(ultima.hash, '\x'::bytea);
  NEW.hash := sha256(NEW.hash_anterior || den_conteudo_auditado(NEW));
  RETURN NEW;
END $$;
CREATE TRIGGER encadear BEFORE INSERT ON auditoria FOR EACH ROW EXECUTE FUNCTION den_encadear_auditoria();

CREATE FUNCTION den_recusar_mudanca() RETURNS trigger
  LANGUAGE plpgsql
  AS $$ BEGIN RAISE EXCEPTION 'a trilha de auditoria só aceita novas linhas'; END $$;
CREATE TRIGGER so_acrescenta BEFORE UPDATE OR DELETE ON auditoria FOR EACH ROW EXECUTE FUNCTION den_recusar_mudanca();
CREATE TRIGGER so_acrescenta_truncate BEFORE TRUNCATE ON auditoria FOR EACH STATEMENT EXECUTE FUNCTION den_recusar_mudanca();

-- Confere a cadeia de uma organização. Devolve a primeira posição que não bate, ou nada se estiver inteira.
CREATE FUNCTION den_conferir_auditoria(org uuid)
  RETURNS TABLE (posicao bigint, motivo text)
  LANGUAGE plpgsql STABLE
  AS $$
DECLARE
  esperado bytea := '\x'::bytea;
  pos bigint := 0;
  a auditoria;
BEGIN
  FOR a IN SELECT * FROM auditoria WHERE organizacao_id = org ORDER BY auditoria.posicao LOOP
    pos := pos + 1;
    IF a.posicao <> pos THEN
      posicao := pos; motivo := 'linha faltando'; RETURN NEXT; RETURN;
    END IF;
    IF a.hash_anterior <> esperado OR a.hash <> sha256(a.hash_anterior || den_conteudo_auditado(a)) THEN
      posicao := a.posicao; motivo := 'linha alterada'; RETURN NEXT; RETURN;
    END IF;
    esperado := a.hash;
  END LOOP;
END $$;

-- Sessões da console. O navegador guarda o token; o banco, só o resumo dele.
CREATE TABLE sessoes (
  token_hash text PRIMARY KEY,
  identidade_id uuid NOT NULL REFERENCES identidades (id),
  organizacao_id uuid NOT NULL REFERENCES organizacoes (id),
  criada_em timestamptz NOT NULL DEFAULT now(),
  expira_em timestamptz NOT NULL,
  origem inet
);
CREATE INDEX ON sessoes (expira_em);

-- A sessão é lida antes de se saber a organização: esta função é a única porta, e só devolve a linha do próprio token.
CREATE FUNCTION den_sessao(resumo text)
  RETURNS TABLE (identidade_id uuid, organizacao_id uuid, organizacao text, apelido text, nome text, email text, perfil text, plataforma boolean)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
  AS $$
    SELECT i.id, o.id, o.nome, o.apelido, i.nome, i.email, i.perfil, i.plataforma
      FROM sessoes s JOIN identidades i ON i.id = s.identidade_id JOIN organizacoes o ON o.id = s.organizacao_id
     WHERE s.token_hash = resumo AND s.expira_em > now() AND i.estado = 'ativa' AND o.estado = 'ativa'
       AND i.tipo = 'pessoa' AND (i.expira_em IS NULL OR i.expira_em > now())
  $$;

-- Quem volta do login só entra se já existir como pessoa ativa no catálogo. O sujeito do provedor fica preso
-- à pessoa na primeira entrada (por e-mail verificado) e, dali em diante, é ele que vale, não o e-mail.
CREATE FUNCTION den_abrir_sessao(sujeito text, email_verificado text, org_apelido text, resumo text, horas integer, ip inet)
  RETURNS TABLE (resultado text)
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = public
  AS $$
DECLARE
  achadas uuid[];
  pessoa identidades;
BEGIN
  SELECT array_agg(i.id) INTO achadas
    FROM identidades i JOIN organizacoes o ON o.id = i.organizacao_id
   WHERE i.tipo = 'pessoa' AND i.estado = 'ativa' AND o.estado = 'ativa'
     AND (org_apelido IS NULL OR o.apelido = org_apelido)
     AND (i.externo_id = sujeito OR (i.externo_id IS NULL AND email_verificado IS NOT NULL AND lower(i.email) = lower(email_verificado)));
  IF achadas IS NULL THEN
    resultado := 'desconhecida'; RETURN NEXT; RETURN;
  END IF;
  IF cardinality(achadas) > 1 THEN
    resultado := 'escolher_organizacao'; RETURN NEXT; RETURN;
  END IF;
  SELECT * INTO pessoa FROM identidades WHERE id = achadas[1] FOR UPDATE;
  IF pessoa.externo_id IS NULL THEN
    UPDATE identidades SET externo_id = sujeito, atualizada_em = now() WHERE id = pessoa.id;
  END IF;
  INSERT INTO sessoes (token_hash, identidade_id, organizacao_id, expira_em, origem)
  VALUES (resumo, pessoa.id, pessoa.organizacao_id, now() + make_interval(hours => horas), ip);
  INSERT INTO auditoria (organizacao_id, ator_id, ator, acao, alvo_tipo, alvo_id, origem)
  VALUES (pessoa.organizacao_id, pessoa.id, pessoa.nome, 'sessao.aberta', 'identidade', pessoa.id::text, ip);
  DELETE FROM sessoes WHERE expira_em < now() - interval '1 day';
  resultado := 'aberta'; RETURN NEXT;
END $$;

CREATE FUNCTION den_fechar_sessao(resumo text) RETURNS void
  LANGUAGE sql SECURITY DEFINER SET search_path = public
  AS $$ DELETE FROM sessoes WHERE token_hash = resumo $$;

-- RLS em tudo que é de organização. FORCE faz valer também para o dono das tabelas.
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['identidades', 'recursos', 'direitos', 'pedidos', 'concessoes', 'saida', 'auditoria'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY da_organizacao ON %I TO den_api USING (organizacao_id = den_organizacao_atual()) WITH CHECK (organizacao_id = den_organizacao_atual())', t);
  END LOOP;
END $$;
ALTER TABLE organizacoes ENABLE ROW LEVEL SECURITY;
ALTER TABLE organizacoes FORCE ROW LEVEL SECURITY;
CREATE POLICY ver_propria_ou_plataforma ON organizacoes FOR SELECT TO den_api USING (id = den_organizacao_atual() OR den_plataforma());
CREATE POLICY criar_so_plataforma ON organizacoes FOR INSERT TO den_api WITH CHECK (den_plataforma());
CREATE POLICY mudar_so_plataforma ON organizacoes FOR UPDATE TO den_api USING (den_plataforma()) WITH CHECK (den_plataforma());

-- O trabalhador atende todas as organizações, mas só no que é dele: entregar a saída e vencer concessões.
CREATE POLICY trabalhador ON saida TO den_trabalhador USING (true) WITH CHECK (true);
CREATE POLICY trabalhador ON concessoes TO den_trabalhador USING (true);
CREATE POLICY trabalhador ON auditoria FOR INSERT TO den_trabalhador WITH CHECK (true);

GRANT USAGE ON SCHEMA public TO den_api, den_trabalhador;
GRANT SELECT, INSERT, UPDATE ON organizacoes, identidades, recursos, direitos, pedidos, concessoes TO den_api;
GRANT SELECT, INSERT ON saida, auditoria TO den_api;
GRANT SELECT, INSERT, UPDATE ON saida TO den_trabalhador;
GRANT SELECT, UPDATE ON concessoes TO den_trabalhador;
GRANT INSERT ON auditoria TO den_trabalhador;
REVOKE ALL ON sessoes FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION den_abrir_sessao, den_sessao, den_fechar_sessao FROM PUBLIC;
GRANT EXECUTE ON FUNCTION den_abrir_sessao, den_sessao, den_fechar_sessao TO den_api;
