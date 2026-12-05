-- EPM: privilégio mínimo nas máquinas. Um agente do Den roda em cada máquina Linux, tira o sudo permanente de quem não
-- precisa dele, aplica as regras de elevação da organização (este comando, para estas contas, sem pedir) e leva ao Den
-- cada uso do sudo, permitido ou negado. O que a regra não cobre a pessoa pede pela própria máquina (den-elevar), alguém
-- aprova na console, e a elevação vale só para aquele comando e pelo tempo aprovado.

-- Como a organização trata as máquinas com agente.
CREATE TABLE politicas_de_elevacao (
  organizacao_id uuid PRIMARY KEY REFERENCES organizacoes (id),
  -- observar: o agente só conta quem tem sudo e o que foi usado. aplicar: tira o sudo permanente e vale a regra do Den.
  modo text NOT NULL DEFAULT 'observar' CHECK (modo IN ('observar', 'aplicar')),
  -- Contas locais que mantêm o sudo de sempre (a conta de emergência, a da automação). Ficam visíveis na console.
  excecoes text[] NOT NULL DEFAULT '{}',
  minutos_padrao integer NOT NULL DEFAULT 30 CHECK (minutos_padrao BETWEEN 5 AND 480),
  mudada_por text NOT NULL,
  mudada_em timestamptz NOT NULL DEFAULT now()
);

-- Chave de instalação: o agente a usa uma vez, para se registrar; depois fica com a credencial dele. O banco guarda só o
-- resumo, e a chave vale por um prazo e para quantas máquinas forem (uma imagem de servidor, um lote).
CREATE TABLE chaves_de_instalacao (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organizacao_id uuid NOT NULL REFERENCES organizacoes (id),
  nome text NOT NULL CHECK (length(nome) BETWEEN 1 AND 120),
  inicio text NOT NULL,
  resumo text NOT NULL UNIQUE,
  usos integer NOT NULL DEFAULT 0,
  criada_por uuid NOT NULL,
  criada_em timestamptz NOT NULL DEFAULT now(),
  expira_em timestamptz NOT NULL,
  revogada_em timestamptz,
  FOREIGN KEY (organizacao_id, criada_por) REFERENCES identidades (organizacao_id, id)
);

CREATE TABLE estacoes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organizacao_id uuid NOT NULL REFERENCES organizacoes (id),
  nome text NOT NULL CHECK (nome ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$'),
  sistema text,
  versao_do_agente text,
  resumo text NOT NULL UNIQUE,
  chave_id uuid REFERENCES chaves_de_instalacao (id),
  -- Em branco, segue o modo da organização. Serve para começar por umas poucas máquinas.
  modo text CHECK (modo IN ('observar', 'aplicar')),
  registrada_em timestamptz NOT NULL DEFAULT now(),
  contato_em timestamptz,
  -- O que o agente contou na última volta: quem tem sudo permanente, de quem ele tirou, e se a regra entrou.
  administradores jsonb NOT NULL DEFAULT '[]',
  removidos jsonb NOT NULL DEFAULT '[]',
  aplicada text,
  erro text,
  desligada_em timestamptz,
  desligada_por text,
  UNIQUE (organizacao_id, id)
);
CREATE UNIQUE INDEX ON estacoes (organizacao_id, nome) WHERE desligada_em IS NULL;

-- Regra de elevação. O comando segue a sintaxe do sudo: caminho completo e, se quiser, os argumentos, com * e ? onde
-- qualquer valor serve. Sem argumentos quer dizer sem argumentos (o Den escreve "" no sudo), para ninguém liberar sem
-- querer o comando com qualquer coisa depois dele.
CREATE TABLE regras_de_elevacao (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organizacao_id uuid NOT NULL REFERENCES organizacoes (id),
  nome text NOT NULL CHECK (length(nome) BETWEEN 1 AND 120),
  comando text NOT NULL CHECK (length(comando) BETWEEN 2 AND 400),
  -- Contas locais, %grupo, ou * para todas.
  usuarios text[] NOT NULL CHECK (cardinality(usuarios) BETWEEN 1 AND 50),
  -- Nome das máquinas onde vale, com * e ?.
  estacoes text NOT NULL DEFAULT '*' CHECK (length(estacoes) BETWEEN 1 AND 200),
  -- elevar: vale direto, sem pedir. negar: nem pedido aceita.
  acao text NOT NULL CHECK (acao IN ('elevar', 'negar')),
  -- O sudo impede o comando de abrir outro programa (NOEXEC), a não ser que a regra diga que ele precisa.
  subprocessos boolean NOT NULL DEFAULT false,
  ativa boolean NOT NULL DEFAULT true,
  criada_por text NOT NULL,
  criada_em timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organizacao_id, nome)
);

CREATE TABLE pedidos_de_elevacao (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organizacao_id uuid NOT NULL,
  estacao_id uuid NOT NULL,
  usuario text NOT NULL CHECK (usuario ~ '^[a-z_][a-z0-9_.-]{0,31}$'),
  comando text NOT NULL CHECK (length(comando) BETWEEN 2 AND 400),
  motivo text NOT NULL CHECK (length(motivo) BETWEEN 3 AND 1000),
  estado text NOT NULL DEFAULT 'pendente' CHECK (estado IN ('pendente', 'aprovado', 'negado', 'vencido', 'encerrado', 'cancelado')),
  pedido_em timestamptz NOT NULL DEFAULT now(),
  decidido_por_id uuid,
  decidido_por text,
  decidido_em timestamptz,
  motivo_da_decisao text,
  minutos integer CHECK (minutos BETWEEN 5 AND 480),
  valido_ate timestamptz,
  encerrado_em timestamptz,
  encerrado_por text,
  FOREIGN KEY (organizacao_id, estacao_id) REFERENCES estacoes (organizacao_id, id),
  CHECK (estado <> 'aprovado' OR valido_ate IS NOT NULL)
);
-- Um pedido aberto por conta, máquina e comando.
CREATE UNIQUE INDEX ON pedidos_de_elevacao (estacao_id, usuario, comando) WHERE estado IN ('pendente', 'aprovado');
CREATE INDEX ON pedidos_de_elevacao (organizacao_id, pedido_em DESC);

-- Cada uso do sudo que o agente viu. Só acrescenta: ninguém apaga o que foi usado.
CREATE TABLE eventos_de_elevacao (
  id bigserial PRIMARY KEY,
  organizacao_id uuid NOT NULL,
  estacao_id uuid NOT NULL,
  -- O identificador que o próprio sudo dá ao evento: o agente manda de novo depois de uma queda, e não duplica.
  chave text NOT NULL CHECK (length(chave) BETWEEN 8 AND 80),
  ocorrido_em timestamptz NOT NULL,
  usuario text NOT NULL,
  comando text NOT NULL,
  resultado text NOT NULL CHECK (resultado IN ('permitido', 'negado')),
  -- regra (do Den), pedido (aprovado na console), excecao (conta que mantém o sudo), fora (sudo que o Den não escreveu)
  origem text CHECK (origem IN ('regra', 'pedido', 'excecao', 'fora')),
  origem_id uuid,
  motivo text,
  recebido_em timestamptz NOT NULL DEFAULT now(),
  UNIQUE (estacao_id, chave),
  FOREIGN KEY (organizacao_id, estacao_id) REFERENCES estacoes (organizacao_id, id)
);
CREATE INDEX ON eventos_de_elevacao (organizacao_id, ocorrido_em DESC);
CREATE TRIGGER so_acrescenta BEFORE UPDATE OR DELETE ON eventos_de_elevacao FOR EACH ROW EXECUTE FUNCTION den_recusar_mudanca();

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['politicas_de_elevacao', 'chaves_de_instalacao', 'estacoes', 'regras_de_elevacao', 'pedidos_de_elevacao',
                           'eventos_de_elevacao'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY da_organizacao ON %I TO den_api USING (organizacao_id = den_organizacao_atual()) WITH CHECK (organizacao_id = den_organizacao_atual())', t);
  END LOOP;
END $$;
GRANT SELECT, INSERT, UPDATE ON politicas_de_elevacao, chaves_de_instalacao, estacoes, regras_de_elevacao, pedidos_de_elevacao TO den_api;
GRANT DELETE ON regras_de_elevacao TO den_api;
GRANT SELECT, INSERT ON eventos_de_elevacao TO den_api;
GRANT USAGE ON SEQUENCE eventos_de_elevacao_id_seq TO den_api;

-- O expirador vence os pedidos sem resposta e fecha as elevações que passaram do prazo.
CREATE POLICY trabalhador ON pedidos_de_elevacao TO den_trabalhador USING (true) WITH CHECK (true);
GRANT SELECT, UPDATE ON pedidos_de_elevacao TO den_trabalhador;

-- O agente se apresenta antes de se saber a organização: estas são as únicas portas, como a da credencial de máquina.
CREATE FUNCTION den_chave_de_instalacao(resumo_da_chave text)
  RETURNS TABLE (chave_id uuid, organizacao_id uuid)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
  AS $$
    SELECT c.id, c.organizacao_id FROM chaves_de_instalacao c JOIN organizacoes o ON o.id = c.organizacao_id
     WHERE c.resumo = resumo_da_chave AND c.revogada_em IS NULL AND c.expira_em > now() AND o.estado = 'ativa'
$$;

-- A máquina desligada na console também é encontrada: o agente precisa saber disso para devolver o que mudou nela.
CREATE FUNCTION den_estacao(resumo_da_credencial text)
  RETURNS TABLE (estacao_id uuid, organizacao_id uuid, nome text, desligada boolean)
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = public
  AS $$
BEGIN
  RETURN QUERY
    SELECT e.id, e.organizacao_id, e.nome, e.desligada_em IS NOT NULL FROM estacoes e JOIN organizacoes o ON o.id = e.organizacao_id
     WHERE e.resumo = resumo_da_credencial AND o.estado = 'ativa';
  UPDATE estacoes e SET contato_em = now() WHERE e.resumo = resumo_da_credencial AND e.desligada_em IS NULL;
END $$;

REVOKE ALL ON FUNCTION den_chave_de_instalacao(text), den_estacao(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION den_chave_de_instalacao(text), den_estacao(text) TO den_api;
