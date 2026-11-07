-- Fase 2: governança. Papéis, área e gestor, segregação de funções e revisões de acesso.

-- Onde a pessoa está e quem responde por ela. A área decide os papéis automáticos; o gestor revisa os acessos.
ALTER TABLE identidades
  ADD COLUMN departamento text CHECK (departamento IS NULL OR length(departamento) BETWEEN 1 AND 120),
  ADD COLUMN cargo text CHECK (cargo IS NULL OR length(cargo) BETWEEN 1 AND 120),
  ADD COLUMN gestor_id uuid,
  ADD CONSTRAINT gestor_da_organizacao FOREIGN KEY (organizacao_id, gestor_id) REFERENCES identidades (organizacao_id, id),
  ADD CONSTRAINT nao_gere_a_si CHECK (gestor_id IS NULL OR gestor_id <> id);
CREATE INDEX ON identidades (organizacao_id, departamento) WHERE departamento IS NOT NULL;

-- Papel: um pacote de direitos. Com área definida, quem é dessa área recebe o papel sozinho e perde ao sair dela.
CREATE TABLE papeis (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organizacao_id uuid NOT NULL REFERENCES organizacoes (id),
  nome text NOT NULL CHECK (length(nome) BETWEEN 1 AND 120),
  descricao text CHECK (descricao IS NULL OR length(descricao) <= 500),
  area_automatica text CHECK (area_automatica IS NULL OR length(area_automatica) BETWEEN 1 AND 120),
  criado_em timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organizacao_id, nome),
  UNIQUE (organizacao_id, id)
);

CREATE TABLE papel_direitos (
  organizacao_id uuid NOT NULL,
  papel_id uuid NOT NULL,
  direito_id uuid NOT NULL,
  PRIMARY KEY (papel_id, direito_id),
  FOREIGN KEY (organizacao_id, papel_id) REFERENCES papeis (organizacao_id, id),
  FOREIGN KEY (organizacao_id, direito_id) REFERENCES direitos (organizacao_id, id)
);

CREATE TABLE atribuicoes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organizacao_id uuid NOT NULL,
  identidade_id uuid NOT NULL,
  papel_id uuid NOT NULL,
  origem text NOT NULL CHECK (origem IN ('manual', 'area')),
  inicio timestamptz NOT NULL DEFAULT now(),
  atribuida_por uuid,
  removida_em timestamptz,
  removida_por uuid,
  motivo_da_remocao text CHECK (motivo_da_remocao IS NULL OR length(motivo_da_remocao) <= 1000),
  FOREIGN KEY (organizacao_id, identidade_id) REFERENCES identidades (organizacao_id, id),
  FOREIGN KEY (organizacao_id, papel_id) REFERENCES papeis (organizacao_id, id),
  UNIQUE (organizacao_id, id)
);
CREATE UNIQUE INDEX ON atribuicoes (organizacao_id, identidade_id, papel_id) WHERE removida_em IS NULL;

-- A concessão que veio de um papel sai quando o papel sai. A que veio de pedido fica até ser revogada ou vencer.
ALTER TABLE concessoes ADD COLUMN atribuicao_id uuid,
  ADD CONSTRAINT veio_do_papel FOREIGN KEY (organizacao_id, atribuicao_id) REFERENCES atribuicoes (organizacao_id, id);

-- Segregação de funções: os dois direitos não podem ficar com a mesma identidade ao mesmo tempo.
CREATE TABLE regras_de_segregacao (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organizacao_id uuid NOT NULL,
  nome text NOT NULL CHECK (length(nome) BETWEEN 1 AND 200),
  direito_a uuid NOT NULL,
  direito_b uuid NOT NULL,
  criada_em timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (organizacao_id, direito_a) REFERENCES direitos (organizacao_id, id),
  FOREIGN KEY (organizacao_id, direito_b) REFERENCES direitos (organizacao_id, id),
  CHECK (direito_a < direito_b)
);
CREATE UNIQUE INDEX ON regras_de_segregacao (organizacao_id, direito_a, direito_b);

-- Revisão de acesso: uma campanha gera um item por acesso vigente no escopo, e cada item tem quem revisa.
CREATE TABLE campanhas (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organizacao_id uuid NOT NULL,
  nome text NOT NULL CHECK (length(nome) BETWEEN 1 AND 200),
  escopo text NOT NULL CHECK (escopo IN ('todos', 'privilegiados', 'recurso')),
  recurso_id uuid,
  responsavel_id uuid NOT NULL,
  prazo timestamptz NOT NULL,
  sem_resposta text NOT NULL CHECK (sem_resposta IN ('revogar', 'manter')),
  estado text NOT NULL DEFAULT 'aberta' CHECK (estado IN ('aberta', 'encerrada')),
  criada_em timestamptz NOT NULL DEFAULT now(),
  encerrada_em timestamptz,
  FOREIGN KEY (organizacao_id, recurso_id) REFERENCES recursos (organizacao_id, id),
  FOREIGN KEY (organizacao_id, responsavel_id) REFERENCES identidades (organizacao_id, id),
  UNIQUE (organizacao_id, id),
  CHECK ((escopo = 'recurso') = (recurso_id IS NOT NULL)),
  CHECK ((estado = 'encerrada') = (encerrada_em IS NOT NULL))
);
CREATE INDEX ON campanhas (prazo) WHERE estado = 'aberta';

CREATE TABLE revisoes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organizacao_id uuid NOT NULL,
  campanha_id uuid NOT NULL,
  concessao_id uuid NOT NULL REFERENCES concessoes (id),
  identidade_id uuid NOT NULL,
  direito_id uuid NOT NULL,
  revisor_id uuid,
  decisao text CHECK (decisao IN ('manter', 'revogar')),
  decidida_em timestamptz,
  decidida_por text,
  comentario text CHECK (comentario IS NULL OR length(comentario) <= 1000),
  FOREIGN KEY (organizacao_id, campanha_id) REFERENCES campanhas (organizacao_id, id),
  FOREIGN KEY (organizacao_id, revisor_id) REFERENCES identidades (organizacao_id, id),
  UNIQUE (campanha_id, concessao_id),
  -- Ninguém revisa o próprio acesso.
  CHECK (revisor_id IS NULL OR revisor_id <> identidade_id),
  CHECK ((decisao IS NULL) = (decidida_em IS NULL))
);
CREATE INDEX ON revisoes (organizacao_id, revisor_id) WHERE decisao IS NULL;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['papeis', 'papel_direitos', 'atribuicoes', 'regras_de_segregacao', 'campanhas', 'revisoes'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY da_organizacao ON %I TO den_api USING (organizacao_id = den_organizacao_atual()) WITH CHECK (organizacao_id = den_organizacao_atual())', t);
  END LOOP;
END $$;
GRANT SELECT, INSERT, UPDATE ON papeis, atribuicoes, regras_de_segregacao, campanhas, revisoes TO den_api;
GRANT SELECT, INSERT, DELETE ON papel_direitos TO den_api;
GRANT DELETE ON regras_de_segregacao TO den_api;

-- O expirador encerra as campanhas vencidas e aplica a regra de quem não respondeu.
CREATE POLICY trabalhador ON campanhas TO den_trabalhador USING (true);
CREATE POLICY trabalhador ON revisoes TO den_trabalhador USING (true);
GRANT SELECT, UPDATE ON campanhas, revisoes TO den_trabalhador;
