-- Rotação das senhas de servidor guardadas no cofre: por prazo, depois de cada uso e na hora.
ALTER TABLE recursos
  ADD COLUMN rotacao_dias integer DEFAULT 30 CHECK (rotacao_dias IS NULL OR rotacao_dias BETWEEN 1 AND 365),
  ADD COLUMN rotacionar_apos_uso boolean NOT NULL DEFAULT true,
  ADD COLUMN credencial_trocada_em timestamptz;

CREATE TABLE rotacoes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organizacao_id uuid NOT NULL,
  recurso_id uuid NOT NULL,
  motivo text NOT NULL CHECK (motivo IN ('prazo', 'apos_uso', 'manual')),
  estado text NOT NULL DEFAULT 'pendente' CHECK (estado IN ('pendente', 'feita', 'falhou')),
  pedida_por text NOT NULL,
  pedida_em timestamptz NOT NULL DEFAULT now(),
  tentativas integer NOT NULL DEFAULT 0,
  proxima_em timestamptz NOT NULL DEFAULT now(),
  feita_em timestamptz,
  erro text,
  FOREIGN KEY (organizacao_id, recurso_id) REFERENCES recursos (organizacao_id, id)
);
-- Uma troca pendente por servidor: pedir de novo enquanto uma espera não empilha trocas.
CREATE UNIQUE INDEX ON rotacoes (recurso_id) WHERE estado = 'pendente';
CREATE INDEX ON rotacoes (organizacao_id, recurso_id, pedida_em DESC);
CREATE INDEX ON rotacoes (proxima_em) WHERE estado = 'pendente';

ALTER TABLE rotacoes ENABLE ROW LEVEL SECURITY;
ALTER TABLE rotacoes FORCE ROW LEVEL SECURITY;
CREATE POLICY da_organizacao ON rotacoes TO den_api USING (organizacao_id = den_organizacao_atual()) WITH CHECK (organizacao_id = den_organizacao_atual());
GRANT SELECT, INSERT ON rotacoes TO den_api;

-- O rotacionador agenda e executa as trocas de todas as organizações, e marca no recurso quando trocou.
CREATE POLICY trabalhador ON rotacoes TO den_trabalhador USING (true) WITH CHECK (true);
CREATE POLICY trabalhador_rotacao ON recursos FOR UPDATE TO den_trabalhador USING (true) WITH CHECK (true);
GRANT SELECT, INSERT, UPDATE ON rotacoes TO den_trabalhador;
GRANT UPDATE (credencial_trocada_em) ON recursos TO den_trabalhador;
