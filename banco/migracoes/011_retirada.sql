-- Retirada de senha com controle duplo: quem tem acesso ao recurso pede para ver a senha, outra pessoa aprova, a senha
-- fica com uma pessoa por vez e por tempo contado, e é trocada quando volta. Para quando o bastion não serve (console
-- física, ferramenta que não passa por ele, emergência).
CREATE TABLE retiradas (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organizacao_id uuid NOT NULL,
  recurso_id uuid NOT NULL,
  identidade_id uuid NOT NULL,
  motivo text NOT NULL CHECK (length(motivo) >= 3),
  minutos integer NOT NULL CHECK (minutos BETWEEN 5 AND 480),
  estado text NOT NULL DEFAULT 'pendente' CHECK (estado IN ('pendente', 'em_uso', 'negada', 'cancelada', 'devolvida', 'vencida', 'encerrada')),
  pedida_em timestamptz NOT NULL DEFAULT now(),
  decidida_por_id uuid,
  decidida_por text,
  decidida_em timestamptz,
  motivo_da_decisao text,
  vence_em timestamptz,
  vezes_revelada integer NOT NULL DEFAULT 0,
  revelada_em timestamptz,
  fechada_em timestamptz,
  fechada_por text,
  FOREIGN KEY (organizacao_id, recurso_id) REFERENCES recursos (organizacao_id, id),
  FOREIGN KEY (organizacao_id, identidade_id) REFERENCES identidades (organizacao_id, id),
  -- Controle duplo: quem pediu não decide.
  CHECK (decidida_por_id IS NULL OR decidida_por_id <> identidade_id),
  CHECK (estado <> 'em_uso' OR vence_em IS NOT NULL)
);
-- A senha fica com uma pessoa por vez.
CREATE UNIQUE INDEX ON retiradas (recurso_id) WHERE estado = 'em_uso';
-- Um pedido aberto por pessoa e recurso.
CREATE UNIQUE INDEX ON retiradas (recurso_id, identidade_id) WHERE estado IN ('pendente', 'em_uso');
CREATE INDEX ON retiradas (organizacao_id, pedida_em DESC);
CREATE INDEX ON retiradas (vence_em) WHERE estado = 'em_uso';

ALTER TABLE retiradas ENABLE ROW LEVEL SECURITY;
ALTER TABLE retiradas FORCE ROW LEVEL SECURITY;
CREATE POLICY da_organizacao ON retiradas TO den_api USING (organizacao_id = den_organizacao_atual()) WITH CHECK (organizacao_id = den_organizacao_atual());
GRANT SELECT, INSERT, UPDATE ON retiradas TO den_api;
-- O expirador fecha as retiradas que passaram do prazo; o rotacionador não troca a senha que está com alguém.
CREATE POLICY trabalhador ON retiradas TO den_trabalhador USING (true) WITH CHECK (true);
GRANT SELECT, UPDATE ON retiradas TO den_trabalhador;

-- A senha que alguém viu é trocada quando volta.
ALTER TABLE rotacoes DROP CONSTRAINT rotacoes_motivo_check;
ALTER TABLE rotacoes ADD CONSTRAINT rotacoes_motivo_check CHECK (motivo IN ('prazo', 'apos_uso', 'manual', 'retirada'));
