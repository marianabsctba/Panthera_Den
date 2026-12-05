-- Cópias de segurança e ensaios de restauração da célula. É da instalação, não de uma organização: só quem administra
-- a plataforma vê. Quem escreve é o infra/copia.py, que roda como root na máquina.
CREATE TABLE copias (
  id bigserial PRIMARY KEY,
  tipo text NOT NULL CHECK (tipo IN ('copia', 'ensaio')),
  comecou_em timestamptz NOT NULL,
  terminou_em timestamptz NOT NULL DEFAULT now(),
  ok boolean NOT NULL,
  arquivo text,
  tamanho bigint,
  resumo text,
  detalhes jsonb NOT NULL DEFAULT '{}',
  erro text
);
CREATE INDEX ON copias (tipo, terminou_em DESC);

ALTER TABLE copias ENABLE ROW LEVEL SECURITY;
ALTER TABLE copias FORCE ROW LEVEL SECURITY;
CREATE POLICY plataforma ON copias FOR SELECT TO den_api USING (den_plataforma());
GRANT SELECT ON copias TO den_api;
