-- Descoberta de contas privilegiadas: o Den entra nos servidores, bancos e clusters que já conhece, lista as contas
-- de lá e mostra quais têm privilégio e estão fora do cofre.
CREATE TABLE varreduras (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organizacao_id uuid NOT NULL,
  recurso_id uuid NOT NULL,
  motivo text NOT NULL CHECK (motivo IN ('agenda', 'manual')),
  estado text NOT NULL DEFAULT 'pendente' CHECK (estado IN ('pendente', 'feita', 'falhou')),
  pedida_por text NOT NULL,
  pedida_em timestamptz NOT NULL DEFAULT now(),
  feita_em timestamptz,
  encontradas integer,
  erro text,
  FOREIGN KEY (organizacao_id, recurso_id) REFERENCES recursos (organizacao_id, id)
);
-- Uma varredura na fila por recurso.
CREATE UNIQUE INDEX ON varreduras (recurso_id) WHERE estado = 'pendente';
CREATE INDEX ON varreduras (organizacao_id, recurso_id, pedida_em DESC);

-- Uma conta por destino (protocolo, endereço e porta): dois recursos no mesmo servidor veem as mesmas contas.
CREATE TABLE contas_descobertas (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organizacao_id uuid NOT NULL REFERENCES organizacoes (id),
  destino text NOT NULL,
  recurso_id uuid NOT NULL,
  nome text NOT NULL,
  -- O nome de entrada (o usuário do servidor ou do banco, a conta de serviço do cluster).
  login text NOT NULL,
  tipo text NOT NULL CHECK (tipo IN ('usuario', 'papel', 'conta_de_servico', 'grupo')),
  privilegiada boolean NOT NULL,
  motivos text[] NOT NULL DEFAULT '{}',
  detalhes jsonb NOT NULL DEFAULT '{}',
  situacao text NOT NULL DEFAULT 'nova' CHECK (situacao IN ('nova', 'gerenciada', 'ignorada')),
  recurso_gerenciado_id uuid,
  decidida_por text,
  decidida_em timestamptz,
  motivo_da_decisao text,
  primeira_vez timestamptz NOT NULL DEFAULT now(),
  ultima_vez timestamptz NOT NULL DEFAULT now(),
  sumiu_em timestamptz,
  UNIQUE (organizacao_id, destino, nome),
  FOREIGN KEY (organizacao_id, recurso_id) REFERENCES recursos (organizacao_id, id),
  FOREIGN KEY (organizacao_id, recurso_gerenciado_id) REFERENCES recursos (organizacao_id, id),
  CHECK (situacao <> 'ignorada' OR motivo_da_decisao IS NOT NULL)
);
CREATE INDEX ON contas_descobertas (organizacao_id, situacao, privilegiada) WHERE sumiu_em IS NULL;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['varreduras', 'contas_descobertas'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY da_organizacao ON %I TO den_api USING (organizacao_id = den_organizacao_atual()) WITH CHECK (organizacao_id = den_organizacao_atual())', t);
    -- O descobridor varre e grava o que achou em todas as organizações.
    EXECUTE format('CREATE POLICY trabalhador ON %I TO den_trabalhador USING (true) WITH CHECK (true)', t);
  END LOOP;
END $$;
GRANT SELECT, INSERT ON varreduras TO den_api;
GRANT SELECT, UPDATE (situacao, recurso_gerenciado_id, decidida_por, decidida_em, motivo_da_decisao) ON contas_descobertas TO den_api;
GRANT SELECT, INSERT, UPDATE ON varreduras, contas_descobertas TO den_trabalhador;
