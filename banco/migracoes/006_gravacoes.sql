-- Arquivo permanente das gravações de sessão. O bastion apaga as dele depois de um tempo; o Den guarda a sua cópia,
-- compactada, com o resumo dela na trilha de auditoria: alterar a gravação depois quebra a conferência.
CREATE TABLE gravacoes (
  sessao_id uuid PRIMARY KEY,
  organizacao_id uuid NOT NULL REFERENCES organizacoes (id),
  recurso_id uuid NOT NULL,
  pessoa text,
  protocolo text NOT NULL,
  origem text,
  inicio timestamptz NOT NULL,
  fim timestamptz,
  formato text NOT NULL CHECK (formato IN ('asciicast-v2')),
  conteudo bytea NOT NULL,
  tamanho integer NOT NULL,
  resumo text NOT NULL CHECK (resumo ~ '^[0-9a-f]{64}$'),
  arquivada_em timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (organizacao_id, recurso_id) REFERENCES recursos (organizacao_id, id)
);
CREATE INDEX ON gravacoes (organizacao_id, inicio DESC);

CREATE TRIGGER so_acrescenta BEFORE UPDATE OR DELETE ON gravacoes FOR EACH ROW EXECUTE FUNCTION den_recusar_mudanca();
CREATE TRIGGER so_acrescenta_truncate BEFORE TRUNCATE ON gravacoes FOR EACH STATEMENT EXECUTE FUNCTION den_recusar_mudanca();

ALTER TABLE gravacoes ENABLE ROW LEVEL SECURITY;
ALTER TABLE gravacoes FORCE ROW LEVEL SECURITY;
CREATE POLICY da_organizacao ON gravacoes FOR SELECT TO den_api USING (organizacao_id = den_organizacao_atual());
CREATE POLICY trabalhador ON gravacoes TO den_trabalhador USING (true) WITH CHECK (true);
GRANT SELECT ON gravacoes TO den_api;
GRANT SELECT, INSERT ON gravacoes TO den_trabalhador;
