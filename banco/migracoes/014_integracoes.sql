-- Integrações: a trilha de auditoria vai para o SIEM (syslog, HTTP ou webhook assinado), e o ITSM (Jira, ServiceNow)
-- confere o chamado do pedido e recebe, no próprio chamado, o que aconteceu com o acesso.
CREATE TABLE integracoes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organizacao_id uuid NOT NULL REFERENCES organizacoes (id),
  tipo text NOT NULL CHECK (tipo IN ('siem_syslog', 'siem_http', 'webhook', 'jira', 'servicenow')),
  nome text NOT NULL CHECK (length(nome) BETWEEN 1 AND 120),
  -- Endereço, formato e opções. O token ou a senha ficam no cofre, nunca aqui.
  config jsonb NOT NULL DEFAULT '{}',
  ativa boolean NOT NULL DEFAULT true,
  -- Até onde da trilha de auditoria da organização já foi entregue.
  posicao bigint NOT NULL DEFAULT 0,
  proxima_em timestamptz NOT NULL DEFAULT now(),
  falhas integer NOT NULL DEFAULT 0,
  ultimo_erro text,
  ultimo_envio_em timestamptz,
  criada_por uuid NOT NULL,
  criada_em timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organizacao_id, nome),
  FOREIGN KEY (organizacao_id, criada_por) REFERENCES identidades (organizacao_id, id)
);
-- Um ITSM por organização: é nele que o Den confere o chamado.
CREATE UNIQUE INDEX ON integracoes (organizacao_id) WHERE tipo IN ('jira', 'servicenow') AND ativa;

-- Quando o pedido precisa de chamado aberto no ITSM. Fica à parte da organização: quem administra a organização muda
-- isto, mas não o resto dela (que é da plataforma).
CREATE TABLE politicas_de_chamado (
  organizacao_id uuid PRIMARY KEY REFERENCES organizacoes (id),
  chamado_obrigatorio text NOT NULL DEFAULT 'nunca' CHECK (chamado_obrigatorio IN ('nunca', 'privilegiado', 'sempre')),
  mudada_por text NOT NULL,
  mudada_em timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE politicas_de_chamado ENABLE ROW LEVEL SECURITY;
ALTER TABLE politicas_de_chamado FORCE ROW LEVEL SECURITY;
CREATE POLICY da_organizacao ON politicas_de_chamado TO den_api USING (organizacao_id = den_organizacao_atual()) WITH CHECK (organizacao_id = den_organizacao_atual());
GRANT SELECT, INSERT, UPDATE ON politicas_de_chamado TO den_api;

ALTER TABLE pedidos
  ADD COLUMN chamado text CHECK (chamado ~ '^[A-Za-z0-9_-]{2,40}$'),
  ADD COLUMN chamado_conferido jsonb;

ALTER TABLE integracoes ENABLE ROW LEVEL SECURITY;
ALTER TABLE integracoes FORCE ROW LEVEL SECURITY;
CREATE POLICY da_organizacao ON integracoes TO den_api USING (organizacao_id = den_organizacao_atual()) WITH CHECK (organizacao_id = den_organizacao_atual());
GRANT SELECT, INSERT, UPDATE ON integracoes TO den_api;

-- O integrador lê a trilha e os pedidos de todas as organizações e marca até onde entregou.
CREATE POLICY trabalhador ON integracoes TO den_trabalhador USING (true) WITH CHECK (true);
CREATE POLICY trabalhador_le ON auditoria FOR SELECT TO den_trabalhador USING (true);
CREATE POLICY trabalhador ON pedidos FOR SELECT TO den_trabalhador USING (true);
GRANT SELECT, UPDATE ON integracoes TO den_trabalhador;
GRANT SELECT ON auditoria, pedidos TO den_trabalhador;
