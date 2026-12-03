-- Análise de sessão em tempo real: o que acontece dentro das sessões do bastion (o que aparece no terminal, as
-- consultas ao banco, as chamadas ao cluster) passa por regras de risco, e a regra decide: alertar, derrubar a sessão
-- ou derrubar e revogar o acesso.
CREATE TABLE regras_de_sessao (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  -- Sem organização: regra de fábrica, que vale em todas e cada uma pode desligar para si.
  organizacao_id uuid REFERENCES organizacoes (id),
  nome text NOT NULL CHECK (length(nome) BETWEEN 1 AND 200),
  onde text NOT NULL CHECK (onde IN ('terminal', 'banco', 'cluster')),
  padrao text NOT NULL CHECK (length(padrao) BETWEEN 1 AND 500),
  gravidade text NOT NULL CHECK (gravidade IN ('baixa', 'media', 'alta', 'critica')),
  acao text NOT NULL DEFAULT 'alertar' CHECK (acao IN ('alertar', 'encerrar', 'encerrar_e_revogar')),
  ativa boolean NOT NULL DEFAULT true,
  criada_por text NOT NULL DEFAULT 'Den',
  criada_em timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE regras_desligadas (
  organizacao_id uuid NOT NULL REFERENCES organizacoes (id),
  regra_id uuid NOT NULL REFERENCES regras_de_sessao (id),
  desligada_por text NOT NULL,
  desligada_em timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (organizacao_id, regra_id)
);

-- O que a análise achou. Como a auditoria, só acrescenta.
CREATE TABLE eventos_de_sessao (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organizacao_id uuid NOT NULL REFERENCES organizacoes (id),
  sessao_id uuid NOT NULL,
  recurso_id uuid NOT NULL,
  pessoa text,
  protocolo text NOT NULL,
  regra_id uuid REFERENCES regras_de_sessao (id),
  regra text NOT NULL,
  gravidade text NOT NULL,
  trecho text NOT NULL,
  momento numeric NOT NULL,
  acao text NOT NULL CHECK (acao IN ('alertou', 'encerrou', 'encerrou_e_revogou')),
  criado_em timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (organizacao_id, recurso_id) REFERENCES recursos (organizacao_id, id)
);
CREATE INDEX ON eventos_de_sessao (organizacao_id, criado_em DESC);
CREATE INDEX ON eventos_de_sessao (sessao_id);
CREATE TRIGGER so_acrescenta BEFORE UPDATE OR DELETE ON eventos_de_sessao FOR EACH ROW EXECUTE FUNCTION den_recusar_mudanca();

-- Até onde o analista já leu cada sessão: a próxima volta continua dali, sem reler nem alertar duas vezes.
CREATE TABLE analises (
  chave text PRIMARY KEY,
  sessao_id uuid NOT NULL,
  posicao integer NOT NULL DEFAULT 0,
  resto text NOT NULL DEFAULT '',
  concluida boolean NOT NULL DEFAULT false,
  atualizada_em timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE regras_de_sessao ENABLE ROW LEVEL SECURITY;
ALTER TABLE regras_de_sessao FORCE ROW LEVEL SECURITY;
CREATE POLICY ver ON regras_de_sessao FOR SELECT TO den_api USING (organizacao_id IS NULL OR organizacao_id = den_organizacao_atual());
CREATE POLICY criar ON regras_de_sessao FOR INSERT TO den_api WITH CHECK (organizacao_id = den_organizacao_atual());
CREATE POLICY mudar ON regras_de_sessao FOR UPDATE TO den_api USING (organizacao_id = den_organizacao_atual()) WITH CHECK (organizacao_id = den_organizacao_atual());
GRANT SELECT, INSERT ON regras_de_sessao TO den_api;
GRANT UPDATE (ativa) ON regras_de_sessao TO den_api;
CREATE POLICY trabalhador ON regras_de_sessao FOR SELECT TO den_trabalhador USING (true);
GRANT SELECT ON regras_de_sessao TO den_trabalhador;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['regras_desligadas', 'eventos_de_sessao'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY da_organizacao ON %I TO den_api USING (organizacao_id = den_organizacao_atual()) WITH CHECK (organizacao_id = den_organizacao_atual())', t);
    EXECUTE format('CREATE POLICY trabalhador ON %I TO den_trabalhador USING (true) WITH CHECK (true)', t);
  END LOOP;
END $$;
GRANT SELECT, INSERT, DELETE ON regras_desligadas TO den_api;
GRANT SELECT ON eventos_de_sessao TO den_api;
GRANT SELECT ON regras_desligadas TO den_trabalhador;
GRANT SELECT, INSERT ON eventos_de_sessao TO den_trabalhador;
GRANT SELECT, INSERT, UPDATE ON analises TO den_trabalhador;

-- O analista revoga o acesso quando a regra manda.
GRANT UPDATE (revogada_em, motivo_da_revogacao) ON concessoes TO den_trabalhador;

-- As regras de fábrica. Padrões em expressão regular, sem diferença de maiúsculas.
INSERT INTO regras_de_sessao (nome, onde, padrao, gravidade, acao) VALUES
  ('Apagar a raiz do sistema', 'terminal', '\brm\s+(-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*)\s+(/|/\*)(\s|$)', 'critica', 'encerrar'),
  ('Shell reverso', 'terminal', '(\bnc\b.*\s-e\s|bash\s+-i\s*>&\s*/dev/tcp/|/dev/tcp/[0-9.]+/[0-9]+|socat\s.*exec:)', 'critica', 'encerrar'),
  ('Apagar o histórico de comandos', 'terminal', '(history\s+-c|unset\s+HISTFILE|HISTSIZE=0|rm\s+.*\.bash_history)', 'alta', 'alertar'),
  ('Ler as senhas do sistema', 'terminal', '/etc/(shadow|gshadow)\b', 'alta', 'alertar'),
  ('Virar root', 'terminal', '(\bsudo\s+(-i|-s|su\b|bash|sh\b)|\bsu\s+(-|root)\b)', 'alta', 'alertar'),
  ('Baixar e executar', 'terminal', '\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba|z)?sh\b', 'alta', 'alertar'),
  ('Desligar a proteção de rede', 'terminal', '(iptables\s+-F|ufw\s+disable|setenforce\s+0|systemctl\s+(stop|disable)\s+(firewalld|auditd))', 'alta', 'alertar'),
  ('Criar ou mudar conta', 'terminal', '\b(useradd|adduser|usermod|userdel|passwd\s+\S+)\b', 'media', 'alertar'),
  ('Permissão total em arquivo', 'terminal', '\bchmod\s+(-R\s+)?(0?777|a\+rwx)\b', 'media', 'alertar'),
  ('Desligar ou reiniciar', 'terminal', '\b(shutdown|reboot|poweroff|halt|init\s+[06])\b', 'media', 'alertar'),
  ('Apagar tabela, esquema ou banco', 'banco', '\bdrop\s+(table|database|schema)\b', 'critica', 'alertar'),
  ('Esvaziar tabela', 'banco', '\btruncate\b', 'alta', 'alertar'),
  ('Apagar ou mudar tudo, sem filtro', 'banco', '^\s*(delete\s+from|update)\s+(?!.*\bwhere\b)[^;]*;?\s*$', 'alta', 'alertar'),
  ('Ler ou gravar arquivos do servidor pelo banco', 'banco', '(pg_read_file|pg_ls_dir|copy\s.*\s(from|to)\s+program|into\s+(out|dump)file|load_file\s*\()', 'critica', 'alertar'),
  ('Dar privilégio ou mudar conta', 'banco', '\b(grant|revoke|create\s+(user|role)|alter\s+(user|role))\b', 'media', 'alertar'),
  ('Ler segredos do cluster', 'cluster', '^GET\s+\S*/secrets(/|\?|$)', 'media', 'alertar'),
  ('Dar poder de administração no cluster', 'cluster', '^(POST|PUT|PATCH)\s+\S*/(clusterrolebindings|rolebindings)', 'alta', 'alertar'),
  ('Entrar num contêiner', 'cluster', '^(POST|GET)\s+\S*/pods/[^/]+/(exec|attach)', 'media', 'alertar'),
  ('Apagar no cluster', 'cluster', '^DELETE\s+\S*/(namespaces|nodes|deployments|statefulsets|persistentvolumes|customresourcedefinitions)/', 'alta', 'alertar');
