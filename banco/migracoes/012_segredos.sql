-- Segredos para aplicações e CI/CD. O segredo é um recurso do catálogo (tipo "segredo"): quem pode ler segue o mesmo
-- caminho de qualquer acesso (pedido, aprovação, prazo, revisão). O valor fica no cofre, numa pasta só de segredos.
ALTER TABLE recursos DROP CONSTRAINT recursos_tipo_check;
ALTER TABLE recursos ADD CONSTRAINT recursos_tipo_check CHECK (tipo IN ('aplicacao', 'servidor', 'banco', 'cluster', 'segredo', 'nuvem', 'rede'));
ALTER TABLE recursos DROP CONSTRAINT senha_so_com_alvo;
ALTER TABLE recursos ADD CONSTRAINT senha_so_com_alvo CHECK (alvo_autenticacao = 'chave' OR alvo_host IS NOT NULL OR tipo = 'segredo');
ALTER TABLE recursos ADD CONSTRAINT segredo_no_cofre CHECK (tipo <> 'segredo' OR (alvo_autenticacao = 'senha' AND alvo_host IS NULL));

-- Credencial de máquina: o segredo que uma aplicação usa para se apresentar ao Den. O banco guarda só o resumo.
CREATE TABLE credenciais_de_maquina (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organizacao_id uuid NOT NULL REFERENCES organizacoes (id),
  identidade_id uuid NOT NULL,
  nome text NOT NULL CHECK (length(nome) BETWEEN 1 AND 120),
  inicio text NOT NULL,
  resumo text NOT NULL UNIQUE,
  criada_por uuid NOT NULL,
  criada_em timestamptz NOT NULL DEFAULT now(),
  expira_em timestamptz,
  usada_em timestamptz,
  revogada_em timestamptz,
  FOREIGN KEY (organizacao_id, identidade_id) REFERENCES identidades (organizacao_id, id),
  FOREIGN KEY (organizacao_id, criada_por) REFERENCES identidades (organizacao_id, id)
);
CREATE INDEX ON credenciais_de_maquina (organizacao_id, identidade_id);

-- Federação: o pipeline de CI/CD (GitHub Actions, GitLab, outro provedor OIDC) troca o token de identidade dele por um
-- token curto do Den, sem nenhum segredo guardado no CI. As regras comparam as informações do token (repositório,
-- ramo, ambiente) com valores exatos.
CREATE TABLE federacoes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organizacao_id uuid NOT NULL REFERENCES organizacoes (id),
  identidade_id uuid NOT NULL,
  nome text NOT NULL CHECK (length(nome) BETWEEN 1 AND 120),
  emissor text NOT NULL CHECK (emissor ~ '^https://'),
  publico text NOT NULL CHECK (length(publico) BETWEEN 1 AND 200),
  regras jsonb NOT NULL CHECK (jsonb_typeof(regras) = 'object' AND regras <> '{}'),
  criada_por uuid NOT NULL,
  criada_em timestamptz NOT NULL DEFAULT now(),
  usada_em timestamptz,
  revogada_em timestamptz,
  FOREIGN KEY (organizacao_id, identidade_id) REFERENCES identidades (organizacao_id, id),
  FOREIGN KEY (organizacao_id, criada_por) REFERENCES identidades (organizacao_id, id)
);
CREATE INDEX ON federacoes (emissor, publico) WHERE revogada_em IS NULL;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['credenciais_de_maquina', 'federacoes'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY da_organizacao ON %I TO den_api USING (organizacao_id = den_organizacao_atual()) WITH CHECK (organizacao_id = den_organizacao_atual())', t);
  END LOOP;
END $$;
GRANT SELECT, INSERT, UPDATE ON credenciais_de_maquina, federacoes TO den_api;

-- A máquina se apresenta antes de se saber a organização: estas funções são a única porta, como a da chave de API.
-- Só devolvem credencial ativa, de máquina ou agente ativo, em organização ativa, e marcam o uso no máximo uma vez por minuto.
CREATE FUNCTION den_credencial_de_maquina(resumo_da_credencial text)
  RETURNS TABLE (credencial_id uuid, organizacao_id uuid, identidade_id uuid)
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = public
  AS $$
BEGIN
  RETURN QUERY
    SELECT c.id, c.organizacao_id, c.identidade_id
      FROM credenciais_de_maquina c JOIN organizacoes o ON o.id = c.organizacao_id JOIN identidades i ON i.id = c.identidade_id
     WHERE c.resumo = resumo_da_credencial AND c.revogada_em IS NULL AND (c.expira_em IS NULL OR c.expira_em > now())
       AND o.estado = 'ativa' AND i.estado = 'ativa' AND (i.expira_em IS NULL OR i.expira_em > now()) AND i.tipo IN ('maquina', 'agente');
  UPDATE credenciais_de_maquina c SET usada_em = now()
   WHERE c.resumo = resumo_da_credencial AND (c.usada_em IS NULL OR c.usada_em < now() - interval '1 minute');
END $$;

CREATE FUNCTION den_federacoes(emissor_do_token text, publico_do_token text)
  RETURNS TABLE (federacao_id uuid, organizacao_id uuid, identidade_id uuid, nome text, regras jsonb)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
  AS $$
    SELECT f.id, f.organizacao_id, f.identidade_id, f.nome, f.regras
      FROM federacoes f JOIN organizacoes o ON o.id = f.organizacao_id JOIN identidades i ON i.id = f.identidade_id
     WHERE f.emissor = emissor_do_token AND f.publico = publico_do_token AND f.revogada_em IS NULL
       AND o.estado = 'ativa' AND i.estado = 'ativa' AND (i.expira_em IS NULL OR i.expira_em > now()) AND i.tipo IN ('maquina', 'agente')
     ORDER BY f.criada_em
$$;

REVOKE ALL ON FUNCTION den_credencial_de_maquina(text), den_federacoes(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION den_credencial_de_maquina(text), den_federacoes(text, text) TO den_api;
