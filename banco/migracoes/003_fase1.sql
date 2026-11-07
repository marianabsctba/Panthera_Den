-- Fase 1: chaves de API por organização, alvos do bastion e as entregas novas (bastion e provedor de identidade).

-- Chave para os sistemas da organização perguntarem "pode?". O banco guarda só o resumo; o começo dela
-- fica visível para a pessoa reconhecer qual é qual.
CREATE TABLE chaves_de_api (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organizacao_id uuid NOT NULL REFERENCES organizacoes (id),
  nome text NOT NULL CHECK (length(nome) BETWEEN 1 AND 120),
  inicio text NOT NULL,
  resumo text NOT NULL UNIQUE,
  criada_por uuid NOT NULL,
  criada_em timestamptz NOT NULL DEFAULT now(),
  usada_em timestamptz,
  revogada_em timestamptz,
  FOREIGN KEY (organizacao_id, criada_por) REFERENCES identidades (organizacao_id, id)
);
CREATE INDEX ON chaves_de_api (organizacao_id, criada_em DESC);

-- A chave é lida antes de se saber a organização: esta função é a única porta, e marca o uso no máximo uma vez por minuto,
-- para uma enxurrada de perguntas não virar uma enxurrada de escritas.
CREATE FUNCTION den_chave(resumo_da_chave text)
  RETURNS TABLE (chave_id uuid, organizacao_id uuid)
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = public
  AS $$
BEGIN
  RETURN QUERY
    UPDATE chaves_de_api c SET usada_em = now()
     WHERE c.resumo = resumo_da_chave AND c.revogada_em IS NULL AND (c.usada_em IS NULL OR c.usada_em < now() - interval '1 minute')
       AND EXISTS (SELECT 1 FROM organizacoes o WHERE o.id = c.organizacao_id AND o.estado = 'ativa')
    RETURNING c.id, c.organizacao_id;
  IF NOT FOUND THEN
    RETURN QUERY
      SELECT c.id, c.organizacao_id FROM chaves_de_api c JOIN organizacoes o ON o.id = c.organizacao_id
       WHERE c.resumo = resumo_da_chave AND c.revogada_em IS NULL AND o.estado = 'ativa';
  END IF;
END $$;

-- Servidor atrás do bastion: o Den guarda onde ele está e com que usuário o bastion entra.
-- A credencial não fica aqui: o bastion entra com a chave própria dele, que o servidor aceita.
ALTER TABLE recursos
  ADD COLUMN alvo_host text CHECK (alvo_host IS NULL OR alvo_host ~ '^[A-Za-z0-9.:_-]{1,253}$'),
  ADD COLUMN alvo_porta integer CHECK (alvo_porta IS NULL OR alvo_porta BETWEEN 1 AND 65535),
  ADD COLUMN alvo_usuario text CHECK (alvo_usuario IS NULL OR alvo_usuario ~ '^[A-Za-z0-9._-]{1,64}$'),
  ADD CONSTRAINT alvo_completo CHECK ((alvo_host IS NULL) = (alvo_porta IS NULL) AND (alvo_host IS NULL) = (alvo_usuario IS NULL)),
  ADD CONSTRAINT alvo_so_em_servidor CHECK (alvo_host IS NULL OR tipo = 'servidor');

ALTER TABLE saida DROP CONSTRAINT saida_tipo_check;
ALTER TABLE saida ADD CONSTRAINT saida_tipo_check CHECK (tipo IN (
  'autorizacao.conceder', 'autorizacao.retirar',
  'bastion.conceder', 'bastion.retirar',
  'provedor.bloquear', 'provedor.liberar'));

-- Quem é bloqueado no provedor pode ainda estar ativo em outra organização com a mesma conta.
-- Esta função conta só isso, sem mostrar nada da outra organização.
CREATE FUNCTION den_contas_ativas_em_outras(sujeito text, identidade uuid) RETURNS integer
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public
  AS $$ SELECT count(*)::integer FROM identidades i JOIN organizacoes o ON o.id = i.organizacao_id
         WHERE i.externo_id = sujeito AND i.tipo = 'pessoa' AND i.id <> identidade AND i.estado = 'ativa' AND o.estado = 'ativa' $$;

ALTER TABLE chaves_de_api ENABLE ROW LEVEL SECURITY;
ALTER TABLE chaves_de_api FORCE ROW LEVEL SECURITY;
CREATE POLICY da_organizacao ON chaves_de_api TO den_api
  USING (organizacao_id = den_organizacao_atual()) WITH CHECK (organizacao_id = den_organizacao_atual());

GRANT SELECT, INSERT, UPDATE ON chaves_de_api TO den_api;
REVOKE EXECUTE ON FUNCTION den_chave, den_contas_ativas_em_outras FROM PUBLIC;
GRANT EXECUTE ON FUNCTION den_chave, den_contas_ativas_em_outras TO den_api;

-- Ao vencer um acesso a servidor, o expirador avisa também o bastion: precisa saber de quem e de qual alvo.
CREATE POLICY trabalhador ON identidades FOR SELECT TO den_trabalhador USING (true);
CREATE POLICY trabalhador ON direitos FOR SELECT TO den_trabalhador USING (true);
CREATE POLICY trabalhador ON recursos FOR SELECT TO den_trabalhador USING (true);
GRANT SELECT ON identidades, direitos, recursos TO den_trabalhador;
