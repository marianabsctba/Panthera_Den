-- Prontidão para auditoria (ISO 27001, SOC 2, PCI DSS 4.0).
--
-- A sessão da console cai depois de um tempo sem uso (PCI DSS 8.2.8: 15 minutos), além do limite de horas que já
-- tinha. Cada pedido conta como uso; para não gravar a cada pedido, o "visto" só anda de 30 em 30 segundos.
ALTER TABLE sessoes ADD COLUMN visto_em timestamptz NOT NULL DEFAULT now();

CREATE FUNCTION den_sessao(resumo text, ociosa_minutos integer)
  RETURNS TABLE (identidade_id uuid, organizacao_id uuid, organizacao text, apelido text, nome text, email text, perfil text, plataforma boolean)
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public
  AS $$
BEGIN
  UPDATE sessoes s SET visto_em = now()
   WHERE s.token_hash = resumo AND s.expira_em > now() AND s.visto_em > now() - make_interval(mins => ociosa_minutos)
     AND s.visto_em < now() - interval '30 seconds';
  RETURN QUERY
    SELECT i.id, o.id, o.nome, o.apelido, i.nome, i.email, i.perfil, i.plataforma
      FROM sessoes s JOIN identidades i ON i.id = s.identidade_id JOIN organizacoes o ON o.id = s.organizacao_id
     WHERE s.token_hash = resumo AND s.expira_em > now() AND s.visto_em > now() - make_interval(mins => ociosa_minutos)
       AND i.estado = 'ativa' AND o.estado = 'ativa' AND i.tipo = 'pessoa' AND (i.expira_em IS NULL OR i.expira_em > now());
END $$;
REVOKE ALL ON FUNCTION den_sessao(text, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION den_sessao(text, integer) TO den_api;

-- A de antes (sem o tempo de ociosidade) passa a valer com 15 minutos: cópia antiga da API, no meio de uma
-- atualização, não fura a regra.
CREATE OR REPLACE FUNCTION den_sessao(resumo text)
  RETURNS TABLE (identidade_id uuid, organizacao_id uuid, organizacao text, apelido text, nome text, email text, perfil text, plataforma boolean)
  LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = public
  AS $$ SELECT * FROM den_sessao(resumo, 15) $$;

-- Para a tela Conformidade: a última entrada de cada pessoa (PCI DSS 8.2.6, contas sem uso há 90 dias). A trilha tem
-- a entrada de cada sessão aberta; o índice evita varrer a trilha inteira.
CREATE INDEX auditoria_entradas ON auditoria (organizacao_id, ator_id, ocorrido_em) WHERE acao = 'sessao.aberta';
