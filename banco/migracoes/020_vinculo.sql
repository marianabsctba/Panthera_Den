-- Vínculo de conta já existente. Todas as organizações dividem o mesmo provedor de identidade, e uma conta é de quem
-- controla a senha dela. Quando uma organização cadastra alguém cujo e-mail já tem conta no provedor, a conta pode ter
-- sido criada por outra organização, cujo administrador recebeu a senha temporária e pode estar com ela. Reaproveitar
-- a conta sem mais nada deixaria esse administrador entrar na outra organização como a pessoa cadastrada.
-- Então a nova identidade nasce sem conta ligada e com um código de vínculo, mostrado uma vez a quem cadastrou, que o
-- entrega à pessoa por fora. A pessoa entra com a conta dela e digita o código; só aí a conta fica ligada.
ALTER TABLE identidades
  ADD COLUMN vinculo_resumo text,
  ADD COLUMN vinculo_expira_em timestamptz,
  ADD COLUMN vinculo_tentativas integer NOT NULL DEFAULT 0;

CREATE OR REPLACE FUNCTION den_abrir_sessao(sujeito text, email_verificado text, org_apelido text, resumo text, horas integer, ip inet)
  RETURNS TABLE (resultado text)
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = public
  AS $$
DECLARE
  achadas uuid[];
  pessoa identidades;
BEGIN
  SELECT array_agg(i.id) INTO achadas
    FROM identidades i JOIN organizacoes o ON o.id = i.organizacao_id
   WHERE i.tipo = 'pessoa' AND i.estado = 'ativa' AND o.estado = 'ativa'
     AND (org_apelido IS NULL OR o.apelido = org_apelido)
     AND (i.externo_id = sujeito OR (i.externo_id IS NULL AND email_verificado IS NOT NULL AND lower(i.email) = lower(email_verificado)));
  IF achadas IS NULL THEN
    resultado := 'desconhecida'; RETURN NEXT; RETURN;
  END IF;
  IF cardinality(achadas) > 1 THEN
    resultado := 'escolher_organizacao'; RETURN NEXT; RETURN;
  END IF;
  SELECT * INTO pessoa FROM identidades WHERE id = achadas[1] FOR UPDATE;
  -- Conta que já existia antes do cadastro: só entra com o código de vínculo (den_vincular).
  IF pessoa.externo_id IS NULL AND pessoa.vinculo_resumo IS NOT NULL THEN
    resultado := 'confirmar_vinculo'; RETURN NEXT; RETURN;
  END IF;
  IF pessoa.externo_id IS NULL THEN
    UPDATE identidades SET externo_id = sujeito, atualizada_em = now() WHERE id = pessoa.id;
  END IF;
  INSERT INTO sessoes (token_hash, identidade_id, organizacao_id, expira_em, origem)
  VALUES (resumo, pessoa.id, pessoa.organizacao_id, now() + make_interval(hours => horas), ip);
  INSERT INTO auditoria (organizacao_id, ator_id, ator, acao, alvo_tipo, alvo_id, origem)
  VALUES (pessoa.organizacao_id, pessoa.id, pessoa.nome, 'sessao.aberta', 'identidade', pessoa.id::text, ip);
  DELETE FROM sessoes WHERE expira_em < now() - interval '1 day';
  resultado := 'aberta'; RETURN NEXT;
END $$;

-- O código de vínculo: quem acabou de entrar no provedor com aquele sujeito e e-mail, e tem o código, liga a conta à
-- identidade e já sai com a sessão. Cinco erros e o código para de valer (a administração gera outro).
CREATE FUNCTION den_vincular(sujeito text, email_verificado text, org_apelido text, resumo_do_codigo text, resumo text, horas integer, ip inet)
  RETURNS TABLE (resultado text)
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = public
  AS $$
DECLARE
  achadas uuid[];
  pessoa identidades;
BEGIN
  SELECT array_agg(i.id) INTO achadas
    FROM identidades i JOIN organizacoes o ON o.id = i.organizacao_id
   WHERE i.tipo = 'pessoa' AND i.estado = 'ativa' AND o.estado = 'ativa' AND (org_apelido IS NULL OR o.apelido = org_apelido)
     AND i.externo_id IS NULL AND i.vinculo_resumo IS NOT NULL AND email_verificado IS NOT NULL AND lower(i.email) = lower(email_verificado);
  IF achadas IS NULL OR cardinality(achadas) <> 1 THEN
    resultado := 'sem_vinculo'; RETURN NEXT; RETURN;
  END IF;
  SELECT * INTO pessoa FROM identidades WHERE id = achadas[1] FOR UPDATE;
  IF pessoa.vinculo_tentativas >= 5 OR pessoa.vinculo_expira_em <= now() THEN
    resultado := 'vencido'; RETURN NEXT; RETURN;
  END IF;
  IF pessoa.vinculo_resumo <> resumo_do_codigo THEN
    UPDATE identidades SET vinculo_tentativas = vinculo_tentativas + 1 WHERE id = pessoa.id;
    INSERT INTO auditoria (organizacao_id, ator, acao, alvo_tipo, alvo_id, dados, origem)
    VALUES (pessoa.organizacao_id, pessoa.nome, 'identidade.vinculo_recusado', 'identidade', pessoa.id::text,
            jsonb_build_object('tentativa', pessoa.vinculo_tentativas + 1), ip);
    resultado := 'codigo_errado'; RETURN NEXT; RETURN;
  END IF;
  UPDATE identidades SET externo_id = sujeito, vinculo_resumo = NULL, vinculo_expira_em = NULL, vinculo_tentativas = 0, atualizada_em = now()
   WHERE id = pessoa.id;
  INSERT INTO auditoria (organizacao_id, ator_id, ator, acao, alvo_tipo, alvo_id, origem)
  VALUES (pessoa.organizacao_id, pessoa.id, pessoa.nome, 'identidade.vinculada', 'identidade', pessoa.id::text, ip);
  INSERT INTO sessoes (token_hash, identidade_id, organizacao_id, expira_em, origem)
  VALUES (resumo, pessoa.id, pessoa.organizacao_id, now() + make_interval(hours => horas), ip);
  INSERT INTO auditoria (organizacao_id, ator_id, ator, acao, alvo_tipo, alvo_id, origem)
  VALUES (pessoa.organizacao_id, pessoa.id, pessoa.nome, 'sessao.aberta', 'identidade', pessoa.id::text, ip);
  resultado := 'aberta'; RETURN NEXT;
END $$;
REVOKE ALL ON FUNCTION den_vincular(text, text, text, text, text, integer, inet) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION den_vincular(text, text, text, text, text, integer, inet) TO den_api;
