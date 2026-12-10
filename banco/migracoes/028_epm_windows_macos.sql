-- EPM no Windows e no macOS. A máquina diz a plataforma ao se registrar; a regra vale nas máquinas da mesma plataforma
-- (o comando do Windows começa pela unidade, C:\...; o do Linux e do macOS, por /).
ALTER TABLE estacoes ADD COLUMN plataforma text NOT NULL DEFAULT 'linux' CHECK (plataforma IN ('linux', 'macos', 'windows'));

-- A conta que pede, no Windows: a local (joao) ou a do domínio (EMPRESA\joao), sem espaços.
ALTER TABLE pedidos_de_elevacao DROP CONSTRAINT pedidos_de_elevacao_usuario_check;
ALTER TABLE pedidos_de_elevacao ADD CONSTRAINT pedidos_de_elevacao_usuario_check CHECK (
  usuario ~ '^[a-z_][a-z0-9_.-]{0,31}$' OR usuario ~ '^([A-Za-z0-9-]{1,15}\)?[A-Za-z0-9_][A-Za-z0-9_.-]{0,19}$');

-- O agente se apresenta e o Den precisa da plataforma da máquina antes de saber a organização.
DROP FUNCTION den_estacao(text);
CREATE FUNCTION den_estacao(resumo_da_credencial text)
  RETURNS TABLE (estacao_id uuid, organizacao_id uuid, nome text, desligada boolean, plataforma text)
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = public
  AS $$
BEGIN
  RETURN QUERY
    SELECT e.id, e.organizacao_id, e.nome, e.desligada_em IS NOT NULL, e.plataforma FROM estacoes e JOIN organizacoes o ON o.id = e.organizacao_id
     WHERE e.resumo = resumo_da_credencial AND o.estado = 'ativa';
  UPDATE estacoes e SET contato_em = now() WHERE e.resumo = resumo_da_credencial AND e.desligada_em IS NULL;
END $$;
REVOKE ALL ON FUNCTION den_estacao(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION den_estacao(text) TO den_api;
