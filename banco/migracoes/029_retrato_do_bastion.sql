-- Em várias máquinas, o bastion roda em uma por vez (infra/cluster/vigia_do_bastion.py). A máquina que o está rodando
-- guarda aqui, a cada minuto, o retrato dele (o banco do Warpgate, as chaves e a configuração, sem as gravações, que
-- o arquivador já traz para o banco): a máquina que assumir a vez começa por ele. Só o administrador do banco lê.
CREATE TABLE retratos_do_bastion (
  id smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  maquina text NOT NULL,
  feito_em timestamptz NOT NULL DEFAULT now(),
  resumo text NOT NULL,
  conteudo bytea NOT NULL
);
REVOKE ALL ON retratos_do_bastion FROM PUBLIC;

-- Para a tela Instalação: em que máquina o bastion está e quando foi o último retrato (sem o conteúdo).
CREATE FUNCTION den_vez_do_bastion()
  RETURNS TABLE (maquina text, feito_em timestamptz)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_catalog
  AS $$
    SELECT maquina, feito_em FROM retratos_do_bastion WHERE den_plataforma()
$$;
REVOKE ALL ON FUNCTION den_vez_do_bastion() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION den_vez_do_bastion() TO den_api;
