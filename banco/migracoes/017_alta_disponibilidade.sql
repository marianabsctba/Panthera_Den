-- Alta disponibilidade: o que aconteceu com a célula (troca de banco, por exemplo) e o estado da réplica, para a tela
-- Instalação. É da instalação, não de uma organização: só quem administra a plataforma vê.
CREATE TABLE eventos_da_instalacao (
  id bigserial PRIMARY KEY,
  tipo text NOT NULL CHECK (tipo IN ('troca_de_banco')),
  quando timestamptz NOT NULL DEFAULT now(),
  detalhes jsonb NOT NULL DEFAULT '{}'
);
ALTER TABLE eventos_da_instalacao ENABLE ROW LEVEL SECURITY;
ALTER TABLE eventos_da_instalacao FORCE ROW LEVEL SECURITY;
CREATE POLICY plataforma ON eventos_da_instalacao FOR SELECT TO den_api USING (den_plataforma());
GRANT SELECT ON eventos_da_instalacao TO den_api;

-- A replicação vista do primário. A visão do PostgreSQL só mostra tudo para quem monitora; esta função mostra só o
-- que a tela precisa, e só para quem administra a plataforma.
CREATE FUNCTION den_estado_da_replicacao()
  RETURNS TABLE (no text, estado text, sincrona boolean, atraso_bytes bigint, atraso_segundos double precision)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_catalog
  AS $$
    SELECT application_name, state, sync_state IN ('sync', 'quorum'), pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn)::bigint,
           extract(epoch FROM replay_lag)
      FROM pg_stat_replication WHERE den_plataforma()
$$;
REVOKE ALL ON FUNCTION den_estado_da_replicacao() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION den_estado_da_replicacao() TO den_api;

