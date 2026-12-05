-- Cada processo do Den (cada cópia da API e de cada trabalhador, em qualquer máquina) diz a cada 10 segundos que está
-- vivo. A tela Instalação conta as cópias por aqui. Só a função escreve; quem lê é quem administra a plataforma.
CREATE TABLE processos (
  nome text NOT NULL CHECK (length(nome) BETWEEN 1 AND 60),
  maquina text NOT NULL CHECK (length(maquina) BETWEEN 1 AND 200),
  pid integer NOT NULL,
  detalhe text,
  iniciado_em timestamptz NOT NULL DEFAULT now(),
  visto_em timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (nome, maquina, pid)
);
ALTER TABLE processos ENABLE ROW LEVEL SECURITY;
ALTER TABLE processos FORCE ROW LEVEL SECURITY;
CREATE POLICY plataforma ON processos FOR SELECT TO den_api USING (den_plataforma());
GRANT SELECT ON processos TO den_api;

CREATE FUNCTION den_batimento(nome_do_processo text, nome_da_maquina text, numero integer, mais text)
  RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = public
  AS $$
    INSERT INTO processos (nome, maquina, pid, detalhe) VALUES (nome_do_processo, nome_da_maquina, numero, mais)
    ON CONFLICT (nome, maquina, pid) DO UPDATE SET visto_em = now(), detalhe = excluded.detalhe;
    -- Processo que não bate há um dia sai da lista.
    DELETE FROM processos WHERE visto_em < now() - interval '1 day';
$$;
REVOKE ALL ON FUNCTION den_batimento(text, text, integer, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION den_batimento(text, text, integer, text) TO den_api, den_trabalhador;
