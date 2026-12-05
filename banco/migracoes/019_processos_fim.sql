-- O processo que termina direito tira a si mesmo da lista: a tela Instalação não conta como viva a cópia que acabou de
-- ser reiniciada. Quem cai sem avisar sai sozinho em 30 segundos (o batimento para).
CREATE FUNCTION den_batimento_fim(nome_do_processo text, nome_da_maquina text, numero integer)
  RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = public
  AS $$ DELETE FROM processos WHERE nome = nome_do_processo AND maquina = nome_da_maquina AND pid = numero $$;
REVOKE ALL ON FUNCTION den_batimento_fim(text, text, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION den_batimento_fim(text, text, integer) TO den_api, den_trabalhador;
