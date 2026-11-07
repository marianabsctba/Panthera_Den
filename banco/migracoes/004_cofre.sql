-- Credencial de servidor no cofre. O Den guarda só como o bastion entra e quando a senha foi gravada; a senha fica no cofre.
ALTER TABLE recursos
  ADD COLUMN alvo_autenticacao text NOT NULL DEFAULT 'chave' CHECK (alvo_autenticacao IN ('chave', 'senha')),
  ADD COLUMN credencial_gravada_em timestamptz,
  ADD CONSTRAINT senha_so_com_alvo CHECK (alvo_autenticacao = 'chave' OR alvo_host IS NOT NULL);
