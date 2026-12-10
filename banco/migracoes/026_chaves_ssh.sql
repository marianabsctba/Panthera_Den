-- Chave SSH da própria conta no cofre. Com a credencial no cofre (alvo_autenticacao 'senha'), ela pode ser a senha ou
-- a chave privada da conta: o bastion entra com ela, a retirada a entrega, e o Den a troca no authorized_keys.
ALTER TABLE recursos ADD COLUMN alvo_credencial text NOT NULL DEFAULT 'senha' CHECK (alvo_credencial IN ('senha', 'chave_ssh'));
ALTER TABLE recursos ADD CONSTRAINT chave_ssh_no_cofre CHECK (alvo_credencial = 'senha'
  OR (alvo_protocolo IS NOT DISTINCT FROM 'ssh' AND alvo_autenticacao = 'senha'));
-- A parte pública da chave do cofre (não é segredo): a descoberta separa as chaves conhecidas das que ninguém gerencia.
ALTER TABLE recursos ADD COLUMN alvo_chave_publica text CHECK (length(alvo_chave_publica) <= 16384);
GRANT UPDATE (alvo_chave_publica) ON recursos TO den_trabalhador;
