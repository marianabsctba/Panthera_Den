-- Contas do Active Directory. Um recurso do tipo "diretorio" é uma conta do domínio: o endereço é o controlador de
-- domínio (LDAPS, porta 636), o usuário é a conta, e a senha fica no cofre. Não passa pelo bastion: a conta é usada fora
-- dele (entrar num Windows do domínio, um serviço, um console). O Den troca a senha dela com a própria senha atual e
-- descobre, pelo mesmo caminho, as contas privilegiadas do domínio.
ALTER TABLE recursos DROP CONSTRAINT recursos_tipo_check;
ALTER TABLE recursos ADD CONSTRAINT recursos_tipo_check CHECK (tipo IN ('aplicacao', 'servidor', 'banco', 'cluster', 'segredo', 'diretorio', 'nuvem', 'rede'));

ALTER TABLE recursos DROP CONSTRAINT recursos_alvo_protocolo_check;
ALTER TABLE recursos ADD CONSTRAINT recursos_alvo_protocolo_check CHECK (alvo_protocolo IN ('ssh', 'rdp', 'postgres', 'mysql', 'kubernetes', 'ad'));

ALTER TABLE recursos DROP CONSTRAINT protocolo_do_tipo;
ALTER TABLE recursos ADD CONSTRAINT protocolo_do_tipo CHECK (alvo_protocolo IS NULL
  OR (tipo = 'servidor' AND alvo_protocolo IN ('ssh', 'rdp'))
  OR (tipo = 'banco' AND alvo_protocolo IN ('postgres', 'mysql'))
  OR (tipo = 'cluster' AND alvo_protocolo = 'kubernetes')
  OR (tipo = 'diretorio' AND alvo_protocolo = 'ad'));
