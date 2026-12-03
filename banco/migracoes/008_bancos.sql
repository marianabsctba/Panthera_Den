-- Bancos de dados atrás do bastion (PostgreSQL e MySQL), com a senha no cofre e trocada pelo Den como a dos servidores.
ALTER TABLE recursos
  ADD COLUMN alvo_protocolo text CHECK (alvo_protocolo IN ('ssh', 'postgres', 'mysql')),
  -- O banco onde o Den entra para trocar a senha, e o que a pessoa vê no comando de conexão.
  ADD COLUMN alvo_banco text CHECK (alvo_banco ~ '^[A-Za-z0-9_$-]{1,63}$'),
  -- O bastion confere o certificado TLS do banco. Desligar só para banco com certificado próprio, sabendo o que é.
  ADD COLUMN alvo_conferir_certificado boolean NOT NULL DEFAULT true;

UPDATE recursos SET alvo_protocolo = 'ssh' WHERE alvo_host IS NOT NULL;

-- Atrás do bastion agora ficam servidor (por SSH) e banco (por PostgreSQL ou MySQL).
ALTER TABLE recursos
  DROP CONSTRAINT alvo_so_em_servidor,
  ADD CONSTRAINT protocolo_com_alvo CHECK ((alvo_host IS NULL) = (alvo_protocolo IS NULL)),
  ADD CONSTRAINT protocolo_do_tipo CHECK (alvo_protocolo IS NULL OR (tipo = 'servidor' AND alvo_protocolo = 'ssh')
                                          OR (tipo = 'banco' AND alvo_protocolo IN ('postgres', 'mysql'))),
  -- O bastion não tem chave para banco: entra sempre com a senha do cofre.
  ADD CONSTRAINT banco_por_senha CHECK (alvo_protocolo IS NULL OR alvo_protocolo = 'ssh' OR alvo_autenticacao = 'senha');

-- Sessão de banco não tem tela: a gravação é a lista das consultas, na ordem, com o tempo de cada uma.
ALTER TABLE gravacoes DROP CONSTRAINT gravacoes_formato_check;
ALTER TABLE gravacoes ADD CONSTRAINT gravacoes_formato_check CHECK (formato IN ('asciicast-v2', 'consultas-v1'));
