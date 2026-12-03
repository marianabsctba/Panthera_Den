-- Área de trabalho remota (RDP) e clusters Kubernetes atrás do bastion.
ALTER TABLE recursos DROP CONSTRAINT recursos_tipo_check;
ALTER TABLE recursos ADD CONSTRAINT recursos_tipo_check CHECK (tipo IN ('aplicacao', 'servidor', 'banco', 'cluster', 'nuvem', 'rede'));

ALTER TABLE recursos DROP CONSTRAINT recursos_alvo_protocolo_check;
ALTER TABLE recursos ADD CONSTRAINT recursos_alvo_protocolo_check CHECK (alvo_protocolo IN ('ssh', 'rdp', 'postgres', 'mysql', 'kubernetes'));

-- Servidor entra por SSH ou RDP; banco, por PostgreSQL ou MySQL; cluster, pela API do Kubernetes.
ALTER TABLE recursos DROP CONSTRAINT protocolo_do_tipo;
ALTER TABLE recursos ADD CONSTRAINT protocolo_do_tipo CHECK (alvo_protocolo IS NULL
  OR (tipo = 'servidor' AND alvo_protocolo IN ('ssh', 'rdp'))
  OR (tipo = 'banco' AND alvo_protocolo IN ('postgres', 'mysql'))
  OR (tipo = 'cluster' AND alvo_protocolo = 'kubernetes'));

-- Só o SSH entra por chave do bastion. RDP entra com a senha do cofre; o cluster, com o token de conta de serviço do cofre.
ALTER TABLE recursos DROP CONSTRAINT banco_por_senha;
ALTER TABLE recursos ADD CONSTRAINT chave_so_no_ssh CHECK (alvo_protocolo IS NULL OR alvo_protocolo = 'ssh' OR alvo_autenticacao = 'senha');

-- Gravação de área de trabalho (quadros da tela) e de cluster (as chamadas à API).
ALTER TABLE gravacoes DROP CONSTRAINT gravacoes_formato_check;
ALTER TABLE gravacoes ADD CONSTRAINT gravacoes_formato_check CHECK (formato IN ('asciicast-v2', 'consultas-v1', 'tela-v1', 'kubernetes-v1'));
