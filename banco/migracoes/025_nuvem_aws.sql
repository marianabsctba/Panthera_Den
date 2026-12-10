-- Contas da AWS. Um recurso do tipo "nuvem" com o protocolo "aws" é uma conta da AWS: o endereço é o da AWS
-- ("amazonaws.com") ou um endpoint próprio, o usuário é o do IAM cuja chave de acesso fica no cofre (e o Den troca), e o
-- papel, quando há, é o que o Den empresta por credenciais temporárias a quem tem o acesso aprovado.
ALTER TABLE recursos DROP CONSTRAINT recursos_alvo_protocolo_check;
ALTER TABLE recursos ADD CONSTRAINT recursos_alvo_protocolo_check CHECK (alvo_protocolo IN ('ssh', 'rdp', 'postgres', 'mysql', 'kubernetes', 'ad', 'aws'));

ALTER TABLE recursos DROP CONSTRAINT protocolo_do_tipo;
ALTER TABLE recursos ADD CONSTRAINT protocolo_do_tipo CHECK (alvo_protocolo IS NULL
  OR (tipo = 'servidor' AND alvo_protocolo IN ('ssh', 'rdp'))
  OR (tipo = 'banco' AND alvo_protocolo IN ('postgres', 'mysql'))
  OR (tipo = 'cluster' AND alvo_protocolo = 'kubernetes')
  OR (tipo = 'diretorio' AND alvo_protocolo = 'ad')
  OR (tipo = 'nuvem' AND alvo_protocolo = 'aws'));

ALTER TABLE recursos ADD COLUMN alvo_nuvem_conta text CHECK (alvo_nuvem_conta ~ '^[0-9]{12}$');
ALTER TABLE recursos ADD COLUMN alvo_nuvem_papel text CHECK (length(alvo_nuvem_papel) <= 600 AND alvo_nuvem_papel ~ '^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$');
ALTER TABLE recursos ADD CONSTRAINT nuvem_so_na_aws CHECK ((alvo_nuvem_conta IS NULL AND alvo_nuvem_papel IS NULL) OR alvo_protocolo IS NOT DISTINCT FROM 'aws');
ALTER TABLE recursos ADD CONSTRAINT aws_com_conta CHECK (alvo_protocolo IS DISTINCT FROM 'aws' OR alvo_nuvem_conta IS NOT NULL);
ALTER TABLE recursos ADD CONSTRAINT papel_da_conta CHECK (alvo_nuvem_papel IS NULL OR split_part(alvo_nuvem_papel, ':', 5) = alvo_nuvem_conta);

ALTER TABLE recursos DROP COLUMN rotaciona;
ALTER TABLE recursos ADD COLUMN rotaciona boolean GENERATED ALWAYS AS (
  alvo_protocolo IN ('ssh', 'postgres', 'mysql', 'ad', 'aws') OR (alvo_protocolo = 'rdp' AND alvo_porta_winrm IS NOT NULL)) STORED;

-- Acesso à conta da AWS que cai: o propagador nega no papel as sessões temporárias que a pessoa já recebeu.
ALTER TABLE saida DROP CONSTRAINT saida_tipo_check;
ALTER TABLE saida ADD CONSTRAINT saida_tipo_check CHECK (tipo IN (
  'autorizacao.conceder', 'autorizacao.retirar',
  'bastion.conceder', 'bastion.retirar',
  'provedor.bloquear', 'provedor.liberar',
  'nuvem.retirar'));
