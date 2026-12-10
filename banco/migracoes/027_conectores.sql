-- Conectores novos:
--   aplicação web (protocolo web), atrás do bastion por HTTP, com o login dela (Basic) preenchido pelo Den;
--   SQL Server e Oracle, bancos fora do bastion (o bastion não fala esses protocolos), com troca, descoberta e retirada;
--   equipamento de rede com Cisco IOS ou IOS-XE (protocolo ios), atrás do bastion por SSH, com a troca da senha local.
ALTER TABLE recursos DROP CONSTRAINT recursos_alvo_protocolo_check;
ALTER TABLE recursos ADD CONSTRAINT recursos_alvo_protocolo_check CHECK (alvo_protocolo IN (
  'ssh', 'rdp', 'postgres', 'mysql', 'kubernetes', 'ad', 'aws', 'web', 'sqlserver', 'oracle', 'ios'));

ALTER TABLE recursos DROP CONSTRAINT protocolo_do_tipo;
ALTER TABLE recursos ADD CONSTRAINT protocolo_do_tipo CHECK (alvo_protocolo IS NULL
  OR (tipo = 'servidor' AND alvo_protocolo IN ('ssh', 'rdp'))
  OR (tipo = 'banco' AND alvo_protocolo IN ('postgres', 'mysql', 'sqlserver', 'oracle'))
  OR (tipo = 'cluster' AND alvo_protocolo = 'kubernetes')
  OR (tipo = 'diretorio' AND alvo_protocolo = 'ad')
  OR (tipo = 'nuvem' AND alvo_protocolo = 'aws')
  OR (tipo = 'aplicacao' AND alvo_protocolo = 'web')
  OR (tipo = 'rede' AND alvo_protocolo = 'ios'));

-- O endereço da aplicação web, como o navegador o abriria (o bastion fala com ele por dentro).
ALTER TABLE recursos ADD COLUMN alvo_url text CHECK (length(alvo_url) <= 2048 AND alvo_url ~ '^https?://[A-Za-z0-9.:_\[\]-]+(/[^\s]*)?$');
ALTER TABLE recursos ADD CONSTRAINT url_so_na_web CHECK ((alvo_url IS NULL) = (alvo_protocolo IS DISTINCT FROM 'web'));

ALTER TABLE recursos DROP COLUMN rotaciona;
ALTER TABLE recursos ADD COLUMN rotaciona boolean GENERATED ALWAYS AS (
  alvo_protocolo IN ('ssh', 'postgres', 'mysql', 'ad', 'aws', 'sqlserver', 'oracle', 'ios')
  OR (alvo_protocolo = 'rdp' AND alvo_porta_winrm IS NOT NULL)) STORED;

-- No equipamento de rede, a descoberta mostra também o enable secret: um segredo que leva qualquer conta ao modo privilegiado.
ALTER TABLE contas_descobertas DROP CONSTRAINT contas_descobertas_tipo_check;
ALTER TABLE contas_descobertas ADD CONSTRAINT contas_descobertas_tipo_check CHECK (tipo IN ('usuario', 'papel', 'conta_de_servico', 'grupo', 'segredo'));
