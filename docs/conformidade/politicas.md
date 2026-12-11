# Políticas

Primeiro, o que o Den **aplica sozinho** (a política está no código e é conferida pelos testes). Depois, **modelos** das políticas escritas que a auditoria pede, para a organização adaptar, aprovar e revisar uma vez por ano.

## Aplicadas pelo Den

| Política | Valor | Onde muda |
|---|---|---|
| Senha | 12+ caracteres, maiúscula, minúscula e número, diferente do nome e do e-mail e das 5 últimas | `infra/configurar_provedor.py` (aplicada em toda subida) |
| Bloqueio | 10 erros bloqueiam por 30 minutos | idem |
| Segundo fator | Obrigatório (TOTP ou passkey) desde a primeira entrada | idem (`CONFIGURE_TOTP` como ação padrão) |
| Sessão ociosa | 15 minutos, na console e no provedor | `DEN_SESSAO_OCIOSA_MINUTOS` no `.env` (1 a 480) |
| Sessão máxima | 10 horas | `HORAS_DE_SESSAO` na API |
| Acesso privilegiado | Sempre com aprovação, no máximo 12 horas | restrição no banco (`direitos`) |
| Aprovação | Ninguém aprova o próprio pedido nem a própria retirada | restrições no banco e na API |
| Senhas de servidor | Troca a cada 30 dias (ajustável por recurso, 1 a 365) e depois de cada uso | tela Recursos e direitos |
| Retenção | Trilha e gravações para sempre; eventos do provedor 1 ano | `infra/configurar_provedor.py` |
| Cópia | Diária, cifrada e assinada; ensaio de volta mensal | `infra/servicos.sh` |

## Modelos para a organização

### Controle de acesso

1. Todo acesso a sistema do escopo é pedido no Den, com motivo e prazo, e aprovado por quem responde pelo sistema.
2. Acesso privilegiado é temporário (até 12 horas) e acontece pelo bastion, com gravação. Senha de conta compartilhada só por retirada, com controle duplo.
3. Ninguém acumula direitos em conflito (ver regras de segregação). Exceção só com registro e prazo.
4. Os acessos são revistos a cada 6 meses (privilegiados a cada 3), em campanha no Den. Quem não responde no prazo perde o acesso.
5. No desligamento, RH avisa no mesmo dia e quem administra desliga a pessoa no Den, que tira todos os acessos.
6. Contas sem uso por 90 dias são suspensas.

### Autenticação

1. Toda pessoa usa conta própria, com segundo fator. Contas compartilhadas não entram na console.
2. Senha segue a política do provedor; senha temporária é trocada na primeira entrada.
3. Máquinas e aplicações usam credencial de máquina ou chave de API com dono, guardada no cofre; chave parada há 90 dias é revogada.

### Registro e monitoramento

1. A trilha do Den é enviada ao SIEM em tempo real e revista todo dia útil.
2. A cadeia da trilha é conferida pelo menos uma vez por mês (tela Auditoria ou Conformidade) e a cada auditoria.
3. Registros ficam pelo menos 12 meses, 3 deles disponíveis na hora.

### Criptografia e chaves

1. Segredos só no cofre do Den, aberto por HSM.
2. A chave privada da cópia de segurança fica fora do servidor, com duas pessoas responsáveis.
3. Algoritmos e TLS conforme [criptografia.md](criptografia.md); onde o contrato pede, a instalação roda com `DEN_FIPS=sim`.

### Continuidade

1. A cópia diária é acompanhada na tela Instalação; falha é tratada como incidente.
2. O ensaio de volta mensal é conferido; uma vez por ano, a restauração é feita de verdade num ambiente separado.
