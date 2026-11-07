# Arquitetura do Panthera Den

Identidade, governança e acesso privilegiado open source, sem nenhum componente pago, para pessoas, máquinas e agentes de IA.

## Princípios

1. **Projetos abertos sem alteração no core.** Keycloak, OpenFGA e os que vierem depois rodam como são. Tudo o que é nosso fica em volta, para as atualizações continuarem simples.
2. **O Den decide, os outros aplicam.** O login acontece no provedor de identidade e a pergunta "pode?" é respondida pelo motor de autorização. A API do Den não está no caminho de nenhum dos dois: se ela cair, ninguém deixa de entrar nem de ser autorizado. Ela é o plano de controle, não o caminho quente.
3. **Multi-tenant é a base, não um recurso.** Toda tabela carrega a organização, o banco recusa acesso fora dela (RLS forçado, valendo também para o dono das tabelas), e nenhuma rota aceita organização vinda do navegador.
4. **A célula é a unidade de escala e de falha.** Uma célula tem banco, provedor de identidade, motor de autorização, API e trabalhadores próprios. Crescer é acrescentar células, e uma célula com problema não leva as outras junto.
5. **Nada se perde entre sistemas.** Toda mudança que outro sistema precisa saber entra na tabela `saida` na mesma transação da mudança. O propagador entrega depois, em ordem por chave e de forma idempotente. Destino fora do ar atrasa a entrega, mas não perde nem duplica.
6. **Prazo vence no motor, não num agendador.** A concessão com prazo vai ao motor com a validade, e ele recusa depois do vencimento. O expirador só deixa o Den contando a mesma história e limpa o motor.
7. **Na dúvida, nega.** Sem resposta do motor, o acesso não vale. Sem sessão, nada aparece.
8. **Ninguém aprova o próprio acesso.** Quem pede, quem recebe e quem responde pela identidade não decidem. A regra está na API e no banco.
9. **Identidade que não é pessoa tem dono e prazo.** Máquina e agente sempre têm uma pessoa responsável. Agente de IA tem finalidade e vale no máximo 90 dias. Quem sai leva junto os agentes que agiam em nome dela.
10. **Trilha de auditoria só acrescenta.** Nada é editado nem apagado, e cada registro leva o resumo do anterior da mesma organização.
11. **IA só sugere.** Quando entrar, recomenda e explica, mas nunca concede acesso nem vê segredos.

## Componentes

```
navegador -> borda (Caddy) -> console e API do Den -> PostgreSQL da célula
                 |                                       |
                 |                               saída, na mesma transação
                 |                                       |
                 v                                       v
     provedor de identidade (Keycloak)     propagador -> motor de autorização (OpenFGA)
                                           expirador          ^
                                                              |
                                              sistemas perguntam "pode?"
```

| Parte | Tecnologia | Papel |
|---|---|---|
| **Borda** | Caddy | TLS, cabeçalhos de segurança e o que pode passar de cada serviço |
| **Provedor de identidade** | Keycloak | Login, senha, autenticador, passkey, OIDC e SAML, proteção contra força bruta |
| **Motor de autorização** | OpenFGA (modelo Zanzibar) | "Pode ou não pode", com a validade de cada acesso |
| **API e console** | FastAPI e React | Catálogo, pedidos, decisões, concessões, auditoria e organizações |
| **Banco** | PostgreSQL | Dados do Den com RLS, e bancos separados para o provedor e o motor |
| **Propagador** | Python | Entrega a saída ao motor, em ordem por chave |
| **Expirador** | Python | Vence as concessões e registra na auditoria |

| Projeto | Licença |
|---|---|
| Keycloak | Apache-2.0 |
| OpenFGA | Apache-2.0 |
| PostgreSQL | PostgreSQL License |
| Caddy | Apache-2.0 |

## Modelo de dados

- **Organização:** apelido, nome e célula.
- **Identidade:** pessoa, máquina ou agente. Pessoa tem e-mail e perfil (administração, aprovação, auditoria ou membro). Máquina e agente têm responsável. O vínculo com o provedor é o sujeito do login, preso à pessoa na primeira entrada por e-mail verificado; dali em diante vale o sujeito, não o e-mail.
- **Recurso e direito:** o que se pede. O direito diz se é privilegiado, se exige aprovação e o prazo máximo.
- **Pedido:** quem pede, para quem, o quê, por quanto tempo e por quê. Um pendente por identidade e direito.
- **Concessão:** o acesso vigente, com início, vencimento e revogação. Uma vigente por identidade e direito.
- **Saída:** o que precisa chegar ao motor.
- **Auditoria:** a trilha encadeada.

No motor, cada direito é um objeto `direito:<id>`, e quem tem o acesso é `titular` dele. A concessão com prazo vai com a condição `ate`, conferida contra a hora da pergunta (`infra/openfga/modelo.fga`).

## Escala

O desenho aguenta volume porque o que recebe a carga não é o Den:

| Caminho | Quem atende | Como cresce |
|---|---|---|
| Login | Keycloak | Mais nós do Keycloak na célula; sessões no banco do provedor |
| "Pode?" | OpenFGA | Sem estado: mais cópias, com cache de consulta ligado |
| Console e API | Den | Sem estado: mais processos por máquina (`DEN_PROCESSOS_DA_API`) e mais máquinas atrás da borda |
| Entrega e vencimento | Trabalhadores | Várias cópias ao mesmo tempo: cada uma trava o que pegou (`SKIP LOCKED`) |
| Dados | PostgreSQL da célula | Réplicas de leitura; mais organizações, mais células |

Decisões que valem para qualquer volume:

- **Página por chave, nunca por OFFSET:** a milésima página custa o mesmo que a primeira.
- **RLS por transação:** a organização vai em `set_config(..., true)`, que morre com a transação. Isso funciona com o PgBouncer em modo de transação, que é o que permite muitas cópias da API sem esgotar as conexões do banco.
- **Pedido de login sem escrita:** o estado do login em andamento vai cifrado num cookie de 10 minutos. Uma onda de logins não escreve nada no banco do Den até alguém voltar do provedor com um código válido.
- **Lote no motor:** o propagador entrega até 100 mudanças por chamada. Se o lote falha, separa e tenta uma por uma, para um item ruim não prender os outros.
- **Cadeia por organização:** a auditoria trava só a organização que está gravando. Uma organização grande não espera pelas outras.

Limites conhecidos:

- A cadeia de auditoria serializa as gravações de uma mesma organização. Serve para o que muda o catálogo e os acessos, que são poucas por segundo. Os eventos de login não entram nela: ficam nos eventos do provedor, e entram no Den por fluxo próprio numa fase seguinte.
- O roteador entre células (apelido para célula) ainda não existe. Hoje toda organização nasce na célula `c1`.
- O teste de carga fica para o fim, junto com a fase de escala.

## Ordem de construção

### Fase 0: a base

Escrita, e coberta por `testes/fase0/testar_base.py`:

- [x] Banco com RLS forçado em tudo o que é de organização, papéis separados para a API e os trabalhadores.
- [x] Entrada pela console via OIDC, com PKCE, estado e nonce, identificação conferida por inteiro.
- [x] Catálogo de identidades com pessoa, máquina e agente, responsável obrigatório e prazo do agente.
- [x] Recursos e direitos, com regra para acesso privilegiado.
- [x] Pedido, decisão com segregação e concessão com prazo, com chave de idempotência.
- [x] Entrega ao motor de autorização pela saída, em ordem por chave, com nova tentativa.
- [x] Vencimento no motor e no Den.
- [x] Suspender e desligar retiram os acessos, e suspendem os agentes de quem saiu.
- [x] Auditoria encadeada, com conferência na tela.
- [x] Instalação com um comando, segredos por serviço e serviços sem privilégio no systemd.

Pendências de segurança antes de qualquer dado real:

- Exigir o autenticador para todas as pessoas no fluxo de login do provedor. Hoje só a primeira pessoa administradora é obrigada.
- TLS entre os componentes da célula. Hoje falam em 127.0.0.1 e na rede interna do Docker, sem cifra.
- Backup cifrado do banco da célula, com conferência de restauração.
- Âncora externa da cadeia de auditoria: quem tem o banco inteiro consegue refazer a cadeia, então o resumo precisa sair da célula de tempos em tempos.
- Limite de requisições na borda.
- A API de verificação para sistemas da organização, com chave por organização. Hoje os testes perguntam direto ao motor.

### Fase 1: acesso privilegiado (PAM)

- OpenBao como cofre, com segredos dinâmicos e rotação.
- Warpgate na frente de SSH, RDP, Kubernetes e bancos, com gravação de sessão e sem revelar a senha.
- O acesso privilegiado aprovado no Den abre a sessão no bastion pelo tempo concedido.

### Fase 2: governança (IGA)

- midPoint para conectores e provisionamento.
- Entrada, mudança e saída vindas do RH (SCIM).
- Revisões periódicas de acesso e segregação de funções.

### Fase 3: máquinas e agentes

- SPIRE para identidade de workloads e step-ca para certificados curtos.
- Gateway para ferramentas MCP, com token exchange (RFC 8693): o agente age em nome de alguém e a auditoria guarda os dois.
- Inventário de contas e chaves esquecidas na nuvem.

### Fase 4: IA que sugere

- Papéis sugeridos a partir dos acessos reais, prioridade na revisão e explicação de cada acesso.

### Fase 5: escala

- Kubernetes com CloudNativePG, PgBouncer e réplicas.
- Roteador de células e mais de uma célula.
- Teste de carga.
