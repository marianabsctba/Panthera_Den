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
| **Bastion** | Warpgate | SSH, bancos e Kubernetes com sessão gravada; papel com validade por acesso privilegiado |
| **Cofre** | OpenBao | Senhas dos servidores que não aceitam chave; o Den só grava e o bastion só lê |
| **API e console** | FastAPI e React | Catálogo, pedidos, decisões, concessões, auditoria e organizações |
| **Banco** | PostgreSQL | Dados do Den com RLS, e bancos separados para o provedor e o motor |
| **Propagador** | Python | Entrega a saída ao motor, ao bastion e ao provedor, em ordem por chave |
| **Expirador** | Python | Vence as concessões e registra na auditoria |

| Projeto | Licença |
|---|---|
| Keycloak | Apache-2.0 |
| OpenFGA | Apache-2.0 |
| Warpgate | Apache-2.0 |
| OpenBao | MPL-2.0 |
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

- TLS entre os componentes da célula. Hoje falam em 127.0.0.1 e na rede interna do Docker, sem cifra.
- Backup cifrado do banco da célula, com conferência de restauração.
- Âncora externa da cadeia de auditoria: quem tem o banco inteiro consegue refazer a cadeia, então o resumo precisa sair da célula de tempos em tempos.
- Limite de requisições na borda.

### Fase 1: acesso privilegiado (PAM)

Concluída, e coberta por `testes/fase1/testar_acesso_privilegiado.py`:

- [x] Autenticador obrigatório para toda conta nova no provedor, e passkeys liberadas.
- [x] Criar pessoa no Den abre a conta no provedor, com senha temporária mostrada uma vez e trocada na primeira entrada.
- [x] Suspender e desligar bloqueiam a conta e derrubam as sessões no provedor, menos quando a pessoa continua ativa em outra organização.
- [x] Chave de API por organização e a pergunta "pode?" (`POST /api/v1/verificar`), respondida pelo motor.
- [x] Servidor atrás do bastion: vira alvo, e o bastion entra com chave própria, sem senha do servidor no Den.
- [x] Acesso privilegiado aprovado vira papel com validade no bastion; revogação e vencimento tiram o papel e derrubam a sessão aberta.
- [x] SSH pelo bastion exige aprovação no navegador, com o login do provedor e o autenticador.
- [x] Sessões dos servidores na console, filtradas pela organização, com opção de derrubar.
- [x] Cofre (OpenBao) para servidor que só aceita senha: gravada uma vez pela console, guardada em `den/<organização>/<servidor>`, lida pelo bastion na hora de entrar.
- [x] Duas credenciais no cofre, por AppRole: a do Den só grava e apaga, a do bastion só lê, e nenhuma lista. A do bastion ainda é presa ao caminho `den/` do lado do bastion.
- [x] Cofre destranca sozinho ao reiniciar.
- [x] Gravações arquivadas no Den (`den_trabalhador.arquivador`): compactadas, sem UPDATE nem DELETE no banco, com o SHA-256 na trilha encadeada e conferido a cada vez que alguém assiste. O bastion apaga as dele depois de 30 dias; o Den guarda a sua para sempre.
- [x] Rotação das senhas de servidor (`den_trabalhador.rotacionador`, `testes/fase1/testar_rotacao.py`): depois de cada uso, por prazo e na hora. A troca é feita por SSH com o `passwd`, com a senha atual, sem root nem agente, conferindo a chave do servidor contra a que o bastion conhece. A senha nova vai primeiro para o cofre como "em troca", depois para o servidor, é conferida entrando com ela e só então vira a senha do cofre: se cair no meio, a próxima volta descobre qual vale. O rotacionador tem login próprio no cofre, o único que lê e grava.
- [x] Bancos atrás do bastion (`testes/fase1/testar_bancos.py`): PostgreSQL na porta 55432 e MySQL na 33306, com a senha do cofre. No PostgreSQL a entrada é aprovada no navegador, como no SSH. O MySQL não tem como mostrar o aviso de aprovação, então a pessoa gera na console um bilhete do bastion: só dela, só naquele banco, 15 minutos para começar e 5 conexões, apagado quando o acesso cai. O Den não guarda o bilhete. A gravação de banco é a lista das consultas (`consultas-v1`), arquivada e conferida como a de terminal. A troca da senha entra com a própria conta e a senha atual: no PostgreSQL a senha nova já sai cifrada em SCRAM, então não aparece na rede nem no registro do banco; no MySQL vai pelo `ALTER USER CURRENT_USER() ... REPLACE`.
- [x] RDP e Kubernetes atrás do bastion (`testes/fase1/testar_rdp_kubernetes.py`). RDP na porta 13389 (a 3389 é a do próprio Windows): o cliente de área de trabalho remota não mostra aviso de aprovação, então a console entrega um arquivo `.rdp` com um bilhete dentro, e o bastion entra no destino com a senha do cofre. Kubernetes na 6443, com certificado próprio do Den para o nome da instalação: a console gera a chave na hora, o bastion assina o certificado com a autoridade dele, e o kubeconfig confia no certificado do bastion, sem desligar a conferência. O certificado tem o recurso no rótulo e é revogado quando o acesso cai; o papel com validade é o que deixa entrar. O bastion fala com o cluster usando o token da conta de serviço, guardado no cofre.
- [x] Gravação de área de trabalho (`tela-v1`) e de cluster (`kubernetes-v1`). A de tela são os quadros PNG com posição e tempo, tocados num canvas na console; teclas e cliques ficam de fora, como a entrada do terminal. A de cluster é cada chamada à API (método, caminho e resposta), sem os corpos, porque a resposta de um `kubectl get secret` traz o segredo. A sessão do cluster fica aberta enquanto o acesso vale e é arquivada quando cai.
- [x] Descoberta de contas privilegiadas (`den_trabalhador.descobridor`, `testes/fase1/testar_descoberta.py`). Uma varredura por dia em cada servidor Linux, banco e cluster com credencial no cofre, e na hora quando alguém pede. O descobridor tem login próprio no cofre, só de leitura, entra com a mesma credencial que o bastion usa e não muda nada no destino: no Linux lê `/etc/passwd`, `/etc/group` e as chaves autorizadas que a conta consegue ler; no PostgreSQL, `pg_roles`; no MySQL, `mysql.user` (a conta precisa de SELECT nessa tabela); no Kubernetes, as ligações a cluster-admin, admin e edit. As contas são guardadas por destino (protocolo, endereço e porta), então dois recursos no mesmo servidor veem a mesma lista. Gerenciada é a conta que algum recurso da organização usa naquele destino; a decisão de ignorar, com motivo, fica até alguém voltar atrás; a conta que some do destino é marcada, não apagada.
- [x] Retirada de senha com controle duplo (`api/den_api/retirada.py`, `testes/fase1/testar_retirada.py`). Só quem tem acesso vigente ao recurso pede; quem decide nunca é quem pediu (regra na API e no banco); um índice único deixa a senha com uma pessoa por vez. A API ganhou um login próprio no cofre, só de leitura, usado só para mostrar a senha da retirada aprovada, e a resposta vai sem cache. Na devolução, no vencimento (expirador) e no encerramento, a troca entra na fila se a senha chegou a aparecer e o Den sabe trocar ali; no RDP e no cluster, a auditoria avisa para trocar à mão. O rotacionador não agenda nem executa troca de senha que está retirada.
- [x] Segredos para aplicações e CI/CD (`api/den_api/maquinas.py`, `testes/fase1/testar_segredos.py`). O segredo é um recurso do tipo `segredo`, nasce com o direito `leitura`, e o valor vai para `den/apps/<organização>/<segredo>` no cofre. A API lê ali com um login próprio que só alcança essa pasta, nunca a senha de um servidor. A máquina se apresenta com credencial própria (`den_maq_...`, só o resumo no banco, com prazo) ou pela federação: o Den confere a assinatura do token do provedor de CI pelas chaves públicas dele (descobertas pelo endereço do emissor), o emissor, o público e as regras (valor exato ou com `*`), e entrega um token HS256 de 15 minutos assinado com `DEN_CHAVE_DE_MAQUINAS`. A credencial e a federação são achadas por funções do banco antes de se saber a organização, como a chave de API. Em cada leitura o Den confere de novo que a máquina está ativa e que o acesso está vigente: revogar o acesso ou suspender a máquina corta até o token que ainda não venceu.
- [x] Análise de sessão em tempo real (`den_trabalhador.analista`, `testes/fase1/testar_analise.py`). A cada 3 segundos o analista lê o que é novo nas sessões abertas e nas que fecharam há pouco: no terminal, a saída da tela linha a linha, sem cores nem comandos de tela (o que se digita e não aparece, como a senha do sudo, fica de fora, como na gravação); no banco, cada consulta; no cluster, cada chamada como "MÉTODO caminho". Onde ele parou fica na tabela `analises`, então nada é lido nem alertado duas vezes, e a mesma regra a menos de 2 segundos na mesma sessão é um alerta só (o terminal repete o comando na linha do prompt e na saída). As regras são expressões regulares; as de fábrica valem em todas as organizações e cada uma desliga as dela; as da organização só valem nela. Os eventos só acrescentam, como a auditoria. Derrubar usa o bastion; revogar faz o mesmo caminho da revogação da console (motor e bastion avisados pela saída).
- [x] Integrações (`den_trabalhador.integrador`, `api/den_api/integracoes.py`, `testes/fase1/testar_integracoes.py`). Cada integração guarda a posição da trilha encadeada até onde entregou; o integrador manda em lotes de 200, na ordem, pelo menos uma vez, e quando o destino cai espera cada vez mais (até 10 minutos) e continua de onde parou. Cada evento leva o resumo dele e o do anterior. Syslog vai em CEF dentro de RFC 5424, com o tamanho antes de cada mensagem (RFC 6587), com TLS conferindo o certificado; HTTP vai em JSON com token Bearer ou no formato do coletor do Splunk; o webhook vai assinado com HMAC-SHA256, com o segredo gerado pelo Den. No Jira (API v3, token de API) e no ServiceNow (Table API, conta de integração), o Den confere se o chamado existe e está aberto antes de aceitar o pedido, e escreve no chamado (comentário no Jira, nota de trabalho no ServiceNow) o que acontece com aquele acesso; se o chamado falha no meio de um lote, o que já foi escrito não se repete. As credenciais ficam numa pasta própria do cofre, com um login que só lê ali. Sem resposta do ITSM, ou com ele desligado enquanto a regra exige chamado, o pedido não passa.
- [x] Privilégio mínimo nas máquinas, EPM (`api/den_api/epm.py`, `api/den_api/agente/den_agente.py`, `testes/fase1/testar_epm.py`). O agente é um arquivo Python só com a biblioteca padrão, servido pela própria API (`/api/v1/epm/agente`). Ele se registra com uma chave de instalação (`den_inst_...`, com prazo, para quantas máquinas forem) e fica com uma credencial só dele (`den_est_...`); o banco guarda só os resumos, achados por funções antes de se saber a organização. A cada 10 segundos busca a política e escreve `/etc/sudoers.d/zz-den-agente`, conferido pelo `visudo` antes de entrar e com as mesmas conferências da API refeitas no agente: caminho completo, argumentos sem a sintaxe do sudo (vírgula, dois-pontos, igual, aspas), `""` quando a regra não tem argumentos (no sudo, sem argumentos seria qualquer argumento), `NOEXEC` a não ser que a regra diga que o comando abre outros programas, e `NOTAFTER` com a data de fim em cada elevação aprovada, que o próprio sudo respeita mesmo sem o Den. O sudo grava cada uso em JSON num log só do agente, com a linha do sudoers que liberou; o agente lê a partir do último bloco completo (o sudo reescreve o fim do arquivo a cada evento), manda em lotes com o identificador do próprio sudo, e o Den não duplica. No modo aplicar, o agente tira dos grupos sudo, wheel e admin quem não é exceção, guarda de quem tirou, e nega tudo a essas contas antes das regras do Den, para a sessão aberta que ainda leva o grupo antigo. Quem pede pelo `den-elevar` é a conta que abriu a conexão no soquete local do agente (`SO_PEERCRED`), não o que ela escreve. Os eventos só acrescentam; cada uso, recusa, pedido e decisão vai para a trilha encadeada, e dela para o SIEM. Máquina desligada na console recebe 410 na volta seguinte: o agente devolve os grupos, apaga o arquivo e para.
- [x] EPM no Windows (`api/den_api/agente/den-agente.ps1`, servido em `/api/v1/epm/agente.ps1`, `testes/fase1/testar_epm_windows.py`) e no macOS (ramos do `den_agente.py`). A máquina diz a plataforma ao se registrar (`estacoes.plataforma`) e recebe só as regras do mesmo sistema (no Windows o comando começa pela unidade, `C:\...\programa.exe`, e a comparação não liga para maiúsculas). O agente do Windows roda como SYSTEM numa tarefa agendada que se reinicia sozinha, guarda a credencial em `C:\ProgramData\PantheraDen\privado` (só SYSTEM e administradores) e, para cada conta da máquina, registra a tarefa `\PantheraDen\elevar-<SID>`, que roda como SYSTEM e que só aquela conta dispara (descritor com `GRGX` para o SID dela). O `den-elevar` grava o pedido numa pasta onde a conta cria arquivos mas não troca a pasta; a tarefa confere que o arquivo é comum e é dela (o dono diz quem pede, não o conteúdo), refaz as conferências da API, procura a regra ou a elevação aprovada na política guardada, roda o programa direto (sem shell, sem janela, até 14 minutos) e devolve a saída num arquivo criado do zero. Cada uso e cada recusa vão para um log só do agente, mandado em lotes como no Linux. No modo aplicar, tira do grupo Administradores (`S-1-5-32-544`) as contas que não são exceção, nunca o Administrator embutido (RID 500) nem grupos. Os agentes falam com o Den por um nome só deles (`DEN_AGENTES_NOME`), onde a borda responde só `/api/v1/epm/*`. No macOS, o agente usa o `dseditgroup` no grupo admin, o `LOCAL_PEERCRED` no soquete e o launchd.
- [x] Contas do Active Directory (`den_trabalhador.troca_ad`, `testes/fase1/testar_ad.py`). A conta do domínio é um recurso do tipo `diretorio`, com o protocolo `ad`: não passa pelo bastion, a senha fica no cofre e sai pela retirada com controle duplo. A troca é por LDAPS (porta 636), com a própria conta e a senha atual, na operação de trocar senha do AD (apaga a antiga e grava a nova no `unicodePwd` numa mudança só), sem administrador do domínio; a nova só vale depois de abrir o domínio. A conta pode vir como `usuario`, `usuario@dominio` ou `DOMINIO\usuario`; só com o nome, o Den completa com o domínio que o controlador anuncia no RootDSE. A descoberta lê, com a mesma conta, quem está nos grupos de administração do domínio (Domain, Schema e Enterprise Admins, Group Policy Creator Owners, achados pelo RID, e os embutidos Administrators e Account, Server, Print e Backup Operators, pelo SID), também por grupo dentro de grupo (a regra em cadeia `1.2.840.113556.1.4.1941`), e marca ainda `adminCount`, conta de serviço com SPN (alvo de kerberoasting) e delegação sem restrição. O laboratório usa um controlador Samba AD (`den-lab-ad`, domínio `lab.den.test`), que fala o mesmo LDAP e Kerberos.
- [x] Contas locais do Windows (`den_trabalhador.troca_windows`, `testes/fase1/testar_windows.py`). O servidor RDP do catálogo ganha a porta do WinRM em HTTPS (`alvo_porta_winrm`, em geral 5986); com ela, a senha da conta, que o bastion usa no RDP e a retirada entrega, passa a ser trocada pelo Den, e a máquina entra na descoberta. A coluna gerada `rotaciona` diz num lugar só quem o Den troca sozinho. A troca entra por NTLM, com a própria conta, e usa o `ChangePassword` do provedor WinNT do ADSI (a mesma troca do Ctrl+Alt+Del, com a senha atual, sem outra conta de administrador). O script do PowerShell vai sem segredo nenhum, e as senhas seguem pela entrada padrão do comando, dentro do TLS: assim elas não aparecem na linha de comando nem no log de script block do Windows. A descoberta lê os membros dos grupos de administração da máquina pelo SID (Administrators, Account, Server, Print e Backup Operators, Hyper-V Administrators), inclusive contas e grupos do domínio, marca o Administrator embutido (RID 500) e as contas que rodam serviço ou tarefa agendada com senha guardada na máquina. O laboratório é uma VM Windows Server 2025 de avaliação no Hyper-V (`infra/laboratorio_windows/criar_vm.ps1`), sem clique: a resposta da instalação e o SetupComplete criam as contas, o WinRM com certificado próprio e o RDP, e o Windows repassa as portas 15986 e 23390 para ela, só para as redes do WSL.
- [x] Chaves SSH das contas (`den_trabalhador.troca`, `testes/fase1/testar_chaves_ssh.py`). No servidor SSH com a credencial no cofre, ela pode ser a chave privada da conta (`alvo_credencial = 'chave_ssh'`), em OpenSSH ou PEM sem frase; o Den guarda no banco só a parte pública (`alvo_chave_publica`), e a console mostra a impressão digital. O bastion recebe a chave como referência ao cofre (`/ssh/own-keys/reference`, rótulo `den-<recurso>`) e o alvo entra com ela; como o bastion guarda a parte pública que leu, depois de cada troca o Den importa de novo e passa o alvo para a nova. A troca gera um par Ed25519, põe a linha nova no `authorized_keys` entrando com a antiga, confere entrando com a nova, e com ela tira a linha antiga (o arquivo é reescrito no lugar, sem mudar dono nem permissões; as outras linhas ficam), e por fim confere que a antiga não entra mais. A chave "em troca" fica no cofre durante a troca, como a senha. Os scripts que vão ao servidor só levam chaves públicas. A descoberta lê o `authorized_keys` e o `authorized_keys2` de cada conta que consegue ler (ou pelo `sudo -n`, se a conta tiver sudo sem senha), com a impressão, o comentário e se a linha tem opções, e marca cada chave como do bastion, do cofre (qual recurso) ou desconhecida; na conta privilegiada, a desconhecida vira motivo.
- [x] Contas da AWS (`den_trabalhador.troca_aws`, `testes/fase1/testar_nuvem.py`). O recurso do tipo nuvem, protocolo `aws`, é uma conta da AWS (`alvo_nuvem_conta`), com o endereço da API (`amazonaws.com`, ou um endpoint próprio em HTTPS) e o usuário do IAM cuja chave de acesso fica no cofre (`chave_de_acesso` e a secreta no lugar da senha). Não passa pelo bastion. A troca é feita pelo próprio usuário: o IAM cria a chave nova, o Den a guarda como "em troca" antes de tudo, espera ela valer, e apaga a antiga com a nova; uma queda no meio não perde nenhuma das duas. Com um papel (`alvo_nuvem_papel`), quem tem o acesso aprovado pede em Meus servidores credenciais temporárias dele (`sts:AssumeRole`), pelo tempo que resta do acesso, de 15 minutos a 1 hora, com o e-mail como nome da sessão e `SourceIdentity`, que a sessão não consegue trocar e fica no CloudTrail; na AWS de verdade vem também o link da console (federação). Quando o acesso cai, por revogação ou vencimento, o propagador (`nuvem.retirar`, com o login só de leitura do cofre) grava no papel a política `den-revogacoes`, que nega tudo às sessões daquela pessoa emitidas até ali (`aws:TokenIssueTime` e `aws:SourceIdentity`); as negações com mais de 12 horas saem, porque nenhuma sessão de papel dura mais que isso. A descoberta lista usuários e papéis com AdministratorAccess, IAMFullAccess ou PowerUserAccess (também pelo grupo) ou com política própria de tudo, e marca chave ativa com mais de 90 dias e console sem MFA. O laboratório é o moto, emulador livre da AWS (`infra/laboratorio_nuvem`), que monta o cenário e só então liga a autenticação.
- [x] Conectores de aplicação web, SQL Server, Oracle e equipamento de rede (`den_trabalhador.troca_banco`, `den_trabalhador.troca_rede`, `testes/fase1/testar_conectores.py`, migração 027).
  - **Aplicação web** (tipo aplicação, protocolo `web`, `alvo_url`): um alvo HTTP do bastion. A borda abre uma porta só para ele (`DEN_APLICACOES_PORTA`, 8444), no mesmo nome da console, então a sessão do bastion vale nas duas (o cookie é do nome, não da porta); as telas do bastion caem em Meus servidores também ali. Quem tem o acesso abre `?warpgate-target=den-<id>` pelo botão da console, que liga o navegador ao bastion antes quando precisa. Esta versão do bastion não resolve referência ao cofre em cabeçalho, então o propagador lê a senha do cofre ao entregar o acesso e põe o `Authorization: Basic` no alvo; quando o último acesso cai, o cabeçalho sai do alvo, e a senha gravada de novo no cofre troca o cabeçalho na hora. A troca da senha da aplicação é manual.
  - **SQL Server e Oracle** (tipo banco): fora do bastion, que não fala TDS nem o protocolo do Oracle; o acesso é pela Retirada de senha, com controle duplo, e o Den troca a senha que foi vista. No SQL Server a conexão exige TLS (FreeTDS, com a autoridade do sistema e o nome conferidos quando o cadastro pede) e a troca é o `ALTER LOGIN` do próprio login com `OLD_PASSWORD`, montado pelo servidor (`QUOTENAME`); a descoberta precisa de `VIEW ANY DEFINITION`. No Oracle a troca vai no próprio login (a senha nova cifrada com a chave da sessão), com TCPS quando o cadastro pede a conferência; o serviço fica em `alvo_banco`, e a descoberta precisa de `SELECT_CATALOG_ROLE`.
  - **Equipamento de rede** (tipo rede, protocolo `ios`): um alvo SSH do bastion com a senha do cofre, com a sessão gravada como a de um servidor. A troca entra pela sessão interativa com a chave do equipamento que o bastion conhece, exige que a conta entre já com privilege 15 (o Den não guarda o enable secret), mantém o privilege da linha `username`, grava a configuração e confere que a nova entra e a antiga não; a senha nova é só de letras e números, porque o IOS trata `?` e espaço de outro jeito. A descoberta lista as contas locais (privilege 15 é privilegiada) e o enable secret, como segredo. O laboratório é um **simulador próprio** do dialeto do IOS (`infra/laboratorio_rede`), não um equipamento Cisco.
- [x] Sessão SSH de ponta a ponta (`testes/fase1/testar_sessao_gravada.py`): login no bastion pelo provedor, SSH aprovado no navegador, comando no servidor, revogação derrubando a sessão e a gravação assistida pela console.
- [x] Gravação na console em asciicast, só com a saída do terminal: o que a pessoa digita, como uma senha de sudo, fica de fora. Assistir fica na auditoria.

Decisões:

- **Usuário técnico no master:** a API de administração do Keycloak recusa token de conta de serviço do próprio reino (testado, inclusive com a ferramenta dele). O Den usa um usuário `den-contas` no reino master com só os papéis de gerenciar pessoas do reino do Den.
- **O bastion não aparece:** a parte web dele fica atrás da borda do Den, no mesmo endereço da console. A borda só deixa passar a API que o navegador usa (login e aprovação do SSH); qualquer endereço das telas dele, inclusive a de administração, cai na tela **Meus servidores** do Den, levando o pedido de aprovação que vem depois do `#`. O login no bastion é o mesmo do Den, então quem já entrou na console liga o navegador ao bastion sem digitar nada.
- **Um bastion por célula:** os alvos de cada organização têm nome próprio (`den-<id do recurso>`), e a console só mostra as sessões dos alvos da organização.
- **Mesmo usuário no bastion para a mesma pessoa:** quem está em duas organizações tem um usuário só lá, com os papéis de cada uma.

Limites:

- A mensagem que o bastion escreve no terminal do SSH sai em inglês: ela vem do Warpgate, que o Den não altera.
- A rotação cobre servidores Linux por SSH, Windows com WinRM, bancos PostgreSQL, MySQL, SQL Server e Oracle, equipamentos com IOS ou IOS-XE, contas do Active Directory e chaves de acesso da AWS. A senha da aplicação web é trocada à mão. O token do cluster fica no cofre, mas a troca é manual por enquanto, como a do Windows sem WinRM.
- No Windows, a conta que o Den troca precisa entrar pelo WinRM (grupo Administrators ou Remote Management Users) e estar numa política sem idade mínima de senha. Uma política de bloqueio por senha errada conta também as tentativas do Den: com a senha errada no cofre, a troca falha e tenta de novo com espera crescente, o que pode bloquear a conta se o limite for baixo. O WinRM entra por NTLM; Kerberos (máquina no domínio, sem NTLM) fica para depois.
- A conta do AD que o Den troca precisa estar numa política de senha sem idade mínima (no AD, uma política refinada para o grupo das contas gerenciadas): com a idade mínima de fábrica (1 dia), a segunda troca no mesmo dia é recusada. O AD aceita a senha antiga por 60 minutos em NTLM depois da troca (`OldPasswordAllowedPeriod`, para não derrubar sessões abertas); quem quer o corte na hora ajusta isso no controlador. A troca não confere a idade nem o histórico antes: a recusa do controlador aparece como o motivo da falha.
- O bilhete do RDP não passa pelo autenticador na hora da conexão, como o do MySQL: quem o gera já entrou na console com ele, e ele vale minutos e poucas conexões. O cliente precisa aceitar a conexão sem autenticação de rede (NLA), que o arquivo `.rdp` já desliga.
- A gravação de área de trabalho depende dos quadros que o bastion consegue decodificar: com a tela parada, ele grava poucos quadros. As gravações de tela ocupam mais espaço que as de terminal.
- Sessão do kubectl com `exec` ou `attach` também é gravada pelo bastion como terminal, mas o Den ainda arquiva só a lista de chamadas à API.
- O bastion confere o certificado TLS do banco. Banco com certificado próprio precisa da autoridade dele na confiança do bastion, ou do cadastro com a conferência desligada (fica marcado na auditoria). A troca de senha que o rotacionador faz direto no banco usa TLS quando o banco oferece, sem conferir o certificado.
- O bilhete do MySQL não passa pelo autenticador na hora da conexão: quem o gera já entrou na console com ele, e o bilhete vale minutos e poucas conexões.
- Na nuvem, só a AWS por enquanto (Azure e Google Cloud ficam para depois). O usuário do Den precisa de `iam:CreateAccessKey`, `DeleteAccessKey` e `ListAccessKeys` nele mesmo, de `sts:AssumeRole`, `sts:SetSourceIdentity`, `iam:GetRolePolicy` e `iam:PutRolePolicy` no papel, e de leitura do IAM para a descoberta; o papel precisa confiar nele. O link da console só existe na AWS de verdade. O moto do laboratório confere as chaves e as políticas, mas não avalia condições: lá a negação vale para todas as sessões do papel, e o teste confere o documento gravado. A descoberta não lê permissões por recurso (políticas de bucket, SCP, permission boundaries) nem o IAM Identity Center.
- A aplicação web só entra com login Basic (o bastion põe um cabeçalho); login por formulário, SAML ou OIDC da própria aplicação ainda não. A sessão web aparece na console, mas o bastion não grava o conteúdo das páginas. SQL Server e Oracle não têm sessão gravada (ficam fora do bastion), e o Oracle só confere certificado quando o servidor tem TCPS. No equipamento de rede, só o dialeto do IOS e IOS-XE (NX-OS, Junos e outros ficam para depois), e o teste usa o simulador do Den, não um equipamento de verdade.
- A chave SSH da conta é trocada só no `authorized_keys` de costume (`~/.ssh`): servidor com `AuthorizedKeysFile` em outro lugar ou com `AuthorizedKeysCommand` fica com a troca manual (o Den recusa a troca se a antiga continuar entrando). Certificados SSH e chaves com frase ainda não.
- A descoberta não alcança servidor que o bastion acessa por chave (o descobridor não tem a chave do bastion), nem Windows sem WinRM, nem contas que vêm de LDAP no Linux (só as de `/etc/passwd`). As regras do sudoers ainda não são lidas: o privilégio no Linux vem do uid 0 e dos grupos sudo, wheel, admin e root.
- O login do bastion no cofre lê toda a pasta `den/`, inclusive a dos segredos de aplicação: o bastion só busca o que um alvo dele referencia, e os alvos são criados pelo Den. Separar de vez exige a pasta de segredos em outro armazenamento do cofre.
- O token curto do Den não é revogável um a um antes dos 15 minutos; o que corta na hora é a máquina parada ou o acesso revogado, conferidos a cada leitura.
- A análise age depois do fato: derruba a sessão em segundos, mas o comando que disparou a regra já rodou. Bloquear antes exigiria o bastion parar cada comando para conferir, o que o Warpgate não faz. Regras sobre o terminal olham também a saída dos comandos: um `cat` de um script com `rm -rf /` dentro alerta como se fosse o comando.
- A sessão de área de trabalho (RDP) não é analisada: a gravação dela são imagens.
- O EPM cobre Linux com Python 3.9 e um sudo que grave o log em JSON no arquivo (testado no 1.9.16, do Debian 13; sudo antigo aparece como erro da máquina na console). No Windows, o programa roda fora da sessão da pessoa, como SYSTEM e sem janela: serve para instalar, mexer em serviço ou rodar uma ferramenta, não para abrir programa com tela; os programas que rodam qualquer outro (cmd, PowerShell, `rundll32`, `mshta`, `msiexec`...) nem viram regra, e os que mudam o sistema (`reg`, `net`, `icacls`...) entram com aviso. O agente vê as contas pelos perfis e pelas contas locais ativas: uma conta do domínio que nunca entrou na máquina ganha a tarefa na volta seguinte ao primeiro login. O macOS foi escrito pela documentação da Apple e do sudo, sem teste numa máquina de verdade. A regra vale para o sudo: quem já tem root por outro caminho (uid 0, senha do root, `su` com a senha de outra conta) fica fora dela, e o agente só conta as contas com uid 0, sem tirá-las. As regras que o próprio sudoers da máquina já tinha continuam valendo (o uso delas chega ao Den como sudo de fora); o agente só tira os grupos de administrador. O `NOEXEC` não segura programa estático nem o que escreve em arquivo como root (`tee`, `cp`): a regra que eleva um deles dá mais do que parece, e o Den avisa só nos que abrem shell. O pedido de elevação não tem controle duplo com a pessoa que pede, porque a conta Linux não está ligada a uma identidade do Den.
- O Den não abre chamado sozinho no ITSM: ele confere e comenta o chamado que a pessoa informa. As situações do ServiceNow que contam como fechado são as de fábrica (Closed, Canceled, Resolved, Review e as Closed *); um fluxo com nomes próprios precisa ajustar a lista em `den_trabalhador/itsm.py`.
- O cofre abre pelo HSM (veja Produção). No laboratório, o HSM é o SoftHSM, em software: a chave fica cifrada pelo PIN num volume da máquina, e o PIN está no `.env` do root. Isso tira a chave do arquivo de configuração e prova o caminho do PKCS#11, mas só um HSM de verdade (ou um KMS de nuvem) a tira da máquina.
- O token raiz do cofre fica no `.env` do root, para o instalador reaplicar a configuração. Em produção, revogue-o depois de instalar e gere outro pela chave de recuperação quando precisar.

### Fase 2: governança (IGA)

Concluída, e coberta por `testes/fase2/testar_governanca.py`:

- [x] Papéis como pacotes de direitos, manuais ou automáticos por área. Concessão que veio de papel sai quando o papel sai; a que veio de pedido fica.
- [x] Acesso privilegiado e acesso com prazo não entram em papel: esses só por pedido, com aprovação.
- [x] Área, cargo e gestor de cada pessoa. Entrada com os papéis da área, mudança de área trocando os papéis automáticos numa transação, saída tirando tudo (fase 0).
- [x] Segregação de funções preventiva: pedido, aprovação e papel conferem as regras antes de conceder. E a detectiva: a lista de quem já estava em conflito.
- [x] Revisões de acesso por campanha (todos os acessos, só os privilegiados ou um recurso), com revisor por gestor ou por responsável, motivo obrigatório para tirar, encerramento manual e pelo prazo, com a regra de quem não respondeu.
- [x] Tudo na trilha de auditoria.

Decisão:

- **A governança mora no Den, não no midPoint.** As regras (papéis, segregação, revisão) dependem do catálogo e das concessões que já estão no Den, com o mesmo isolamento por organização e a mesma entrega ao motor e ao bastion. O midPoint entra quando o Den precisar provisionar sistemas de fora (AD, ERP, SaaS): é a camada de conectores, não a de regras.

Ainda falta:

- Entrada, mudança e saída vindas do RH por SCIM, em vez da tela.
- Conectores para provisionar sistemas de fora (midPoint ou conectores próprios).
- Segregação entre papéis e regras com mais de dois direitos.
- Lembretes de revisão por e-mail.

### Fase 3: máquinas e agentes

- SPIRE para identidade de workloads e step-ca para certificados curtos.
- Gateway para ferramentas MCP, com token exchange (RFC 8693): o agente age em nome de alguém e a auditoria guarda os dois.
- Inventário de contas e chaves esquecidas na nuvem.

### Fase 4: IA que sugere

- Papéis sugeridos a partir dos acessos reais, prioridade na revisão e explicação de cada acesso.

### Produção

Em andamento, item a item:

- [x] Cópia de segurança e ensaio de restauração (`infra/copia.py`, `testes/producao/testar_copia.py`). A cópia leva os três bancos (`pg_dump` de cada um e os papéis), o retrato do Raft do cofre com a chave de abertura, o bastion (com o banco dele copiado pela própria SQLite, consistente mesmo rodando), a autoridade da borda e a configuração da instalação, com um manifesto: o SHA-256 de cada parte, as contagens e a cabeça da trilha de cada organização, com o estado dela (inteira, ou onde quebra). Sai em tar.gz cifrado para uma chave pública X25519 (HKDF e AES-256-GCM em pedaços de 1 MiB, com o número do pedaço no nonce e a marca do último autenticada): a máquina faz a cópia mas não a abre. O ensaio restaura em contêineres sem rede, ao lado da instalação, e confere que cada trilha voltou com a mesma cabeça e no mesmo estado, que o cofre abre com a chave da cópia e lê uma senha que o banco diz estar gravada, e que o banco do bastion está íntegro. A restauração faz o mesmo no lugar da instalação e sobe o resto pelo instalador. Cada cópia e cada ensaio ficam na tabela `copias`, que só quem administra a plataforma vê.
- [x] Alta disponibilidade (`testes/producao/testar_alta_disponibilidade.py`). Cada parte da célula aguenta perder um pedaço, com pedidos chegando:
  - **API e trabalhadores** em `DEN_COPIAS` cópias (padrão 2), cada uma uma unidade do systemd. A borda divide os pedidos entre as cópias da API e olha a saúde de cada uma a cada 3 s. Parar uma cópia é drenar: o systemd cria um arquivo de dreno, a saúde passa a dizer não, a borda a tira da roda, e só então o processo recebe o sinal para terminar. O `servicos.sh` atualiza uma cópia por vez. Os trabalhadores travam no banco o que cada um pega (SKIP LOCKED ou trava da linha), então duas cópias não fazem a mesma coisa duas vezes.
  - **Motor de autorização** em duas cópias (o estado dele é o banco), atrás de `127.0.0.1:8290` na borda.
  - **Banco** em dois nós (`infra/banco/no.sh`): o primário e uma reserva que recebe cada mudança por replicação em streaming (assíncrona por padrão; `DEN_BANCO_SINCRONO`, com `ANY 1 (den_banco_1, den_banco_2)`, liga a síncrona, sem perda nenhuma, ao custo de o primário esperar a reserva; ela ainda não foi ensaiada aqui). Quem usa o banco pelo Docker chega no primário pelo nome `banco-primario`, que vai junto com o papel; de fora, pela porta do primário. O vigia (`den-vigia-do-banco`) troca para a reserva quando o primário não responde por 20 s; a troca (`infra/trocar_banco.sh`) confere de novo que o primário não responde, isola o antigo, promove a reserva e reinicia os serviços na porta nova, em cerca de 10 s. A troca planejada põe o primário em só leitura e derruba as conexões abertas, espera a reserva alcançar o primário byte a byte e só então troca, sem perda; o provedor e o motor seguem de pé e reconectam sozinhos. O primário antigo nunca volta como primário: ao subir, ele confere que o outro nó é primário, apaga o próprio banco e copia o novo.
  - **Cofre** em três nós num cluster Raft, com a mesma chave de abertura. A borda (`127.0.0.1:8291`) manda tudo só ao nó ativo: o seguidor responde leituras com a cópia dele, que pode estar um instante atrás, e a primeira bateria com três nós pegou isso (uma senha apagada que ainda aparecia). Com um nó fora, os outros dois elegem um líder em cerca de 1 s, e a borda o acha na próxima olhada (3 s). O bastion também lê o cofre por esse endereço.
  - **Na console**, a tela **Instalação** mostra quantas cópias de cada parte estão de pé (cada processo bate no banco a cada 10 s e sai da lista ao terminar), os nós do banco com o atraso da reserva, os do cofre e os do motor, e a última troca do banco.
  - O teste derruba cada parte com pedidos chegando: as duas cópias da API (nenhum dos mais de mil pedidos falha), um propagador junto com um motor (a concessão chega pelo outro), o líder do cofre (a senha grava pelo novo líder), e o primário do banco (o vigia troca sozinho em menos de 30 s, sem perder nenhuma escrita confirmada), e no fim devolve o banco ao nó do começo com uma troca planejada.

- [x] Alta disponibilidade entre máquinas (`infra/cluster/`, `testes/producao/testar_cluster.py`). A célula aguenta perder uma máquina inteira, e uma rede partida não vira dois primários:
  - **Três votos.** Cada máquina roda um membro do **etcd** e um nó do **cofre**; a maioria decide (com três máquinas, uma pode cair). A terceira pode ser só testemunha (etcd e cofre, sem o resto), uma máquina pequena.
  - **Banco** com o **Patroni**: um PostgreSQL por máquina completa, e o primário é quem tem a chave no etcd. O primário que perde o etcd por 20 s se rebaixa sozinho; a reserva assume. A replicação é síncrona por padrão (`DEN_BANCO_SINCRONO=nao` desliga): a escrita só é confirmada depois de chegar à outra máquina, então a troca não perde nada; sem a reserva, o primário segue sozinho. Quem usa o banco recebe os nós todos (`host=m1,m2 target_session_attrs=read-write` no libpq e no pgx, `targetServerType=primary` no JDBC) e acha o primário sozinho; na troca, reconecta no novo. O nó que volta vira reserva pelo `pg_rewind`.
  - **Provedor de identidade** em duas cópias (uma por máquina completa), com o cache das sessões dividido entre elas (as cópias se acham pelo banco e falam com mTLS): quem entrou por uma máquina segue logado pela outra.
  - **Bastion** em uma máquina por vez (o estado dele é um SQLite): o vigia (`infra/cluster/vigia_do_bastion.py`) liga o bastion só na máquina que tem a vez no etcd, presa a um aluguel de 15 s renovado a cada 2 s. A máquina que perde o etcd por 8 s desliga o bastion antes de o aluguel vencer, então nunca há dois. A cada 30 s, o retrato do bastion (o banco dele, as chaves e a configuração, sem as gravações, que o arquivador já trouxe para o banco) vai para a tabela `retratos_do_bastion`, e a máquina que pegar a vez começa por ele. As sessões abertas na máquina que caiu caem junto; as gravações arquivadas ficam.
  - **TLS entre máquinas** por uma autoridade da célula: um certificado por máquina (etcd entre membros e para clientes, com certificado dos dois lados; banco; Patroni; cofre) e um para a porta web do bastion, que a borda de cada máquina confere.
  - **Borda** em cada máquina completa, com o mesmo certificado; um balanceador na frente (o da empresa) manda as pessoas à que responde, olhando `/api/saude`. A borda de cada máquina manda para a API e o provedor dela, para o nó ativo do cofre (de qualquer máquina) e para o bastion da máquina que tem a vez.
  - **Instalação:** `infra/cluster/subir.sh preparar` na máquina 1 gera os segredos, a autoridade e um pacote por máquina; em cada outra, `subir.sh juntar pacote-N.tar.gz`; depois `subir.sh` em todas. A configuração da célula vai pelo etcd: a máquina 1 a publica, e as outras a leem. A máquina 1 é onde ela muda.
  - **Na console**, a tela **Instalação** mostra os nós do banco do Patroni, os do cofre de todas as máquinas e em que máquina o bastion está, com a hora do último retrato.
  - O teste sobe três máquinas (contêineres com systemd e Docker próprios, cada um com o seu endereço, `testes/producao/maquinas/montar.sh`) e um balanceador, e, com escritas chegando: desliga de uma vez a máquina com o primário (a outra assume o banco, o cofre e o bastion, com o retrato; nenhuma escrita confirmada se perde, e quem estava logado continua); liga a máquina de volta (volta como reserva); isola da rede a máquina com o primário (ela se rebaixa sozinha, e em nenhum momento os dois nós aceitam escrita); devolve a rede; e desliga a testemunha (com duas de três, nada falha).

Limites da alta disponibilidade entre máquinas:

- O selo do cofre é a chave estática, levada no pacote de cada máquina. O HSM de rede (a biblioteca do fabricante em cada máquina) é o caminho para tirá-la do disco; o SoftHSM do laboratório não serve, porque o token dele mora numa máquina só.
- O SSH do bastion (porta 2232) e as portas dos bancos e do RDP só escutam na máquina que tem a vez: o balanceador precisa olhar a saúde dessas portas também, não só a da borda.
- Uma máquina nova (a quarta, ou uma que trocou de endereço) pede um `preparar` de novo e a troca dos membros do etcd e do Raft do cofre, que o instalador ainda não faz.
- A cópia de segurança (`infra/copia.py`) roda em cada máquina completa e copia o banco pelo nó daqui; a restauração ainda é a de uma máquina só.

Limites da alta disponibilidade numa máquina só:

- Numa máquina só, ela protege de processo, contêiner ou nó que cai, não da máquina que cai: para isso, a célula em várias máquinas (acima).
- O vigia do banco é um só e decide sozinho; ele vê o mesmo que o banco vê. Em várias máquinas, quem decide é o Patroni, pelo etcd.
- Com a replicação assíncrona (o padrão), a troca por queda perde o que o primário confirmou nos últimos instantes antes de cair e ainda não tinha chegado à reserva. Na máquina de teste, nenhuma escrita confirmada se perdeu, mas isso não é garantia; a síncrona é.
- O provedor de identidade (Keycloak) e o bastion (Warpgate) seguem em uma cópia numa máquina só. Se um deles cai, o Docker o sobe de novo em segundos, mas nesse tempo não se entra na console nem se abre sessão nova. Em várias máquinas, o provedor roda em duas e o bastion tem reserva.
- A borda é uma só: é a porta de entrada da máquina.
- [x] HSM (`infra/selo_do_cofre.py`, `infra/cofre/Dockerfile`, `testes/producao/testar_hsm.py`). O cofre abre por uma chave AES-256 que mora num HSM, falada por PKCS#11: o HSM a cria como não exportável, e o OpenBao só pede a ele que cifre e decifre a chave raiz. Desde o OpenBao 2.7 o PKCS#11 é um plugin à parte: a imagem do cofre do Den é a oficial mais o plugin `openbao-plugin-kms-pkcs11` (versão fixa, baixado do repositório do OpenBao e conferido pelo SHA-256 publicado), o `gcompat` (o plugin é feito para glibc, a imagem é Alpine) e o SoftHSM do laboratório. Os três nós usam o mesmo token, como usariam um HSM de rede. O PIN entra pelo ambiente do contêiner, nunca no arquivo de configuração. Um HSM de verdade entra por `DEN_HSM_LIB` (a biblioteca do fabricante, montada no contêiner), `DEN_HSM_TOKEN`, `DEN_HSM_CHAVE` e `DEN_HSM_PIN`; a chave é criada por quem administra o HSM, com as ferramentas dele. A instalação que já existia passa da chave estática para o HSM sem parar o Den: cada seguidor sobe com os dois selos e recebe a chave de recuperação com `-migrate`, o ativo para por alguns segundos, um nó com os dois selos é eleito e faz a migração, e cada nó volta só com o HSM; antes e depois, uma cópia de segurança, e a chave estática sai do disco. A cópia deixa de levar a chave do cofre: a restauração e o ensaio usam o mesmo HSM. O teste confere a instalação e faz a migração inteira num cluster de rascunho de três nós.
- [x] Pentest da própria equipe e as correções ([docs/pentest-2026-12.md](pentest-2026-12.md)): varreduras, duas revisões de código focadas em ataque e um ataque automatizado que roda na bateria (`testes/producao/testar_seguranca.py`), com 22 achados corrigidos (dois críticos: tomada de conta entre organizações pelo provedor e a chave única do bastion). Um pentest de terceiros continua recomendado antes de produção.

Limites do HSM:

- O PIN do token fica no `.env` do root e no ambiente dos contêineres do cofre: quem é root na máquina chega à chave pelo HSM enquanto ele está ligado (não consegue copiá-la, mas consegue usá-la). Tirar isso pede o PIN fora da máquina, digitado na subida, ou um HSM que autentique a máquina por outro meio.
- Ensaiei só com o SoftHSM. A documentação do OpenBao testa o plugin com Securosys, Utimaco, DuoKey e Nitrokey; com outro fabricante, vale um ensaio antes.
- A migração pede a chave de recuperação do cofre (o `cofre-recuperacao.json`) só naquela hora, e uma parada de alguns segundos nas escritas do cofre, enquanto o Raft elege o nó que migra.
- As cópias feitas antes da migração levam a chave estática dentro delas, cifrada: abrem do jeito antigo. As novas só abrem com o mesmo HSM; se a chave do HSM se perder, nem a cópia traz o cofre de volta (é o que a documentação do OpenBao avisa).
- [x] Prontidão para auditoria (`api/den_api/conformidade.py`, `web/src/telas/Conformidade.tsx`, `docs/conformidade/`, `testes/producao/testar_conformidade.py`). A tela Conformidade avalia na hora cada controle que o Den cobre da ISO 27001:2022, do SOC 2 e do PCI DSS 4.0.1, com a referência de cada norma: o segundo fator de cada pessoa (perguntado ao provedor), contas sem entrada há 90 dias (pela trilha, com índice só das entradas), desligados com acesso vigente, privilégio sem prazo, conflitos de segregação, a última revisão encerrada (6 meses), retiradas, chaves de API paradas, senhas fora do prazo e trocas que falharam, contas privilegiadas descobertas sem decisão, estações fora do modo aplicar, a cadeia da trilha conferida inteira, gravações, o SIEM em dia e, para a plataforma, a cópia e o ensaio. O relatório (JSON ou CSV) leva o topo da trilha e entra nela com o SHA-256 do arquivo. Para o PCI DSS, a sessão da console cai com 15 minutos sem uso (`DEN_SESSAO_OCIOSA_MINUTOS`; o "visto" anda de 30 em 30 segundos para não gravar a cada pedido) e o provedor recebe a política em toda subida: senha com maiúscula, minúscula e número, bloqueio de 30 minutos depois de 10 erros, sessão ociosa igual à da console e eventos guardados por um ano. Com `DEN_FIPS=sim`, a borda roda com o módulo FIPS 140-3 do Go.

Limites da conformidade:

- O selo é da auditoria externa, da organização inteira; o Den é a parte de identidade, acesso e registro. O mapa diz o que fica com a organização.
- FIPS 140-3 só na borda. O resto depende do sistema em modo FIPS e, no provedor, das bibliotecas BouncyCastle FIPS, que a imagem não traz; a cópia usa X25519, que não é aprovado (ver `docs/conformidade/criptografia.md`).
- A conferência do segundo fator pergunta ao provedor conta por conta (8 de cada vez, até 2000): numa organização muito grande, a tela demora e o relatório diz quantas ficaram de fora.
- LGPD fica para depois: pede o registro do tratamento e o atendimento ao titular, que não são de identidade e acesso.
- [ ] Teste de carga, por último.

Limites da cópia: ela é diária (ou no horário escolhido), então o que aconteceu depois da última se perde num desastre; diminuir isso pede o arquivamento contínuo do banco (WAL), que vem com a alta disponibilidade. Os três bancos são copiados um depois do outro, cada um consistente em si, mas não no mesmo instante entre eles. A cópia não sai da máquina sozinha: levar para outro lugar (outro disco, outra região) é configuração de quem instala. A restauração no lugar da instalação foi ensaiada de ponta a ponta na instalação de laboratório (cópia, instalação apagada, restauração, bateria inteira de testes contra o que voltou). O primeiro ensaio pegou três coisas que o ensaio de lado não via, já corrigidas: a permissão de conectar no banco do Den, que é do banco e não das tabelas, não vinha no `pg_dump` (agora a cópia usa `--create`, e a conferência compara quem pode conectar em cada banco); o instalador rodado sem `--dominio` mudava o endereço da instalação (a restauração passa o da cópia); e a borda não relia o Caddyfile quando ele mudava (o instalador reinicia a borda quando o arquivo muda).

### Fase 5: escala

- Kubernetes com CloudNativePG, PgBouncer e réplicas.
- Roteador de células e mais de uma célula.
- Teste de carga.
