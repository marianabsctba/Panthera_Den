# Panthera Den

Identidade, governança e acesso privilegiado (IAM, IGA e PAM) open source, para pessoas, máquinas e agentes de IA, sem nenhum componente pago.

**Powered by Mariana BS**

O Den guarda quem existe em cada organização, o que cada um pode pedir, quem aprovou e até quando o acesso vale. O login fica num provedor de identidade de verdade e a resposta "pode ou não pode" fica num motor de autorização feito para milhões de consultas: o Den decide e registra, e os dois aplicam. Tudo numa tela só, em português, com várias organizações isoladas na mesma instalação.

**Estado:** em construção. As fases 0 (a base), 1 (acesso privilegiado) e 2 (governança) estão prontas e testadas; as seguintes estão em [docs/arquitetura.md](docs/arquitetura.md).

## O que faz

**Identidades**
- Pessoas, máquinas e agentes de IA no mesmo catálogo. Máquina e agente sempre têm uma pessoa responsável, da mesma organização.
- Agente de IA sempre tem finalidade e prazo, de no máximo 90 dias.
- Suspender ou desligar alguém tira todos os acessos na hora, e os agentes de IA de quem saiu param junto.

**Acesso**
- Catálogo de recursos e direitos, com prazo máximo e regra de aprovação em cada direito.
- Acesso privilegiado sempre passa por aprovação e dura no máximo 12 horas.
- Quem pede, quem recebe e quem responde pela identidade não aprovam o próprio pedido.
- Acesso com prazo vence sozinho: o motor de autorização recusa depois do vencimento, mesmo que a retirada ainda não tenha chegado.
- Pedido repetido com a mesma chave não vira dois pedidos.

**Acesso privilegiado (PAM)**
- Servidor cadastrado no Den fica atrás do bastion, que entra nele com chave própria: a senha do servidor não circula.
- Servidor que só aceita senha: ela vai para o cofre uma vez, e o bastion a busca lá na hora de entrar. Ninguém a vê de volta, nem o Den.
- Rotação automática dessa senha: depois de cada uso (quando a janela de acesso fecha), a cada tantos dias e quando alguém pede. O Den troca no servidor, confere entrando com a nova e só então grava no cofre; se cair no meio, ninguém fica trancado do lado de fora.
- Bancos PostgreSQL e MySQL atrás do bastion, do mesmo jeito: a senha do banco fica no cofre, é trocada pelo Den com a própria conta (sem administrador do banco) e cada consulta fica gravada. No PostgreSQL a pessoa aprova a entrada na console; no MySQL, e em ferramentas gráficas, ela gera em **Meus servidores** um bilhete de uso curto, que cai junto com o acesso.
- Área de trabalho remota (RDP) e clusters Kubernetes atrás do bastion. No RDP, a pessoa baixa na console um arquivo `.rdp` com um bilhete de uso curto, e o bastion entra no Windows com a senha do cofre. No Kubernetes, ela baixa um kubeconfig com um certificado só dela, que deixa de valer quando o acesso cai; o token da conta de serviço fica no cofre. A tela do RDP e cada chamada à API do cluster ficam gravadas e tocam na console.
- Contas locais do Windows: no servidor RDP com a porta do WinRM, o Den troca a senha da conta pela própria conta, por HTTPS, sem a senha passar na linha de comando, e descobre quem administra a máquina (grupos de administração, o Administrator embutido, contas que rodam serviço).
- Contas do Active Directory: a senha da conta do domínio fica no cofre, sai pela retirada com controle duplo e é trocada pelo Den por LDAPS, com a própria conta (sem administrador do domínio), por prazo e depois de cada retirada.
- Chaves SSH: a chave privada da conta fica no cofre, o bastion entra com ela e a retirada a entrega com controle duplo. O Den troca a chave no `authorized_keys` da conta (põe a nova, confere, tira a antiga, sem mexer nas outras linhas), por prazo e depois de cada uso, e o bastion passa a usar a nova sozinho. A descoberta lê as chaves autorizadas das contas e aponta as que o Den não conhece.
- Contas da AWS: a chave de acesso de um usuário do IAM fica no cofre e o Den a troca pela própria chave (cria a nova, confere, apaga a antiga). Quem tem o acesso aprovado recebe na console credenciais temporárias de um papel, pelo tempo que resta do acesso, com o e-mail no CloudTrail (e o link da console da AWS); quando o acesso cai, o Den nega no papel as sessões que a pessoa já recebeu. A descoberta lista quem administra a conta (políticas de administração, também pelo grupo, política própria com tudo, papéis) e as chaves velhas e a console sem MFA.
- Aplicações web pelo bastion: quem tem o acesso aprovado clica em **Abrir a aplicação** em Meus servidores e entra nela já logado (o bastion põe o login da conta, que fica no cofre, em cada pedido), sem ver a senha e só enquanto o acesso vale. A aplicação abre numa porta própria do mesmo endereço (`DEN_APLICACOES_PORTA`, 8444 por padrão), e o acesso aparece nas sessões. A senha nova gravada no cofre vale na hora; a troca dela é manual.
- SQL Server e Oracle, fora do bastion (ele não fala esses protocolos): a senha da conta fica no cofre, sai em Retirada de senha com controle duplo, e o Den a troca pela própria conta, sem administrador (no SQL Server o `ALTER LOGIN` com a senha antiga, por TLS; no Oracle a troca no próprio login). A descoberta lista quem tem papel fixo de administração do servidor ou CONTROL SERVER no SQL Server, e DBA, SYSDBA ou privilégio ANY no Oracle.
- Equipamentos de rede com Cisco IOS ou IOS-XE: SSH no console do equipamento pelo bastion, com a sessão gravada e a senha local no cofre. O Den troca a senha da conta mantendo o privilege dela e grava a configuração (`write memory`), e a descoberta lista as contas locais com privilege 15 e o enable secret.
- Descoberta de contas privilegiadas: uma vez por dia, e na hora quando alguém pede, o Den entra nos servidores Linux, bancos, clusters e domínios do AD que conhece, só para ler, e lista as contas de lá: quem tem uid 0 ou está no sudo/wheel, superusuário do PostgreSQL, administração do MySQL, cluster-admin no Kubernetes, e no AD quem está nos grupos de administração do domínio (também por grupo dentro de grupo) e as contas de serviço com SPN. A conta privilegiada fora do cofre aparece na tela **Contas descobertas** e no panorama, para trazer ao cofre (vira recurso do catálogo) ou ignorar com motivo. Conta que some do destino fica marcada.
- Retirada de senha com controle duplo, para quando o bastion não serve (console física, emergência): quem tem acesso ao recurso pede com motivo, outra pessoa aprova, a senha fica com uma pessoa por vez e pelo tempo aprovado, some da tela em 30 segundos, cada vez que aparece fica na auditoria, e o Den a troca quando volta, quando o prazo vence ou quando a administração encerra a retirada. Enquanto ela está com alguém, a rotação espera.
- Segredos para aplicações e CI/CD, na tela **Aplicações e CI/CD**: o segredo é um recurso do catálogo, com o valor no cofre, e quem pode ler segue o mesmo caminho de qualquer acesso (pedido, aprovação, prazo, revisão). A aplicação se apresenta com uma credencial de máquina, ou o pipeline (GitHub Actions, GitLab, qualquer OIDC) troca o token de identidade dele por um token de 15 minutos do Den, sem nenhum segredo guardado no CI. Cada leitura fica na auditoria, e revogar o acesso, a credencial ou suspender a máquina corta na hora.
- Análise de sessão em tempo real, na tela **Análise de sessão**: o Den acompanha as sessões do bastion enquanto acontecem (o que aparece no terminal, as consultas ao banco, as chamadas ao cluster) e aplica regras de risco. Vêm regras de fábrica (apagar a raiz, shell reverso, apagar o histórico, ler /etc/shadow, DROP TABLE, DELETE sem WHERE, ligação a cluster-admin, entre outras), e a organização desliga as que não servem e cria as dela. A regra decide: alertar, derrubar a sessão na hora, ou derrubar e revogar o acesso. Os alertas aparecem na sessão, com o momento na gravação, no panorama e na auditoria.
- Integrações, na tela **Integrações**: a trilha de auditoria inteira vai para o SIEM da organização (syslog com CEF, por TCP e TLS; HTTP em JSON ou no coletor do Splunk; webhook assinado), na ordem e sem perder nada, com o resumo de cada evento para conferir a cadeia. Com o Jira ou o ServiceNow ligado, a organização pode exigir chamado aberto nos pedidos (privilegiados ou todos): o Den confere o chamado antes de aceitar, e escreve nele o pedido, a decisão, a concessão, a revogação e os alertas de sessão.
- Privilégio mínimo nas máquinas Linux, Windows e macOS (EPM), na tela **Privilégio nas máquinas**: um agente do Den roda em cada máquina, conta quem tem sudo permanente e manda ao Den cada uso do sudo, permitido ou recusado. No modo aplicar, ele tira dos grupos sudo, wheel e admin quem não é exceção, e o sudo passa a valer só pelas regras de elevação do Den (este comando, para estas contas, nestas máquinas) e pelos pedidos aprovados: a pessoa pede pela própria máquina com o `den-elevar`, alguém aprova na console, e vale só aquele comando, pelo tempo aprovado, com a data de fim escrita no próprio sudo. Shell como root não se pede: o caminho é o bastion, com a sessão gravada. Desligar a máquina no Den devolve o sudo de antes. No Windows, o agente é um script do PowerShell (o que já vem no Windows) que roda como SYSTEM: tira do grupo Administradores quem não é exceção (o Administrator embutido e os grupos do domínio ficam), e o `den-elevar` roda como administrador só o programa e os argumentos que a regra ou o pedido aprovado liberam, por uma tarefa agendada que só aquela conta dispara, sem janela. No macOS, o mesmo agente do Linux usa o grupo admin e o launchd (escrito pela documentação, ainda sem teste numa máquina de verdade).
- Gravações arquivadas no Den para sempre, com o resumo na trilha de auditoria: o bastion apaga as dele, o Den não.
- O acesso aprovado vira um papel com validade no bastion, que corta sozinho no vencimento.
- SSH só abre depois de a pessoa aprovar no navegador, já logada com autenticador. A aprovação é na tela **Meus servidores** do Den, com o código de segurança que o terminal mostra; o bastion não tem tela própria para quem usa.
- Toda sessão é gravada e pode ser assistida na console, só com o que apareceu na tela. Revogar derruba a sessão aberta na hora, e a console mostra quem está dentro de qual servidor.

**Governança (IGA)**
- Papéis: pacotes de direitos. Papel automático vai para quem é da área, e sai quando a pessoa muda de área; acesso privilegiado não entra em papel.
- Entrada, mudança de área e saída: quem chega numa área já recebe o que ela usa, quem muda troca os papéis numa transação só, e quem sai perde tudo.
- Segregação de funções: pares de direitos que não ficam com a mesma pessoa. O Den barra o pedido, a aprovação ou o papel que juntaria os dois, e mostra quem já estava em conflito.
- Revisões de acesso: cada acesso vai para o gestor da pessoa (ou para quem responde pela máquina ou pelo agente) manter ou tirar. Ninguém revisa o próprio acesso, e no prazo vale a regra escolhida para quem não respondeu.

**Para os sistemas da organização**
- Chave de API por organização, mostrada uma vez só.
- Uma pergunta, "pode?", respondida pelo motor de autorização. Na dúvida, a resposta é não.

**Entrar**
- Login pelo provedor de identidade da instalação, com senha forte, autenticador obrigatório para todo mundo, passkey e proteção contra força bruta. A console nunca vê a senha.
- Criar uma pessoa no Den abre a conta dela no provedor. Suspender ou desligar bloqueia a conta e derruba as sessões, a não ser que ela continue ativa em outra organização.
- O console de administração do provedor não passa pela borda: só se chega a ele pela própria máquina.

**Provar**
- Trilha de auditoria que só acrescenta, encadeada por organização: alterar um registro por fora quebra a cadeia, e a tela mostra onde.
- Prontidão para auditoria de ISO 27001, SOC 2 e PCI DSS 4.0, na tela **Conformidade**: cada controle avaliado na hora (segundo fator de cada pessoa, contas paradas, desligados com acesso, privilégio sem prazo, segregação, revisões, senhas fora do prazo, trilha conferida, cópias e outros), com o relatório para quem audita em JSON ou planilha, carimbado com o topo da trilha e registrado nela. A sessão cai com 15 minutos sem uso, e a borda pode rodar com o módulo FIPS 140-3 (`DEN_FIPS=sim`). O mapa de cada controle está em [docs/conformidade](docs/conformidade/README.md).

## Como funciona

```
navegador -> borda -> console e API do Den -> banco da célula (RLS por organização)
                 |                                  |
                 |                         saída (gravada na mesma transação)
                 |                                  |
                 |                                  v
                 |                  propagador -> motor de autorização
                 v                                  ^
        provedor de identidade          sistemas perguntam "pode?"
```

O Keycloak faz o login, o OpenFGA responde as perguntas de autorização, o Warpgate é o bastion e o OpenBao é o cofre, sem alteração no código deles. Tudo o que é do Den fica em volta: banco PostgreSQL com isolamento por organização, API em Python, console em React e os trabalhadores que entregam e vencem os acessos. Uma instalação é uma célula; para crescer, sobe outra célula igual. Os princípios, os componentes e as decisões estão em [docs/arquitetura.md](docs/arquitetura.md).

## Instalar

Requer Linux com Docker, systemd, curl e Python 3.12, rodando como root ou com `sudo`.

```bash
sudo bash infra/subir.sh --email pessoa@exemplo.test --nome "Nome da pessoa" --dominio den.exemplo.test
```

- `--dominio`: o endereço da console. Sem ele, usa `https://localhost` com certificado próprio.
- `--organizacao` e `--apelido`: o nome e o apelido da organização da instalação.

Rodar o mesmo comando de novo atualiza.

### Primeiro acesso

1. Abra `/opt/panthera-den/primeiro-acesso.txt`: tem o e-mail e uma senha temporária.
2. Entre na console. O provedor pede uma senha nova e o autenticador.
3. Apague o arquivo do primeiro acesso.
4. Leve `/opt/panthera-den/cofre-recuperacao.json` para fora do servidor e apague daqui: é a recuperação do cofre.

### HSM

O cofre abre por uma chave guardada num HSM, por PKCS#11. No laboratório o HSM é o SoftHSM, que a instalação prepara sozinha. Para um HSM de verdade, antes de rodar o `subir.sh`, crie no HSM uma chave AES-256 não exportável e ponha no `.env`:

```
DEN_HSM_LIB=/caminho/da/biblioteca/pkcs11.so   # a do fabricante, montada no contêiner do cofre
DEN_HSM_TOKEN=rótulo-do-token
DEN_HSM_CHAVE=rótulo-da-chave
DEN_HSM_PIN=pin-do-usuário
```

Uma instalação que já existia passa da chave estática para o HSM no próximo `subir.sh`, sem parar o Den; ela precisa do `cofre-recuperacao.json` por um instante (em `/opt/panthera-den` ou no caminho de `DEN_COFRE_RECUPERACAO`).

### Alta disponibilidade

A instalação já sobe com a API e os trabalhadores em duas cópias (`DEN_COPIAS`), o motor de autorização em duas, o banco com uma reserva que assume sozinha se o primário cair, e o cofre em três nós. A tela **Instalação** mostra o que está de pé. Para trocar o banco de nó numa manutenção, sem perder nada:

```bash
sudo bash infra/trocar_banco.sh
```

Com o primário caído, o vigia troca sozinho em menos de 30 segundos (`DEN_TROCA_AUTOMATICA=nao` desliga; `--caiu` faz a mão).

#### Em várias máquinas

Para aguentar a perda de uma máquina inteira: três máquinas (duas completas e uma testemunha pequena, que só vota), com um balanceador na frente das duas completas. Os votos são do etcd, o banco troca de primário pelo Patroni, o cofre tem um nó em cada máquina, o provedor de identidade roda nas duas e o bastion roda em uma por vez, com reserva (detalhes em [docs/arquitetura.md](docs/arquitetura.md)).

```bash
# na máquina 1
sudo bash infra/cluster/subir.sh preparar --maquinas "10.0.0.1 10.0.0.2 10.0.0.3" --dominio den.empresa.com --email voce@empresa.com
# em cada outra, com o pacote dela (/opt/panthera-den/cluster/pacote-N.tar.gz, levado por canal seguro)
sudo bash infra/cluster/subir.sh juntar pacote-N.tar.gz
# em todas
sudo bash infra/cluster/subir.sh
```

O ensaio inteiro roda numa máquina só, com três máquinas de teste em contêineres: `sudo bash testes/producao/maquinas/montar.sh`, depois `testes/producao/testar_cluster.py`, e `montar.sh desmontar` no fim.

### Cópia de segurança

```bash
sudo /opt/panthera-den/venv/bin/python infra/copia.py chave
sudo bash infra/servicos.sh
```

O primeiro comando gera o par de chaves das cópias: a pública fica no `.env`, a privada em `/opt/panthera-den/copia-chave-privada.txt`, que você leva para fora do servidor e apaga daqui (sem ela nenhuma cópia abre). O mesmo arquivo leva a parte pública da assinatura: cada cópia sai assinada com uma chave que só o root da máquina tem, e cópia sem assinatura válida não abre (instalação com chave de antes das assinaturas: `copia.py assinatura --chave CAMINHO-DA-CHAVE`). O segundo liga a cópia diária, às 3h30 (`DEN_COPIA_HORARIO`, no formato do systemd). As cópias vão para `/var/backups/panthera-den` (`DEN_COPIA_DESTINO`), ficam as 14 mais novas (`DEN_COPIA_MANTER`), e o que sai da máquina para outro lugar é com você: o arquivo já sai cifrado. A tela **Instalação** mostra a última cópia, o último ensaio e avisa quando atrasam.

| Para | Comando (como root, com a chave privada trazida só para a hora) |
|---|---|
| Conferir uma cópia | `copia.py conferir ARQUIVO --chave CHAVE` |
| Ensaiar a restauração de lado, sem tocar na instalação (uma vez por mês) | `copia.py ensaiar ARQUIVO --chave CHAVE` |
| Restaurar no lugar da instalação, num desastre | `copia.py restaurar ARQUIVO --chave CHAVE --confirmar` |

## Documentação

| Para | Onde |
|---|---|
| Entender o desenho, as decisões e as fases | [docs/arquitetura.md](docs/arquitetura.md) |
| Relatar uma falha de segurança | [SECURITY.md](SECURITY.md) |
| Ver o pentest e o que foi corrigido | [docs/pentest-2026-12.md](docs/pentest-2026-12.md) |
| Preparar uma auditoria (ISO 27001, SOC 2, PCI DSS) | [docs/conformidade](docs/conformidade/README.md) |

## Desenvolver e testar

Requer o mesmo ambiente da instalação. Os testes rodam contra os serviços instalados, ligados:

```bash
sudo bash infra/subir.sh --email pessoa@exemplo.test
sudo bash infra/laboratorio.sh
sudo bash testes/rodar.sh testes/fase0/testar_base.py testes/fase1/testar_acesso_privilegiado.py testes/fase1/testar_sessao_gravada.py \
  testes/fase1/testar_rotacao.py testes/fase1/testar_bancos.py \
  testes/fase1/testar_rdp_kubernetes.py testes/fase1/testar_descoberta.py \
  testes/fase1/testar_retirada.py \
  testes/fase1/testar_segredos.py testes/fase1/testar_analise.py testes/fase1/testar_integracoes.py testes/fase1/testar_epm.py testes/fase1/testar_epm_windows.py \
  testes/fase2/testar_governanca.py
```

O `infra/laboratorio.sh` sobe um servidor SSH de laboratório em `127.0.0.1:2242`, já conhecido pelo bastion, bancos PostgreSQL (`5462`) e MySQL (`3316`), uma área de trabalho Linux por RDP (`23389`) um cluster k3s (`16443`), um controlador de domínio Samba AD com LDAPS (`10636`, domínio `lab.den.test`), uma conta da AWS de laboratório no moto (`14566`, com IAM e STS), um painel web com login Basic (`18443`), SQL Server 2022 Developer (`11433`) e Oracle Database Free 23 (`11521`), um equipamento de rede simulado com o dialeto do IOS (`12222`; é um simulador próprio do Den, não um equipamento Cisco), uma VM Windows Server no Hyper-V (`infra/laboratorio_windows/criar_vm.ps1`, rodado no PowerShell como administrador; para o EPM, a VM fala com o Den por `den.lab.test`, ligado pelo `infra/laboratorio_windows/ligar_den.ps1`), os sistemas de fora imitados (Jira, ServiceNow, Splunk, webhook e syslog em `18080` e `11514`) e uma máquina Debian para o EPM (`den-lab-estacao`, com o agente esperando o registro), para experimentar o acesso privilegiado sem mexer em nada de verdade. O teste do RDP usa o cliente FreeRDP numa tela virtual (`apt install freerdp3-x11 xvfb`).

| Pasta | O que cobre |
|---|---|
| `testes/fase0` | entrada pelo provedor, isolamento, perfis, pedidos, motor de autorização, vencimento, desligamento e auditoria |
| `testes/fase1` | contas no provedor, autenticador obrigatório, chaves de API, acesso privilegiado pelo bastion, senhas no cofre e a rotação delas, bancos PostgreSQL e MySQL, área de trabalho remota e Kubernetes pelo bastion, a descoberta de contas privilegiadas, as contas do Active Directory, as locais do Windows e as da AWS, as chaves SSH das contas, as aplicações web, o SQL Server, o Oracle e os equipamentos de rede, a retirada de senha com controle duplo, os segredos para aplicações e CI/CD, a análise de sessão em tempo real, as integrações com SIEM, Jira e ServiceNow, o privilégio mínimo nas máquinas Linux e Windows (EPM), e uma sessão SSH de verdade, do pedido à gravação arquivada |
| `testes/fase2` | papéis, entrada e mudança de área, segregação de funções e revisões de acesso |
| `testes/producao` | cópia de segurança cifrada, cópia estragada recusada e ensaio de restauração; alta disponibilidade, derrubando cada parte com pedidos chegando; em várias máquinas, derrubando uma máquina inteira e partindo a rede; o cofre aberto pelo HSM e a migração da chave estática para ele; o pentest automatizado, com um ataque por achado corrigido |

A console fica em `web/`. Para mexer nela com recarga automática:

```bash
npm --prefix web install
npm --prefix web run dev
```

Para gerar a versão que a API serve, use `npm --prefix web run construir`.

## Licença

[AGPL-3.0](LICENSE). A fonte da assinatura, Mr De Haviland, é distribuída sob a [SIL Open Font License](api/den_api/estatico/fontes/OFL-MrDeHaviland.txt).

---

<p align="center">
  <strong>Panthera Den</strong><br>
  Identidade, governança e acesso privilegiado open source.<br><br>
  <strong>Powered by Mariana BS</strong>
</p>
