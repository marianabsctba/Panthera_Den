# Mapa de controles

Para cada requisito, como o Den atende e onde está a evidência. **Tela** é a console; **Conformidade** é o controle de mesmo nome na tela Conformidade (avaliado na hora e exportado no relatório). "Parcial" quer dizer que o Den faz a parte técnica e a organização completa com processo.

## ISO/IEC 27001:2022, Anexo A

| Controle | Como o Den atende | Evidência |
|---|---|---|
| A.5.3 Segregação de funções | Regras de pares de direitos que não ficam com a mesma pessoa. O pedido, a aprovação e o papel que juntariam os dois são barrados; quem já estava em conflito aparece. Ninguém aprova o próprio pedido. | Tela Segregação; Conformidade `segregacao`; trilha `segregacao.*` |
| A.5.9 Inventário de ativos | Catálogo de recursos e direitos. A descoberta acha contas em servidores, AD, nuvem, bancos e rede, e marca as privilegiadas. | Telas Recursos e direitos, Contas descobertas; Conformidade `contas_descobertas` |
| A.5.15 Controle de acesso | Acesso só por pedido com motivo e prazo, decidido por aprovador, entregue ao motor de autorização (OpenFGA) e revogado no vencimento. | Tela Pedidos e concessões; trilha `pedido.*`, `acesso.*` |
| A.5.16 Gestão de identidades | Pessoa, máquina e agente com dono obrigatório. Agente tem finalidade e prazo. Suspender e desligar tiram todos os acessos. | Tela Pessoas, máquinas e agentes; trilha `identidade.*` |
| A.5.17 Informação de autenticação | Política de senha no provedor, senha temporária trocada na primeira entrada, segredos de máquina só no cofre, senhas de servidor trocadas pelo Den. | Conformidade `senha`, `rotacao`, `chaves_paradas` |
| A.5.18 Direitos de acesso | Revisões de acesso por campanha (todos, privilegiados ou um recurso), com revogação automática de quem não respondeu. Mudança de área recalcula os papéis. | Tela Revisões de acesso; Conformidade `revisao_de_acesso`, `contas_inativas`, `desligamento` |
| A.5.30 Continuidade de TIC | Alta disponibilidade em uma ou várias máquinas; cópia cifrada diária e ensaio de volta mensal. | Tela Instalação; Conformidade `copias` |
| A.6.5 Responsabilidades após o desligamento | Desligar bloqueia a conta no provedor, derruba as sessões, revoga concessões e suspende os agentes da pessoa. | Conformidade `desligamento` |
| A.8.2 Direitos de acesso privilegiado | Direito privilegiado só com aprovação e até 12 horas (o banco recusa outra coisa). Retirada de senha com controle duplo e troca depois do uso. Sessões pelo bastion, gravadas. EPM tira o administrador local das estações. | Conformidade `privilegio_com_prazo`, `controle_duplo`, `gravacao`, `epm` |
| A.8.3 Restrição de acesso à informação | RLS forçado no banco por organização, inclusive para o dono das tabelas; a API decide por perfil em cada rota. | `banco/migracoes/001_base.sql`; `testes/fase0` (perfis e isolamento) |
| A.8.5 Autenticação segura | OIDC com PKCE; segundo fator (TOTP ou passkey) obrigatório; bloqueio por tentativas; sessão ociosa cai em 15 minutos. | Conformidade `mfa`, `sessao_ociosa`, `senha` |
| A.8.13 Cópia de segurança | Ver A.5.30. Cópia assinada (Ed25519) e cifrada para uma chave que a máquina não tem. | Tela Instalação; tabela `copias` |
| A.8.15 Registro (logging) | Trilha só de acréscimo, encadeada por SHA-256, conferível a qualquer momento; eventos de entrada no provedor por um ano. | Tela Auditoria (Conferir a cadeia); Conformidade `trilha` |
| A.8.16 Monitoramento | Análise de sessão com regras (comandos perigosos), envio ao SIEM em tempo real. | Telas Análise de sessão, Integrações; Conformidade `siem` |
| A.8.19 Software em estações | EPM: elevação só pelo que a política permite, com pedido e aprovação. | Tela Privilégio nas máquinas |
| A.8.24 Uso de criptografia | Ver [criptografia.md](criptografia.md). | — |

## SOC 2 (Trust Services Criteria)

| Critério | Como o Den atende | Evidência |
|---|---|---|
| CC6.1 Acesso lógico (infraestrutura, autenticação, credenciais) | Segundo fator, política de senha, cofre de segredos com HSM, privilégio com prazo, bastion. | Conformidade `mfa`, `senha`, `privilegio_com_prazo`, `controle_duplo`, `rotacao` |
| CC6.2 Cadastro e remoção de acessos | Cadastro só por quem administra; desligamento tira tudo; contas paradas aparecem. | Conformidade `desligamento`, `contas_inativas`; trilha `identidade.*` |
| CC6.3 Autorização, mudança e remoção com base em papel e menor privilégio | Papéis por área, pedidos com aprovação, revisões, segregação. | Conformidade `revisao_de_acesso`, `segregacao` |
| CC6.6 Acesso de fora | Uma só porta (a borda), TLS, HSTS; administração do provedor e do bastion fora da borda. | `infra/subir.sh` (Caddyfile); `testes/producao/testar_seguranca.py` |
| CC6.7 Transmissão | TLS em toda conexão para fora; mTLS entre máquinas da célula. | [criptografia.md](criptografia.md) |
| CC6.8 Software não autorizado | EPM nas estações Windows e macOS. | Conformidade `epm` |
| CC7.2 Monitoramento de anomalias | Análise de sessão, trilha ao SIEM, alertas de descoberta. | Conformidade `siem`, `gravacao` |
| CC7.3 Avaliação de eventos | Trilha encadeada e gravações para investigação. | Conformidade `trilha` |
| A1.2 / A1.3 Disponibilidade e recuperação | Alta disponibilidade, cópia diária, ensaio de volta mensal. | Conformidade `copias`; tela Instalação |

## PCI DSS 4.0.1

Requisitos que dependem do controle de identidade e acesso do ambiente de cartões. O Den não guarda dado de cartão.

| Requisito | Como o Den atende | Evidência |
|---|---|---|
| 3.6.1.2 / 3.7 Chaves guardadas com segurança, divididas | Chave do cofre num HSM (PKCS#11), não exportável; retirada de segredo com controle duplo. | `docs/arquitetura.md` (HSM); Conformidade `controle_duplo` |
| 7.2.1 Modelo de acesso por função | Perfis da console e papéis por área. | Tela Papéis |
| 7.2.2 Menor privilégio, privilégio aprovado | Direito privilegiado só com aprovação e prazo. | Conformidade `privilegio_com_prazo`, `segregacao` |
| 7.2.4 Revisão de contas a cada 6 meses | Campanhas de revisão; o painel avisa se a última encerrada passou de 6 meses. | Conformidade `revisao_de_acesso` |
| 7.2.5 / 7.2.5.1 Contas de sistema e aplicação revistas | Contas descobertas e credenciais de máquina com dono; campanha por recurso. | Conformidade `contas_descobertas` |
| 8.2.2 Contas compartilhadas só com justificativa | Conta privilegiada compartilhada só por retirada com motivo, aprovação e troca após uso; tudo ligado à pessoa. | Conformidade `controle_duplo`; tela Retirada de senha |
| 8.2.5 Acesso de desligados revogado na hora | Desligar revoga e bloqueia na mesma operação. | Conformidade `desligamento` |
| 8.2.6 Contas inativas removidas em 90 dias | O painel lista quem não entra há 90 dias. Parcial: a organização decide e desliga. | Conformidade `contas_inativas` |
| 8.2.8 Sessão ociosa de 15 minutos | Console e provedor caem com 15 minutos sem uso (`DEN_SESSAO_OCIOSA_MINUTOS`). | Conformidade `sessao_ociosa` |
| 8.3.4 Bloqueio após no máximo 10 tentativas, por pelo menos 30 minutos | Provedor: 10 erros, 30 minutos. | Conformidade `senha` |
| 8.3.6 Senha com 12+ caracteres, letras e números | Política do provedor. | Conformidade `senha` |
| 8.3.7 Sem repetir as 4 últimas | Histórico de 5. | Conformidade `senha` |
| 8.3.9 / 8.6.3 Troca de senha e senhas de contas de sistema | Senhas de servidor trocadas por prazo e após uso; chaves de API paradas aparecem. | Conformidade `rotacao`, `chaves_paradas` |
| 8.4.2 / 8.4.3 MFA para todo acesso ao CDE e remoto | Segundo fator obrigatório na entrada; acesso a servidores só pelo bastion depois dela. | Conformidade `mfa` |
| 8.6.1 Contas de sistema de uso interativo | Só por retirada, com dono e prazo. | Conformidade `controle_duplo` |
| 10.2.1 / 10.2.2 Registro de ações de usuários e administradores | Trilha da console e gravação das sessões nos servidores. | Conformidade `trilha`, `gravacao` |
| 10.3.2 / 10.3.4 Registros protegidos contra mudança | Cadeia SHA-256, conferência, cópia da cabeça no manifesto da cópia de segurança, envio ao SIEM. | Conformidade `trilha` |
| 10.4.1 Revisão diária dos registros | Feita no SIEM, que recebe a trilha em tempo real. Parcial: a revisão é da organização. | Conformidade `siem` |
| 10.5.1 Guardar 12 meses, 3 disponíveis | Trilha e gravações para sempre; eventos do provedor por um ano. | Conformidade `trilha` |
| 12.10.1 Resposta a incidente | Derrubar sessão, revogar acesso e trocar senha na hora; gravações para investigação. Parcial: o plano é da organização. | Tela Sessões nos servidores |
