# Conformidade

O Den deixa a instalação pronta para auditoria de **ISO/IEC 27001:2022**, **SOC 2** (Trust Services Criteria 2017, revisão 2022) e **PCI DSS 4.0.1**. O selo vem de uma auditoria externa: quem certifica é a organização que usa o Den, com o Den como parte do controle de identidade, acesso privilegiado e governança dela.

| Documento | Para quê |
|---|---|
| [mapa-de-controles.md](mapa-de-controles.md) | Cada requisito das três normas que o Den cobre, como cobre e onde está a evidência. |
| [politicas.md](politicas.md) | As políticas que o Den aplica sozinho e as que ficam com a organização (modelos para adaptar). |
| [criptografia.md](criptografia.md) | Algoritmos, chaves, TLS e o modo FIPS 140-3. |

## Na console

A tela **Governança → Conformidade** (perfis de administração e auditoria) avalia cada controle na hora, com dados do banco e do provedor de identidade: segundo fator de cada pessoa, contas paradas, desligados com acesso, privilégio sem prazo, conflitos de segregação, revisões, retiradas com controle duplo, chaves de API paradas, senhas fora do prazo, contas privilegiadas fora do cofre, estações sem EPM, a trilha de auditoria conferida inteira, gravações, envio ao SIEM e, para quem administra a plataforma, cópias e ensaios de volta.

O botão **Relatório** (JSON) e o **Planilha** (CSV) exportam a mesma avaliação para quem audita. Cada exportação:

- leva o topo da trilha de auditoria (posição e SHA-256), que o auditor confere contra a tela Auditoria;
- entra na própria trilha (`conformidade.exportada`) com o SHA-256 do arquivo, que também vai no cabeçalho `X-Den-Sha256`. O auditor confirma que o arquivo que recebeu é o que saiu do Den.

A API é a mesma da tela: `GET /api/conformidade` e `GET /api/conformidade/relatorio?formato=json|csv`.

## O que não é do Den

As normas cobrem a organização inteira. Ficam com ela, entre outros: análise de riscos, gestão de fornecedores, treinamento, segurança física, gestão de mudanças do resto do ambiente, plano de resposta a incidentes, segmentação de rede do ambiente de cartões (CDE) e varredura de vulnerabilidades trimestral por ASV. O [pentest de dezembro de 2026](../pentest-2026-12.md) cobre só o Den.
