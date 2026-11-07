# Segurança

## Relatar uma falha

Não abra uma issue pública. Use **Report a vulnerability**, na aba **Security** deste repositório, que manda o relato direto e em sigilo.

Conte o que encontrou, como reproduzir e qual versão ou commit usou. A correção sai antes de qualquer divulgação.

## Versões cobertas

O projeto ainda está em construção: só a versão mais recente da branch `main` recebe correção.

## Como o Den se protege

- Cada organização fica isolada no próprio banco, por política de linha, e não só no código.
- A senha, o autenticador e a passkey ficam no provedor de identidade. A console recebe só a identificação assinada, conferida por inteiro.
- Quem pede, recebe ou responde por uma identidade não aprova o próprio acesso, e o banco também recusa.
- Acesso com prazo vence no próprio motor de autorização e no bastion.
- Senha de servidor vai direto para o cofre: o Den só grava, o bastion só lê, e ela não volta para a tela.
- Trilha de auditoria que só acrescenta, encadeada por organização.
- Cada serviço roda com usuário próprio e lê só os segredos de que precisa.

Os detalhes e as pendências conhecidas estão em [docs/arquitetura.md](docs/arquitetura.md).
