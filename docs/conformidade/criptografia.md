# Criptografia e FIPS 140-3

## O que o Den usa

| Onde | Algoritmo | Aprovado (FIPS 140-3) |
|---|---|---|
| TLS da borda (navegador, agentes, API) | TLS 1.2 e 1.3, certificados ECDSA P-256 ou o da empresa | Sim; com `DEN_FIPS=sim`, só suítes aprovadas |
| mTLS entre máquinas da célula (etcd, banco, cofre, provedor) | TLS 1.2+/1.3, ECDSA P-256 da autoridade da célula | Sim |
| Cofre (OpenBao) | AES-256-GCM no armazenamento; chave raiz cifrada pela chave do HSM (AES-256, PKCS#11) | Algoritmo sim; módulo validado é o do HSM |
| Trilha de auditoria | Cadeia SHA-256 | Sim |
| Gravações | SHA-256 de cada gravação | Sim |
| Tokens da console | 256 bits aleatórios; no banco só o SHA-256 | Sim |
| Cookie do login em andamento | AES-256-GCM (`api/den_api/entrada.py`) | Sim |
| Assinatura dos tokens do provedor | RS256 | Sim |
| Segundo fator TOTP | HMAC-SHA1 (RFC 6238, o que os aplicativos aceitam) | Sim (HMAC-SHA-1 é aprovado para HMAC) |
| Passkey | WebAuthn, ES256/RS256 | Sim |
| Chaves SSH geradas na troca | Ed25519 | Sim (FIPS 186-5) |
| Cópia de segurança | X25519 + HKDF-SHA256 + AES-256-GCM; assinatura Ed25519 | **X25519 não**: ver abaixo |

## Modo FIPS

Com `DEN_FIPS=sim` no `.env` (e o instalador rodado de novo), a borda, que é a única porta para fora, roda com o módulo criptográfico FIPS 140-3 do Go (`GODEBUG=fips140=on`): o TLS só negocia versões, suítes, curvas e assinaturas aprovadas. Vale numa máquina só e em várias.

O que falta para o resto rodar só com módulos validados, e como fazer:

- **Sistema e OpenSSL (API, trabalhadores, banco):** usar uma distribuição com o módulo validado ligado (Ubuntu Pro FIPS, RHEL em modo FIPS). O Python e o PostgreSQL usam o OpenSSL do sistema.
- **Provedor de identidade (Keycloak):** tem modo FIPS próprio (`--features=fips --fips-mode=strict`), que depende das bibliotecas BouncyCastle FIPS. Elas não vêm na imagem; a instalação que precisar monta as bibliotecas e liga o modo.
- **Cofre:** a chave raiz já sai de um HSM. Num HSM validado FIPS 140-3 nível 3, é ele o módulo da chave.
- **Cópia de segurança:** troca do X25519 por ECDH P-256 no formato do arquivo (fica para uma próxima versão do formato, com leitura das cópias antigas).

O selo FIPS é do módulo, não do produto: a frase certa para o auditor é "o Den usa só algoritmos aprovados, por módulos validados, nas partes listadas acima".
