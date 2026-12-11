"""Produção: prontidão para auditoria (ISO 27001, SOC 2, PCI DSS), contra a instalação de verdade.

    sudo bash testes/rodar.sh testes/producao/testar_conformidade.py

Confere que a tela Conformidade só abre para quem audita ou administra, que cada controle acha o problema que foi
criado de propósito (pessoa desligada com acesso, conta parada, chave de API parada, administrador sem segundo fator,
conflito de segregação), que o relatório exportado leva o topo da trilha e entra nela com o SHA-256 do arquivo, que a
sessão cai com 15 minutos sem uso, e que o provedor está com a política do PCI DSS (senha, bloqueio, sessão, eventos).
"""

import hashlib
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apoio import ADMIN, ADMIN_DO_PROVEDOR, RODADA, api, banco, conta_no_provedor, fim, organizacao, pessoa, registrar  # noqa: E402

print(f"== rodada {RODADA}")
org = organizacao(f"conformidade-{RODADA}")
admin = pessoa(org, "Helena", "administrador")
auditor = pessoa(org, "Igor", "auditor")
membro = pessoa(org, "Joana", "membro")

print("== quem vê")
registrar("membro não abre a conformidade", api(membro, "GET", "/api/conformidade").status_code == 403)
registrar("membro não exporta o relatório", api(membro, "GET", "/api/conformidade/relatorio").status_code == 403)
r = api(auditor, "GET", "/api/conformidade")
registrar("quem audita abre a conformidade", r.status_code == 200, r.text[:200])

print("== cada controle acha o problema")
# Um acesso que ficou para trás: a pessoa foi desligada por fora do Den, sem revogar.
recurso = banco.execute("INSERT INTO recursos (organizacao_id, tipo, nome) VALUES (%s, 'aplicacao', %s) RETURNING id",
                        (org, f"erp-{RODADA}")).fetchone()["id"]
direito_a, direito_b = (banco.execute("INSERT INTO direitos (organizacao_id, recurso_id, nome, exige_aprovacao) VALUES (%s, %s, %s, false) RETURNING id",
                                      (org, recurso, nome)).fetchone()["id"] for nome in ("cria fornecedor", "aprova pagamento"))
saiu = banco.execute("INSERT INTO identidades (organizacao_id, tipo, nome, email, estado) VALUES (%s, 'pessoa', 'Kleber', %s, 'desligada') RETURNING id",
                     (org, f"kleber-{RODADA}@den.test")).fetchone()["id"]
banco.execute("INSERT INTO concessoes (organizacao_id, identidade_id, direito_id) VALUES (%s, %s, %s)", (org, saiu, direito_a))
# Conflito de segregação: uma pessoa com os dois direitos, de antes da regra.
lia = banco.execute("INSERT INTO identidades (organizacao_id, tipo, nome, email) VALUES (%s, 'pessoa', 'Lia', %s) RETURNING id",
                    (org, f"lia-{RODADA}@den.test")).fetchone()["id"]
for d in (direito_a, direito_b):
    banco.execute("INSERT INTO concessoes (organizacao_id, identidade_id, direito_id) VALUES (%s, %s, %s)", (org, lia, d))
admin_id = banco.execute("SELECT id FROM identidades WHERE organizacao_id = %s AND nome = 'Helena'", (org,)).fetchone()["id"]
banco.execute("INSERT INTO regras_de_segregacao (organizacao_id, nome, direito_a, direito_b) VALUES (%s, 'fornecedor x pagamento', %s, %s)",
              (org, *sorted((direito_a, direito_b), key=str)))
# Uma conta que não entra há meses e uma chave de API esquecida.
banco.execute("INSERT INTO identidades (organizacao_id, tipo, nome, email, criada_em) VALUES (%s, 'pessoa', 'Mauro', %s, now() - interval '200 days')",
              (org, f"mauro-{RODADA}@den.test"))
banco.execute("""INSERT INTO chaves_de_api (organizacao_id, nome, inicio, resumo, criada_por, criada_em)
                 VALUES (%s, 'integração antiga', 'den_xxxx', %s, %s, now() - interval '120 days')""", (org, hashlib.sha256(RODADA.encode()).hexdigest(), admin_id))

dados = api(auditor, "GET", "/api/conformidade").json()
controles = {c["id"]: c for c in dados["controles"]}
registrar("todo controle diz de qual norma é", all(c["normas"].get("iso") and c["normas"].get("soc2") and c["normas"].get("pci") for c in dados["controles"]),
          [c["id"] for c in dados["controles"] if not c["normas"].get("pci")])
registrar("pessoa desligada com acesso vigente: o controle falha e diz quem", controles["desligamento"]["estado"] == "falha"
          and any(i["quem"] == "Kleber" for i in controles["desligamento"]["itens"]), controles["desligamento"])
registrar("conflito de segregação: o controle falha e diz quem", controles["segregacao"]["estado"] == "falha"
          and any(i["quem"] == "Lia" for i in controles["segregacao"]["itens"]), controles["segregacao"])
registrar("conta sem entrar há 90 dias aparece", any(i["quem"] == "Mauro" for i in controles["contas_inativas"]["itens"])
          and not any(i["quem"] == "Helena" for i in controles["contas_inativas"]["itens"]), controles["contas_inativas"]["itens"])
registrar("chave de API parada aparece", controles["chaves_paradas"]["estado"] == "atencao"
          and controles["chaves_paradas"]["itens"][0]["chave"] == "integração antiga", controles["chaves_paradas"])
# As contas de teste entram sem autenticador (apoio.conta_no_provedor): o administrador sem segundo fator é falha.
registrar("administrador sem segundo fator: o controle pergunta ao provedor e falha", controles["mfa"]["estado"] == "falha"
          and any(i["quem"] == "Helena" for i in controles["mfa"]["itens"]), controles["mfa"])
registrar("sessão ociosa em 15 minutos está em dia", controles["sessao_ociosa"]["estado"] == "ok" and controles["sessao_ociosa"]["valor"] == "15 min",
          controles["sessao_ociosa"])
registrar("sem revisão encerrada, a revisão de acesso pede atenção", controles["revisao_de_acesso"]["estado"] == "atencao")
registrar("a trilha da organização está inteira", controles["trilha"]["estado"] == "ok" and dados["trilha"]["inteira"])
registrar("as cópias só aparecem para a plataforma", "copias" not in controles)
registrar("o resumo bate com os controles", sum(dados["resumo"].values()) == len(dados["controles"]), dados["resumo"])

print("== relatório para quem audita")
r = api(auditor, "GET", "/api/conformidade/relatorio?formato=json")
corpo = r.content
relatorio = json.loads(corpo)
resumo = hashlib.sha256(corpo).hexdigest()
registrar("o relatório sai como arquivo, com o SHA-256 no cabeçalho", r.status_code == 200 and "attachment" in r.headers.get("content-disposition", "")
          and r.headers.get("x-den-sha256") == resumo, dict(r.headers))
registro = banco.execute("""SELECT posicao, dados FROM auditoria WHERE organizacao_id = %s AND acao = 'conformidade.exportada'
                            ORDER BY posicao DESC LIMIT 1""", (org,)).fetchone()
registrar("a exportação entra na trilha com o SHA-256 do arquivo", registro and registro["dados"]["sha256"] == resumo, registro)
registrar("o relatório leva o topo da trilha de antes da exportação", registro and relatorio["trilha"]["posicao"] == registro["posicao"] - 1
          and relatorio["trilha"]["hash"] == banco.execute("SELECT encode(hash, 'hex') AS h FROM auditoria WHERE organizacao_id = %s AND posicao = %s",
                                                          (org, registro["posicao"] - 1)).fetchone()["h"], relatorio["trilha"])
r = api(auditor, "GET", "/api/conformidade/relatorio?formato=csv")
linhas = r.content.decode("utf-8-sig").splitlines()
registrar("a planilha tem cabeçalho, as normas e uma linha por controle", r.status_code == 200 and linhas[1].startswith("controle,titulo,estado")
          and len(linhas) == 2 + len(relatorio["controles"]) and "8.2.8" in r.text, linhas[:3])
registrar("a planilha também entra na trilha", banco.execute("""SELECT dados->>'formato' AS f FROM auditoria WHERE organizacao_id = %s
                                                                AND acao = 'conformidade.exportada' ORDER BY posicao DESC LIMIT 1""", (org,)).fetchone()["f"] == "csv")

print("== sessão ociosa (PCI DSS 8.2.8)")
registrar("sessão em uso continua", api(membro, "GET", "/api/eu").status_code == 200)
joana = banco.execute("SELECT id FROM identidades WHERE organizacao_id = %s AND nome = 'Joana'", (org,)).fetchone()["id"]
banco.execute("UPDATE sessoes SET visto_em = now() - interval '5 minutes' WHERE identidade_id = %s", (joana,))
api(membro, "GET", "/api/eu")
visto = banco.execute("SELECT now() - max(visto_em) < interval '10 seconds' AS agora FROM sessoes WHERE identidade_id = %s", (joana,)).fetchone()["agora"]
registrar("cada uso empurra o prazo da ociosidade", visto)
banco.execute("UPDATE sessoes SET visto_em = now() - interval '16 minutes' WHERE identidade_id = %s", (joana,))
registrar("16 minutos sem uso e a sessão cai", api(membro, "GET", "/api/eu").status_code == 401)

print("== provedor com a política do PCI DSS")
reino = httpx.get(f"{ADMIN_DO_PROVEDOR}/admin/realms/den", headers=ADMIN).json()
politica = reino.get("passwordPolicy", "")
registrar("senha: 12 caracteres, maiúscula, minúscula, número e histórico (8.3.6, 8.3.7)",
          all(p in politica for p in ("length(12)", "digits(1)", "lowerCase(1)", "upperCase(1)", "passwordHistory(5)")), politica)
registrar("bloqueio depois de 10 erros, por 30 minutos (8.3.4)", reino.get("bruteForceProtected") and reino.get("failureFactor") == 10
          and reino.get("waitIncrementSeconds") >= 1800 and reino.get("maxFailureWaitSeconds") >= 1800, reino.get("waitIncrementSeconds"))
registrar("sessão do provedor também cai com 15 minutos sem uso", reino.get("ssoSessionIdleTimeout") == 900, reino.get("ssoSessionIdleTimeout"))
registrar("eventos de entrada e de administração guardados por um ano (10.5.1)", reino.get("eventsEnabled") and reino.get("adminEventsEnabled")
          and reino.get("eventsExpiration") == 365 * 86400, reino.get("eventsExpiration"))
r = httpx.post(f"{ADMIN_DO_PROVEDOR}/admin/realms/den/users", headers=ADMIN, json={
    "username": f"fraca-{RODADA}@den.test", "email": f"fraca-{RODADA}@den.test", "enabled": True,
    "credentials": [{"type": "password", "value": "senhasemnumeroalgum", "temporary": False}]})
registrar("o provedor recusa senha sem número nem maiúscula", r.status_code == 400, (r.status_code, r.text[:200]))
if r.status_code == 201:
    httpx.delete(r.headers["location"], headers=ADMIN)
conta_no_provedor(f"forte-{RODADA}@den.test", "Senha-Forte-" + RODADA + "9")
registrar("e aceita a que segue a política", True)

print("== borda em modo FIPS 140-3 (DEN_FIPS=sim)")
# A mesma imagem da borda, de lado, numa porta livre: com o módulo FIPS do Go, o TLS só negocia o que a norma aprova.
with tempfile.TemporaryDirectory() as pasta:
    Path(pasta, "Caddyfile").write_text('{\n admin off\n}\nhttps://localhost:19443 {\n tls internal\n respond "ok"\n}\n')
    subprocess.run(["docker", "rm", "-f", "den-fips-teste"], capture_output=True)
    subprocess.run(["docker", "run", "-d", "--name", "den-fips-teste", "--network", "host", "-e", "GODEBUG=fips140=on",
                    "-v", f"{pasta}/Caddyfile:/etc/caddy/Caddyfile:ro", "caddy:2.11-alpine"], check=True, capture_output=True)

    def negocia(*opcoes):
        for _ in range(20):
            r = subprocess.run(["openssl", "s_client", "-connect", "127.0.0.1:19443", "-servername", "localhost", *opcoes],
                               input="", capture_output=True, text=True, timeout=10)
            if "Connection refused" not in r.stderr and "connect:errno" not in r.stderr:
                return "Cipher is (NONE)" not in r.stdout and "Cipher is" in r.stdout
            time.sleep(0.5)
        return None
    try:
        registrar("FIPS: TLS 1.2 com AES-GCM negocia", negocia("-tls1_2", "-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256") is True)
        registrar("FIPS: ChaCha20 (não aprovado) é recusado", negocia("-tls1_2", "-cipher", "ECDHE-ECDSA-CHACHA20-POLY1305") is False)
        registrar("FIPS: curva X25519 (não aprovada) é recusada", negocia("-tls1_3", "-groups", "X25519") is False)
    finally:
        subprocess.run(["docker", "rm", "-f", "den-fips-teste"], capture_output=True)
compose = (Path(__file__).resolve().parents[2] / "infra" / "docker-compose.yml").read_text(encoding="utf-8")
registrar("a borda da instalação recebe o modo pelo DEN_FIPS", "GODEBUG: ${DEN_BORDA_GODEBUG:-}" in compose)

fim()
