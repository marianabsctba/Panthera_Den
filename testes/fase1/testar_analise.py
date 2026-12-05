"""Fase 1: análise de sessão em tempo real, contra a instalação de verdade.

    sudo bash infra/laboratorio.sh
    sudo bash testes/rodar.sh testes/fase1/testar_analise.py

Abre sessões de verdade pelo bastion (SSH no servidor de laboratório e PostgreSQL no banco de laboratório) e confere
que as regras de fábrica alertam, que a regra da organização derruba a sessão e, quando manda, revoga o acesso, e
que desligar uma regra de fábrica vale só para a organização. Só comandos inofensivos: as regras de derrubar usam
palavras que o próprio teste inventa.
"""

import re
import secrets
import sys
import threading
from pathlib import Path

import psycopg

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apoio import (RODADA, SENHAS, abrir_ssh, api, aprovar_quando_pedir, banco, entrar_no_bastion, esperar, fim, ler_ate,  # noqa: E402
                   organizacao, pessoa, registrar)

LABORATORIO = "/opt/panthera-den/laboratorio.txt"
texto = open(LABORATORIO).read()
senha_ssh = re.search(r"Senha \(para testar o cofre\): (\S+)", texto).group(1)
senha_pg = re.search(r"Senha do PostgreSQL: (\S+)", texto).group(1)


def eventos(sessao_id):
    return banco.execute("SELECT regra, gravidade, acao, trecho FROM eventos_de_sessao WHERE sessao_id = %s ORDER BY criado_em", (sessao_id,)).fetchall()


def sessao_ativa(email, recurso):
    sessoes = api(admin, "GET", "/api/sessoes?ativas=true").json()
    return next((s for s in sessoes if s["alvo"] == recurso and s["pessoa"] == email), None)


def conceder(recurso):
    direito = api(admin, "POST", f"/api/recursos/{recurso}/direitos", json={"nome": "operação", "privilegiado": True, "exige_aprovacao": True,
                                                                            "horas_maximas": 1}).json()["id"]
    pedido = api(admin, "POST", "/api/pedidos", json={"direito_id": direito, "motivo": "plantão", "horas": 1}).json()["id"]
    api(aprovador, "POST", f"/api/pedidos/{pedido}/decidir", json={"aprovar": True, "motivo": "ok"})
    esperar(lambda: banco.execute("SELECT count(*) AS n FROM saida WHERE organizacao_id = %s AND concluida_em IS NULL", (org,)).fetchone()["n"] == 0, 30)
    return banco.execute("SELECT id FROM concessoes WHERE pedido_id = %s", (pedido,)).fetchone()["id"]


def shell(email, recurso):
    transporte = abrir_ssh(f"{email}:den-{recurso}", entrar_no_bastion(email, SENHAS[email]))
    canal = transporte.open_session()
    canal.get_pty()
    canal.invoke_shell()
    ler_ate(canal, "$")
    return transporte, canal


print(f"== rodada {RODADA}")
org = organizacao(f"anl-{RODADA}")
admin = pessoa(org, "Lara", "administrador")
aprovador = pessoa(org, "Davi", "aprovador")
eu = api(admin, "GET", "/api/eu").json()
proibido, revogar = f"den-proibido-{RODADA}", f"den-revogar-{RODADA}"

print("== regras")
regras = api(admin, "GET", "/api/analise").json()["regras"]
registrar("as regras de fábrica vêm ligadas", len([r for r in regras if r["de_fabrica"] and r["ativa"]]) >= 15, len(regras))
r = api(aprovador, "POST", "/api/regras-de-sessao", json={"nome": "x", "onde": "terminal", "padrao": "x", "gravidade": "alta"})
registrar("quem aprova pedidos não mexe nas regras", r.status_code == 403, r.status_code)
r = api(admin, "POST", "/api/regras-de-sessao", json={"nome": "quebrada", "onde": "terminal", "padrao": "(sem fechar", "gravidade": "alta"})
registrar("padrão inválido é recusado", r.status_code == 422, r.text)
r = api(admin, "POST", "/api/regras-de-sessao", json={"nome": "Palavra proibida", "onde": "terminal", "padrao": proibido, "gravidade": "critica",
                                                      "acao": "encerrar"})
registrar("a organização cria a regra dela, que derruba a sessão", r.status_code == 201, r.text)
api(admin, "POST", "/api/regras-de-sessao", json={"nome": "Palavra que revoga", "onde": "terminal", "padrao": revogar, "gravidade": "critica",
                                                  "acao": "encerrar_e_revogar"})

servidor = api(admin, "POST", "/api/recursos", json={"tipo": "servidor", "nome": f"app-{RODADA}", "alvo_host": "127.0.0.1", "alvo_porta": 2242,
                                                      "alvo_usuario": "den", "alvo_autenticacao": "senha", "rotacao_dias": None,
                                                      "rotacionar_apos_uso": False}).json()["id"]
api(admin, "PUT", f"/api/recursos/{servidor}/credencial", json={"senha": senha_ssh})
concessao = conceder(servidor)

print("== terminal: alerta")
transporte, canal = shell(eu["email"], servidor)
marca = secrets.token_hex(3)
canal.send("history -c\n")
canal.send("cat /etc/shadow\n")
canal.send(f"echo tranquilo-{marca}\n")
ler_ate(canal, f"tranquilo-{marca}\r\n")
sessao = esperar(lambda: sessao_ativa(eu["email"], f"app-{RODADA}"), 20) and sessao_ativa(eu["email"], f"app-{RODADA}")
sessao_id = sessao["id"] if sessao else None
achou = esperar(lambda: {"Apagar o histórico de comandos", "Ler as senhas do sistema"} <= {e["regra"] for e in eventos(sessao_id)}, 30)
registrar("apagar o histórico e ler /etc/shadow viram alertas, enquanto a sessão acontece", achou, eventos(sessao_id))
registrar("o comando comum não alerta", not any(f"tranquilo-{marca}" in e["trecho"] for e in eventos(sessao_id)))
registrar("alerta sem derrubar: a sessão continua", transporte.is_active() and sessao_ativa(eu["email"], f"app-{RODADA}") is not None)

print("== terminal: derrubar")
canal.send(f"echo {proibido}\n")
caiu = esperar(lambda: not transporte.is_active() or canal.closed or canal.exit_status_ready(), 30)
registrar("a regra da organização derruba a sessão em segundos", caiu)
registrar("o evento diz que a sessão foi derrubada", any(e["acao"] == "encerrou" and proibido in e["trecho"] for e in eventos(sessao_id)), eventos(sessao_id))
transporte.close()
registrar("o acesso continua: derrubar não é revogar", banco.execute("SELECT revogada_em FROM concessoes WHERE id = %s", (concessao,)).fetchone()["revogada_em"] is None)
lista = {s["id"]: s for s in api(admin, "GET", "/api/sessoes").json()}
registrar("a lista de sessões mostra os alertas e que a análise derrubou", lista.get(sessao_id, {}).get("alertas", 0) >= 3
          and lista[sessao_id]["derrubada_pela_analise"] and lista[sessao_id]["gravidade"] == "critica", lista.get(sessao_id))
momentos = [float(e["momento"]) for e in api(admin, "GET", f"/api/sessoes/{sessao_id}/eventos").json()]
registrar("cada alerta traz o momento na gravação, em ordem", momentos == sorted(momentos) and all(m >= 0 for m in momentos), momentos)

print("== regra de fábrica desligada só aqui")
sombra = next(r for r in regras if r["nome"] == "Ler as senhas do sistema")
api(admin, "POST", f"/api/regras-de-sessao/{sombra['id']}/ligar", json={"ativa": False})
registrar("desligada para esta organização", not next(r for r in api(admin, "GET", "/api/analise").json()["regras"] if r["id"] == sombra["id"])["ativa"])
outra = organizacao(f"anl2-{RODADA}")
outro_admin = pessoa(outra, "Rita", "administrador")
registrar("e continua ligada nas outras", next(r for r in api(outro_admin, "GET", "/api/analise").json()["regras"] if r["id"] == sombra["id"])["ativa"])
registrar("a regra da organização não aparece para as outras", not any(r["nome"] == "Palavra proibida" for r in api(outro_admin, "GET", "/api/analise").json()["regras"]))

print("== terminal: derrubar e revogar")
transporte, canal = shell(eu["email"], servidor)
canal.send("cat /etc/shadow\n")
canal.send(f"echo {revogar}\n")
esperar(lambda: not transporte.is_active() or canal.closed or canal.exit_status_ready(), 30)
segunda = banco.execute("""SELECT sessao_id FROM eventos_de_sessao WHERE organizacao_id = %s AND trecho LIKE %s ORDER BY criado_em DESC LIMIT 1""",
                        (org, f"%{revogar}%")).fetchone()
registrar("a regra que revoga derruba a sessão", segunda is not None and any(e["acao"] == "encerrou_e_revogou" for e in eventos(segunda["sessao_id"])))
registrar("e revoga o acesso da pessoa ao servidor", esperar(lambda: banco.execute("SELECT revogada_em FROM concessoes WHERE id = %s",
                                                                                     (concessao,)).fetchone()["revogada_em"] is not None, 15))
registrar("com a regra de fábrica desligada, ler /etc/shadow não alerta aqui",
          segunda is not None and not any(e["regra"] == "Ler as senhas do sistema" for e in eventos(segunda["sessao_id"])))
transporte.close()

print("== banco")
banco_pg = api(admin, "POST", "/api/recursos", json={"tipo": "banco", "nome": f"loja-{RODADA}", "alvo_host": "127.0.0.1", "alvo_porta": 5462,
                                                      "alvo_usuario": "den_dba", "alvo_protocolo": "postgres", "alvo_banco": "loja",
                                                      "alvo_autenticacao": "senha", "rotacao_dias": None, "rotacionar_apos_uso": False,
                                                      # O PostgreSQL do laboratório tem TLS com certificado próprio.
                                                      "alvo_conferir_certificado": False}).json()["id"]
api(admin, "PUT", f"/api/recursos/{banco_pg}/credencial", json={"senha": senha_pg})
conceder(banco_pg)
nav = entrar_no_bastion(eu["email"], SENHAS[eu["email"]])
parar, aprovado = threading.Event(), threading.Event()
threading.Thread(target=aprovar_quando_pedir, args=(nav, parar, aprovado), daemon=True).start()
try:
    with psycopg.connect(host="127.0.0.1", port=55432, user=f"{eu['email']}#den-{banco_pg}", password="", dbname="loja", sslmode="require",
                         connect_timeout=40, autocommit=True) as con:
        con.execute(f"DROP TABLE IF EXISTS nao_existe_{RODADA}")
        con.execute("SELECT count(*) FROM pg_tables WHERE schemaname = 'public'")
        con.execute(f"CREATE TEMP TABLE rascunho_{RODADA} (a int)")
        con.execute(f"UPDATE rascunho_{RODADA} SET a = 1 WHERE a = 2")
        con.execute(f"DELETE FROM rascunho_{RODADA}")
        consultas = esperar(lambda: len(banco.execute("SELECT 1 FROM eventos_de_sessao WHERE organizacao_id = %s AND protocolo = 'PostgreSQL'",
                                                      (org,)).fetchall()) >= 2, 30)
finally:
    parar.set()
alertas_pg = banco.execute("SELECT regra, trecho FROM eventos_de_sessao WHERE organizacao_id = %s AND protocolo = 'PostgreSQL'", (org,)).fetchall()
regras_pg = {a["regra"] for a in alertas_pg}
registrar("no banco, DROP TABLE vira alerta crítico", "Apagar tabela, esquema ou banco" in regras_pg, alertas_pg)
registrar("DELETE sem WHERE vira alerta; UPDATE com WHERE e SELECT, não",
          any(a["regra"] == "Apagar ou mudar tudo, sem filtro" and "DELETE" in a["trecho"] for a in alertas_pg)
          and not any("UPDATE" in a["trecho"] or "SELECT" in a["trecho"] for a in alertas_pg), alertas_pg)

print("== painel e auditoria")
registrar("o panorama conta os alertas graves do dia", api(admin, "GET", "/api/panorama").json()["alertas_de_sessao"] >= 3)
acoes = {l["acao"] for l in api(admin, "GET", "/api/auditoria").json()["itens"]}
registrar("alertas, sessões derrubadas, acesso revogado e mudanças de regra ficam na auditoria",
          {"sessao.alerta", "sessao.derrubada", "acesso.revogado", "regra_de_sessao.criada", "regra_de_sessao.desligada"} <= acoes, acoes)
registrar("a cadeia continua inteira", api(admin, "GET", "/api/auditoria/conferir").json()["inteira"])

fim()
