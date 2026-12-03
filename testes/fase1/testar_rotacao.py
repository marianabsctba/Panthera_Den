"""Fase 1: rotação das senhas de servidor guardadas no cofre, contra a instalação de verdade.

    sudo bash infra/laboratorio.sh
    sudo bash testes/rodar.sh testes/fase1/testar_rotacao.py

Confere a troca na hora, a troca depois do uso (com uma sessão de verdade pelo bastion entrando com a senha do
cofre), a troca por prazo e a falha que não perde a senha atual. No fim, devolve ao arquivo do laboratório a senha
que ficou valendo, para os outros testes e a demonstração continuarem entrando.
"""

import re
import secrets
import sys
from pathlib import Path

import httpx
import paramiko

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apoio import (RODADA, SENHAS, VALORES, abrir_ssh, api, banco, entrar_no_bastion, esperar, fim, ler_ate, organizacao,  # noqa: E402
                   pessoa, registrar)

COFRE = VALORES["DEN_COFRE_ENDERECO"] + "/v1"
RAIZ = {"X-Vault-Token": VALORES["DEN_COFRE_RAIZ"]}
LABORATORIO = "/opt/panthera-den/laboratorio.txt"


def no_cofre(org, recurso):
    return httpx.get(f"{COFRE}/den/data/{org}/{recurso}", headers=RAIZ).json()["data"]["data"]


def abre(senha):
    cliente = paramiko.SSHClient()
    cliente.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        cliente.connect("127.0.0.1", 2242, "den", senha, allow_agent=False, look_for_keys=False, timeout=10)
        return True
    except paramiko.AuthenticationException:
        return False
    finally:
        cliente.close()


def ultima(recurso):
    return banco.execute("SELECT estado, motivo, erro, tentativas FROM rotacoes WHERE recurso_id = %s ORDER BY pedida_em DESC LIMIT 1",
                         (recurso,)).fetchone()


def troca_feita(recurso, motivo, segundos=60):
    return esperar(lambda: (u := ultima(recurso)) is not None and u["motivo"] == motivo and u["estado"] == "feita", segundos)


texto = open(LABORATORIO).read()
senha_do_laboratorio = re.search(r"Senha \(para testar o cofre\): (\S+)", texto).group(1)
print(f"== rodada {RODADA}")
org = organizacao(f"rot-{RODADA}")
admin = pessoa(org, "Sara", "administrador")
aprovador = pessoa(org, "Teo", "aprovador")
membro = pessoa(org, "Uma", "membro")
eu = api(admin, "GET", "/api/eu").json()

servidor = api(admin, "POST", "/api/recursos", json={"tipo": "servidor", "nome": f"legado-{RODADA}", "alvo_host": "127.0.0.1", "alvo_porta": 2242,
                                                      "alvo_usuario": "den", "alvo_autenticacao": "senha", "rotacao_dias": 30}).json()["id"]
try:
    print("== na hora")
    r = api(admin, "POST", f"/api/recursos/{servidor}/trocar-senha")
    registrar("sem senha gravada, não há o que trocar", r.status_code == 422, r.status_code)
    api(admin, "PUT", f"/api/recursos/{servidor}/credencial", json={"senha": senha_do_laboratorio})
    r = api(membro, "POST", f"/api/recursos/{servidor}/trocar-senha")
    registrar("membro não pede troca", r.status_code == 403, r.status_code)
    r = api(admin, "POST", f"/api/recursos/{servidor}/trocar-senha")
    registrar("o pedido de troca entra na fila", r.status_code == 202, r.text)
    r = api(admin, "POST", f"/api/recursos/{servidor}/trocar-senha")
    registrar("uma troca na fila por servidor", r.status_code in (202, 409), r.status_code)
    registrar("o rotacionador troca em segundos", troca_feita(servidor, "manual"), ultima(servidor))
    atual = no_cofre(org, servidor)
    registrar("a senha nova está no cofre, sem sobra de troca pela metade", atual["senha"] != senha_do_laboratorio and "senha_em_troca" not in atual, list(atual))
    registrar("a senha nova abre o servidor", abre(atual["senha"]))
    registrar("e a antiga não abre mais", not abre(senha_do_laboratorio))
    registrar("a senha não aparece em nenhum lugar do Den", banco.execute(
        "SELECT (SELECT count(*) FROM auditoria WHERE dados::text LIKE %s) + (SELECT count(*) FROM rotacoes WHERE coalesce(erro, '') LIKE %s) AS n",
        (f"%{atual['senha']}%", f"%{atual['senha']}%")).fetchone()["n"] == 0)
    historico = api(admin, "GET", f"/api/recursos/{servidor}/rotacoes").json()
    registrar("o histórico mostra quem pediu e quando trocou", historico and historico[0]["pedida_por"] == "Sara" and historico[0]["feita_em"], historico[:1])

    print("== depois do uso, pelo bastion")
    shell = api(admin, "POST", f"/api/recursos/{servidor}/direitos", json={"nome": "shell", "privilegiado": True, "exige_aprovacao": True,
                                                                           "horas_maximas": 1}).json()["id"]
    pedido = api(admin, "POST", "/api/pedidos", json={"direito_id": shell, "motivo": "manutenção", "horas": 1}).json()["id"]
    api(aprovador, "POST", f"/api/pedidos/{pedido}/decidir", json={"aprovar": True, "motivo": "ok"})
    esperar(lambda: banco.execute("SELECT count(*) AS n FROM saida WHERE organizacao_id = %s AND concluida_em IS NULL", (org,)).fetchone()["n"] == 0, 30)
    marca = secrets.token_hex(4)
    transporte = abrir_ssh(f"{eu['email']}:den-{servidor}", entrar_no_bastion(eu["email"], SENHAS[eu["email"]]))
    canal = transporte.open_session()
    canal.get_pty()
    canal.invoke_shell()
    ler_ate(canal, "$")
    canal.send(f"echo rotacao-{marca}\n")
    registrar("o bastion entra no servidor com a senha do cofre, sem ninguém vê-la", f"rotacao-{marca}" in ler_ate(canal, f"rotacao-{marca}\r\n"))
    transporte.close()
    registrar("enquanto alguém tem o acesso, a troca de depois do uso espera", ultima(servidor)["motivo"] == "manual")
    concessao = banco.execute("SELECT id FROM concessoes WHERE pedido_id = %s", (pedido,)).fetchone()["id"]
    antes_do_uso = no_cofre(org, servidor)["senha"]
    api(admin, "POST", f"/api/concessoes/{concessao}/revogar", json={"motivo": "manutenção concluída"})
    registrar("fechada a janela de acesso, a senha é trocada sozinha", troca_feita(servidor, "apos_uso"), ultima(servidor))
    depois = no_cofre(org, servidor)["senha"]
    registrar("a senha usada na sessão não vale mais", depois != antes_do_uso and abre(depois) and not abre(antes_do_uso))

    print("== por prazo")
    banco.execute("UPDATE recursos SET credencial_trocada_em = now() - interval '31 days', credencial_gravada_em = now() - interval '31 days' WHERE id = %s",
                  (servidor,))
    registrar("vencido o prazo, a senha é trocada sozinha", troca_feita(servidor, "prazo"), ultima(servidor))
    final = no_cofre(org, servidor)["senha"]
    registrar("e a nova abre o servidor", abre(final))

    print("== falha")
    quebrado = api(admin, "POST", "/api/recursos", json={"tipo": "servidor", "nome": f"senha-errada-{RODADA}", "alvo_host": "127.0.0.1", "alvo_porta": 2242,
                                                          "alvo_usuario": "den", "alvo_autenticacao": "senha"}).json()["id"]
    api(admin, "PUT", f"/api/recursos/{quebrado}/credencial", json={"senha": "esta-nao-e-a-senha-1A"})
    api(admin, "POST", f"/api/recursos/{quebrado}/trocar-senha")
    registrar("a troca que falha fica registrada, com o motivo", esperar(lambda: (ultima(quebrado) or {}).get("tentativas", 0) >= 1, 60), ultima(quebrado))
    registrar("e a senha que estava no cofre não se perde", no_cofre(org, quebrado)["senha"] == "esta-nao-e-a-senha-1A")
    registrar("o servidor de verdade não foi mexido", abre(final))
    acoes = {l["acao"] for l in api(admin, "GET", "/api/auditoria").json()["itens"]}
    registrar("trocas e falhas ficam na auditoria", {"credencial.trocada", "credencial.troca_falhou", "rotacao.pedida"} <= acoes, acoes)
    registrar("a cadeia continua inteira", api(admin, "GET", "/api/auditoria/conferir").json()["inteira"])
    # O servidor com senha errada sai da fila, para o rotacionador não ficar tentando à toa.
    banco.execute("UPDATE rotacoes SET estado = 'falhou' WHERE recurso_id = %s AND estado = 'pendente'", (quebrado,))
finally:
    # Sai da rotação e a fila se esvazia antes de ler a senha, para nenhuma troca atrasada deste teste mudar a senha do
    # laboratório por baixo dos outros. Cancelar espera a troca em andamento acabar.
    banco.execute("UPDATE recursos SET rotacao_dias = NULL, rotacionar_apos_uso = false WHERE id = %s", (servidor,))
    banco.execute("UPDATE rotacoes SET estado = 'falhou', erro = 'teste encerrado' WHERE recurso_id = %s AND estado = 'pendente'", (servidor,))
    # O laboratório fica com a senha que valer agora, para os outros testes e a demonstração.
    vale = no_cofre(org, servidor)["senha"] if banco.execute("SELECT credencial_gravada_em FROM recursos WHERE id = %s",
                                                              (servidor,)).fetchone()["credencial_gravada_em"] else senha_do_laboratorio
    if abre(vale):
        open(LABORATORIO, "w").write(texto.replace(senha_do_laboratorio, vale))

fim()
