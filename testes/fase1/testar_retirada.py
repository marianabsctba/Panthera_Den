"""Fase 1: retirada de senha com controle duplo, contra a instalação de verdade.

    sudo bash infra/laboratorio.sh
    sudo bash testes/rodar.sh testes/fase1/testar_retirada.py

Confere quem pode pedir, que ninguém aprova o próprio pedido, que a senha fica com uma pessoa por vez, que só quem
pediu a vê (e cada vez fica na auditoria), que a rotação espera a senha voltar, e que na volta, no vencimento e no
encerramento a senha vista deixa de valer. No fim, devolve ao arquivo do laboratório a senha que ficou valendo.
"""

import re
import sys
import time
from pathlib import Path

import httpx
import paramiko

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apoio import RODADA, VALORES, api, banco, esperar, fim, organizacao, pessoa, registrar  # noqa: E402

COFRE = VALORES["DEN_COFRE_ENDERECO"] + "/v1"
RAIZ = {"X-Vault-Token": VALORES["DEN_COFRE_RAIZ"]}
LABORATORIO = "/opt/panthera-den/laboratorio.txt"


def no_cofre(org, recurso):
    return httpx.get(f"{COFRE}/den/data/{org}/{recurso}", headers=RAIZ).json()["data"]["data"]["senha"]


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


def ultima_troca(recurso):
    return banco.execute("SELECT motivo, estado FROM rotacoes WHERE recurso_id = %s ORDER BY pedida_em DESC LIMIT 1", (recurso,)).fetchone()


def estado(retirada):
    return banco.execute("SELECT estado FROM retiradas WHERE id = %s", (retirada,)).fetchone()["estado"]


texto = open(LABORATORIO).read()
senha_do_laboratorio = re.search(r"Senha \(para testar o cofre\): (\S+)", texto).group(1)
print(f"== rodada {RODADA}")
org = organizacao(f"ret-{RODADA}")
admin = pessoa(org, "Sara", "administrador")
aprovador = pessoa(org, "Teo", "aprovador")
uma = pessoa(org, "Uma", "membro")
vic = pessoa(org, "Vic", "membro")
sem_acesso = pessoa(org, "Zeca", "membro")

servidor = api(admin, "POST", "/api/recursos", json={"tipo": "servidor", "nome": f"console-{RODADA}", "alvo_host": "127.0.0.1", "alvo_porta": 2242,
                                                      "alvo_usuario": "den", "alvo_autenticacao": "senha", "rotacao_dias": 30}).json()["id"]
try:
    api(admin, "PUT", f"/api/recursos/{servidor}/credencial", json={"senha": senha_do_laboratorio})
    shell = api(admin, "POST", f"/api/recursos/{servidor}/direitos", json={"nome": "operação", "privilegiado": False, "exige_aprovacao": True,
                                                                           "horas_maximas": 8}).json()["id"]
    for quem in (uma, vic, aprovador):
        pedido = api(quem, "POST", "/api/pedidos", json={"direito_id": shell, "motivo": "plantão", "horas": 8}).json()["id"]
        api(admin, "POST", f"/api/pedidos/{pedido}/decidir", json={"aprovar": True, "motivo": "ok"})

    print("== pedido")
    r = api(sem_acesso, "POST", "/api/retiradas", json={"recurso_id": servidor, "motivo": "curiosidade", "minutos": 30})
    registrar("sem acesso vigente ao recurso, não pede a senha", r.status_code == 403, r.text)
    r = api(uma, "POST", "/api/retiradas", json={"recurso_id": servidor, "motivo": "console travado, chamado 4521", "minutos": 30})
    registrar("quem tem o acesso pede a senha, com motivo", r.status_code == 201, r.text)
    da_uma = r.json()["id"]
    r = api(uma, "POST", "/api/retiradas", json={"recurso_id": servidor, "motivo": "de novo", "minutos": 30})
    registrar("um pedido aberto por pessoa", r.status_code == 409, r.status_code)
    r = api(uma, "POST", f"/api/retiradas/{da_uma}/revelar")
    registrar("antes da aprovação, a senha não aparece", r.status_code == 409, r.status_code)

    do_teo = api(aprovador, "POST", "/api/retiradas", json={"recurso_id": servidor, "motivo": "conferir backup", "minutos": 30}).json()["id"]
    r = api(aprovador, "POST", f"/api/retiradas/{do_teo}/decidir", json={"aprovar": True})
    registrar("controle duplo: quem aprova não aprova o próprio pedido", r.status_code == 403 and "outra pessoa" in r.text, r.text)
    api(aprovador, "POST", f"/api/retiradas/{do_teo}/cancelar")
    registrar("quem pediu cancela o próprio pedido", estado(do_teo) == "cancelada")

    r = api(uma, "POST", f"/api/retiradas/{da_uma}/decidir", json={"aprovar": True})
    registrar("membro não decide", r.status_code == 403, r.status_code)
    r = api(aprovador, "POST", f"/api/retiradas/{da_uma}/decidir", json={"aprovar": True})
    registrar("outra pessoa aprova, e a senha fica com quem pediu", r.status_code == 200 and estado(da_uma) == "em_uso", r.text)

    print("== uma pessoa por vez")
    do_vic = api(vic, "POST", "/api/retiradas", json={"recurso_id": servidor, "motivo": "rodar atualização", "minutos": 5}).json()["id"]
    r = api(aprovador, "POST", f"/api/retiradas/{do_vic}/decidir", json={"aprovar": True})
    registrar("enquanto a senha está com alguém, não sai para outra pessoa", r.status_code == 409 and "Uma" in r.text, r.text)
    r = api(vic, "POST", f"/api/retiradas/{da_uma}/revelar")
    registrar("só quem pediu vê a senha", r.status_code == 403, r.status_code)

    r = api(uma, "POST", f"/api/retiradas/{da_uma}/revelar")
    revelada = r.json().get("senha") if r.status_code == 200 else None
    registrar("aprovada, a senha aparece para quem pediu, sem guardar em cache", revelada == no_cofre(org, servidor) and r.headers.get("cache-control") == "no-store",
              r.status_code)
    registrar("e é a senha de verdade do servidor", abre(revelada))
    api(uma, "POST", f"/api/retiradas/{da_uma}/revelar")
    vezes = banco.execute("SELECT vezes_revelada FROM retiradas WHERE id = %s", (da_uma,)).fetchone()["vezes_revelada"]
    registrar("cada vez que a senha aparece fica contada", vezes == 2, vezes)

    print("== a rotação espera")
    banco.execute("UPDATE recursos SET credencial_trocada_em = now() - interval '31 days', credencial_gravada_em = now() - interval '31 days' WHERE id = %s",
                  (servidor,))
    time.sleep(25)
    registrar("vencido o prazo, a troca não acontece enquanto a senha está com alguém",
              ultima_troca(servidor) is None and no_cofre(org, servidor) == revelada, ultima_troca(servidor))
    banco.execute("UPDATE recursos SET credencial_trocada_em = now(), credencial_gravada_em = now() WHERE id = %s", (servidor,))

    print("== devolução")
    r = api(uma, "POST", f"/api/retiradas/{da_uma}/devolver")
    registrar("devolvida, a troca da senha entra na fila", r.status_code == 200 and r.json()["troca_na_fila"], r.text)
    trocou = esperar(lambda: (u := ultima_troca(servidor)) is not None and u["motivo"] == "retirada" and u["estado"] == "feita", 60)
    registrar("o Den troca a senha que foi vista", trocou, ultima_troca(servidor))
    nova = no_cofre(org, servidor)
    registrar("a senha vista não abre mais o servidor, a nova abre", not abre(revelada) and abre(nova))
    r = api(uma, "POST", f"/api/retiradas/{da_uma}/revelar")
    registrar("depois de devolver, a senha não aparece mais", r.status_code == 409, r.status_code)

    print("== vencimento")
    api(aprovador, "POST", f"/api/retiradas/{do_vic}/decidir", json={"aprovar": True})
    registrar("a senha voltou, e agora sai para a próxima pessoa", estado(do_vic) == "em_uso")
    banco.execute("UPDATE retiradas SET vence_em = now() - interval '1 second' WHERE id = %s", (do_vic,))
    registrar("no fim do prazo, a retirada volta sozinha", esperar(lambda: estado(do_vic) == "vencida", 30), estado(do_vic))
    registrar("quem não chegou a ver a senha não provoca troca", no_cofre(org, servidor) == nova)

    print("== encerramento")
    de_novo = api(uma, "POST", "/api/retiradas", json={"recurso_id": servidor, "motivo": "ver log no console", "minutos": 60}).json()["id"]
    api(aprovador, "POST", f"/api/retiradas/{de_novo}/decidir", json={"aprovar": True})
    vista = api(uma, "POST", f"/api/retiradas/{de_novo}/revelar").json()["senha"]
    r = api(vic, "POST", f"/api/retiradas/{de_novo}/encerrar")
    registrar("membro não tira a senha de outra pessoa", r.status_code == 403, r.status_code)
    r = api(admin, "POST", f"/api/retiradas/{de_novo}/encerrar")
    registrar("a administração tira a senha de quem está com ela antes do prazo", r.status_code == 200 and estado(de_novo) == "encerrada", r.text)
    registrar("e a senha vista é trocada", esperar(lambda: no_cofre(org, servidor) != vista and ultima_troca(servidor)["estado"] == "feita", 60)
              and not abre(vista))

    print("== negação e auditoria")
    negar = api(vic, "POST", "/api/retiradas", json={"recurso_id": servidor, "motivo": "olhar", "minutos": 30}).json()["id"]
    r = api(aprovador, "POST", f"/api/retiradas/{negar}/decidir", json={"aprovar": False, "motivo": ""})
    registrar("negar exige motivo", r.status_code == 422, r.status_code)
    api(aprovador, "POST", f"/api/retiradas/{negar}/decidir", json={"aprovar": False, "motivo": "use o bastion"})
    registrar("pedido negado com motivo", estado(negar) == "negada")
    registrar("a senha não aparece em nenhum lugar do Den", banco.execute(
        "SELECT count(*) AS n FROM auditoria WHERE dados::text LIKE %s", (f"%{revelada}%",)).fetchone()["n"] == 0)
    acoes = {l["acao"] for l in api(admin, "GET", "/api/auditoria").json()["itens"]}
    registrar("pedido, decisão, cada visualização, devolução, vencimento e encerramento ficam na auditoria",
              {"retirada.pedida", "retirada.aprovada", "retirada.negada", "senha.revelada", "retirada.devolvida", "retirada.vencida",
               "retirada.encerrada", "retirada.cancelada"} <= acoes, acoes)
    painel = api(admin, "GET", "/api/panorama").json()
    registrar("o panorama mostra as senhas retiradas agora", painel["senhas_retiradas"] == 0, painel["senhas_retiradas"])
    registrar("a cadeia continua inteira", api(admin, "GET", "/api/auditoria/conferir").json()["inteira"])
finally:
    # O servidor deste teste sai da rotação e a fila dele se esvazia antes de ler a senha: uma troca atrasada não pode
    # mudar a senha do laboratório depois que ela foi devolvida ao arquivo. Cancelar espera a troca em andamento acabar.
    banco.execute("UPDATE recursos SET rotacao_dias = NULL, rotacionar_apos_uso = false WHERE id = %s", (servidor,))
    banco.execute("UPDATE retiradas SET estado = 'encerrada', fechada_em = now() WHERE recurso_id = %s AND estado = 'em_uso'", (servidor,))
    banco.execute("UPDATE rotacoes SET estado = 'falhou', erro = 'teste encerrado' WHERE recurso_id = %s AND estado = 'pendente'", (servidor,))
    vale = no_cofre(org, servidor)
    if abre(vale):
        open(LABORATORIO, "w").write(texto.replace(senha_do_laboratorio, vale))

fim()
