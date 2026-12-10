"""Fase 1: conta do Active Directory, contra a instalação de verdade e um controlador de domínio (Samba AD).

    sudo bash infra/laboratorio.sh
    sudo bash testes/rodar.sh testes/fase1/testar_ad.py

Confere que a conta do AD entra no catálogo, que o Den troca a senha dela pela própria conta, por LDAPS (a nova abre o
domínio, a antiga não), que a senha errada no cofre e o certificado que não confere dão motivo claro, que a descoberta
acha as contas privilegiadas do domínio (também por grupo dentro de grupo, e a de serviço com SPN), e que a senha
retirada com controle duplo é trocada quando volta. No fim, devolve ao arquivo do laboratório a senha que ficou valendo.
"""

import re
import ssl
import sys
from pathlib import Path

import httpx
from ldap3 import Connection, Server, Tls

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apoio import RODADA, VALORES, api, banco, esperar, fim, organizacao, pessoa, registrar  # noqa: E402

COFRE = VALORES["DEN_COFRE_ENDERECO"] + "/v1"
RAIZ = {"X-Vault-Token": VALORES["DEN_COFRE_RAIZ"]}
LABORATORIO = "/opt/panthera-den/laboratorio.txt"
DC = ("127.0.0.1", 10636)


def no_cofre(org, recurso):
    return httpx.get(f"{COFRE}/den/data/{org}/{recurso}", headers=RAIZ).json()["data"]["data"]["senha"]


def abre(senha, conta="den-gerenciada"):
    servidor = Server(DC[0], port=DC[1], use_ssl=True, tls=Tls(validate=ssl.CERT_NONE), connect_timeout=10)
    con = Connection(servidor, user=f"{conta}@lab.den.test", password=senha)
    try:
        return con.bind()
    finally:
        con.unbind()


def ultima_troca(recurso):
    return banco.execute("SELECT motivo, estado, erro FROM rotacoes WHERE recurso_id = %s ORDER BY pedida_em DESC LIMIT 1", (recurso,)).fetchone()


def trocou(recurso, motivo=None):
    """A troca acabou, ou a tentativa falhou (a troca que falha fica na fila, com o erro, para tentar de novo)."""
    u = ultima_troca(recurso)
    return u is not None and (u["estado"] != "pendente" or u["erro"] is not None) and (motivo is None or u["motivo"] == motivo)


def recurso(id_):
    return banco.execute("SELECT tipo, alvo_protocolo, alvo_porta, alvo_usuario FROM recursos WHERE id = %s", (id_,)).fetchone()


def estado(retirada):
    return banco.execute("SELECT estado FROM retiradas WHERE id = %s", (retirada,)).fetchone()["estado"]


texto = open(LABORATORIO).read()
senha_do_laboratorio = re.search(r"Senha do AD: (\S+)", texto).group(1)
print(f"== rodada {RODADA}")
org = organizacao(f"ad-{RODADA}")
admin = pessoa(org, "Rita", "administrador")
aprovador = pessoa(org, "Caio", "aprovador")
membro = pessoa(org, "Lia", "membro")
auditor = pessoa(org, "Davi", "auditor")

DADOS = {"tipo": "diretorio", "alvo_host": DC[0], "alvo_porta": DC[1], "alvo_protocolo": "ad", "alvo_autenticacao": "senha",
         "alvo_conferir_certificado": False, "rotacao_dias": 30}
conta = None
try:
    print("== cadastro")
    r = api(membro, "POST", "/api/recursos", json={**DADOS, "nome": f"x-{RODADA}", "alvo_usuario": "den-gerenciada"})
    registrar("membro não cadastra conta do AD", r.status_code == 403, r.status_code)
    r = api(admin, "POST", "/api/recursos", json={**DADOS, "alvo_protocolo": "ssh", "nome": f"y-{RODADA}", "alvo_usuario": "den-gerenciada"})
    registrar("conta do AD só com o protocolo do AD", r.status_code == 422, r.text)
    r = api(admin, "POST", "/api/recursos", json={**DADOS, "nome": f"den-gerenciada-{RODADA}", "alvo_usuario": "den-gerenciada"})
    registrar("a conta do AD entra no catálogo", r.status_code == 201, r.text)
    conta = r.json()["id"]
    item = recurso(conta)
    registrar("como conta do diretório, no controlador de domínio", item["tipo"] == "diretorio" and item["alvo_protocolo"] == "ad"
              and item["alvo_porta"] == DC[1], item)
    api(admin, "PUT", f"/api/recursos/{conta}/credencial", json={"senha": senha_do_laboratorio})
    registrar("a senha do laboratório abre o domínio", abre(senha_do_laboratorio))

    print("== troca pela própria conta")
    r = api(membro, "POST", f"/api/recursos/{conta}/trocar-senha")
    registrar("membro não manda trocar", r.status_code == 403, r.status_code)
    r = api(admin, "POST", f"/api/recursos/{conta}/trocar-senha")
    registrar("a administração manda trocar agora", r.status_code in (200, 202), r.text)
    registrar("o Den troca a senha no controlador", esperar(lambda: trocou(conta, "manual"), 60) and ultima_troca(conta)["estado"] == "feita",
              ultima_troca(conta))
    nova = no_cofre(org, conta)
    registrar("a senha nova está no cofre e é forte", nova != senha_do_laboratorio and len(nova) >= 32)
    registrar("a nova abre o domínio", abre(nova))
    registrar("a antiga não abre mais", not abre(senha_do_laboratorio))
    registrar("nenhuma das duas aparece na auditoria", banco.execute(
        "SELECT count(*) AS n FROM auditoria WHERE dados::text LIKE %s OR dados::text LIKE %s",
        (f"%{nova}%", f"%{senha_do_laboratorio}%")).fetchone()["n"] == 0)

    print("== motivos claros")
    errada = api(admin, "POST", "/api/recursos", json={**DADOS, "nome": f"errada-{RODADA}", "alvo_usuario": "den-gerenciada", "rotacao_dias": None}).json()["id"]
    api(admin, "PUT", f"/api/recursos/{errada}/credencial", json={"senha": "Nao!E#Esta1"})
    api(admin, "POST", f"/api/recursos/{errada}/trocar-senha")
    registrar("senha errada no cofre: a troca falha com o motivo claro",
              esperar(lambda: trocou(errada), 60) and ultima_troca(errada)["estado"] != "feita" and "não abre" in (ultima_troca(errada)["erro"] or ""),
              ultima_troca(errada))
    registrar("e a conta de verdade segue com a senha do cofre", abre(no_cofre(org, conta)))
    conferindo = api(admin, "POST", "/api/recursos", json={**DADOS, "nome": f"conferindo-{RODADA}", "alvo_usuario": "den-gerenciada",
                                                            "alvo_conferir_certificado": True, "rotacao_dias": None}).json()["id"]
    api(admin, "PUT", f"/api/recursos/{conferindo}/credencial", json={"senha": no_cofre(org, conta)})
    api(admin, "POST", f"/api/recursos/{conferindo}/trocar-senha")
    registrar("conferindo o certificado, o controlador de certificado próprio é recusado antes de a senha sair",
              esperar(lambda: trocou(conferindo), 60) and ultima_troca(conferindo)["estado"] != "feita"
              and "CERTIFICATE_VERIFY_FAILED" in (ultima_troca(conferindo)["erro"] or "") and "falar com o servidor" in (ultima_troca(conferindo)["erro"] or ""), ultima_troca(conferindo))
    registrar("e a senha da conta não mudou por isso", abre(no_cofre(org, conta)))
    for x in (errada, conferindo):
        banco.execute("UPDATE rotacoes SET estado = 'falhou' WHERE recurso_id = %s AND estado = 'pendente'", (x,))
        api(admin, "DELETE", f"/api/recursos/{x}/credencial")

    print("== descoberta no domínio")
    r = api(admin, "POST", f"/api/recursos/{conta}/descobrir")
    registrar("a administração pede a varredura do domínio", r.status_code in (200, 202, 409), r.text)

    def varredura():
        return banco.execute("SELECT estado, encontradas, erro FROM varreduras WHERE recurso_id = %s ORDER BY pedida_em DESC LIMIT 1",
                             (conta,)).fetchone()
    registrar("varredura feita, com contas", esperar(lambda: (v := varredura()) and v["estado"] == "feita", 90) and varredura()["encontradas"] >= 5,
              varredura())
    contas = {c["nome"]: c for c in api(auditor, "GET", "/api/descobertas").json()["contas"] if c["destino"].startswith("ad:")}

    def achada(nome):
        return contas.get(nome) or {}
    registrar("administradora do domínio aparece privilegiada e fora do cofre", achada("adm-joana").get("privilegiada")
              and "Domain Admins" in achada("adm-joana")["motivos"] and achada("adm-joana")["situacao"] == "nova", achada("adm-joana"))
    registrar("quem é administrador por grupo dentro de grupo também aparece", achada("ana.ops").get("privilegiada")
              and "Domain Admins" in achada("ana.ops")["motivos"], achada("ana.ops"))
    registrar("o Administrator do domínio aparece", achada("Administrator").get("privilegiada"), achada("Administrator"))
    registrar("conta de serviço com SPN e Backup Operators aparece, com os dois motivos", achada("svc-backup").get("privilegiada")
              and "Backup Operators" in achada("svc-backup")["motivos"] and any("SPN" in m for m in achada("svc-backup")["motivos"]),
              achada("svc-backup"))
    registrar("conta comum aparece sem privilégio", achada("joao") and not achada("joao")["privilegiada"], achada("joao"))
    registrar("a conta do Den aparece como no cofre", achada("den-gerenciada").get("situacao") == "gerenciada", achada("den-gerenciada"))
    r = api(admin, "POST", f"/api/descobertas/{achada('svc-backup')['id']}/gerenciar", json={"nome": f"svc-backup-{RODADA}"})
    registrar("a conta de serviço achada vira conta do AD no catálogo", r.status_code == 201, r.text)
    if r.status_code == 201:
        novo = recurso(r.json()["recurso_id"])
        registrar("no mesmo controlador, com o protocolo do AD", novo["alvo_protocolo"] == "ad" and novo["alvo_usuario"] == "svc-backup"
                  and novo["tipo"] == "diretorio", novo)

    print("== retirada da senha")
    direito = api(admin, "POST", f"/api/recursos/{conta}/direitos", json={"nome": "uso da conta", "privilegiado": True, "exige_aprovacao": True,
                                                                          "horas_maximas": 4}).json()["id"]
    pedido = api(membro, "POST", "/api/pedidos", json={"direito_id": direito, "motivo": "rodar o job de backup", "horas": 2}).json()["id"]
    api(aprovador, "POST", f"/api/pedidos/{pedido}/decidir", json={"aprovar": True, "motivo": "ok"})
    retirada = api(membro, "POST", "/api/retiradas", json={"recurso_id": conta, "motivo": "job de backup, chamado 7781", "minutos": 30}).json()["id"]
    r = api(aprovador, "POST", f"/api/retiradas/{retirada}/decidir", json={"aprovar": True})
    registrar("outra pessoa aprova a retirada", r.status_code == 200 and estado(retirada) == "em_uso", r.text)
    vista = api(membro, "POST", f"/api/retiradas/{retirada}/revelar").json().get("senha")
    registrar("a senha retirada é a que abre o domínio", vista and abre(vista))
    r = api(membro, "POST", f"/api/retiradas/{retirada}/devolver")
    registrar("devolvida, a troca entra na fila", r.status_code == 200 and r.json()["troca_na_fila"], r.text)
    registrar("o Den troca a senha que foi vista", esperar(lambda: trocou(conta, "retirada"), 60) and ultima_troca(conta)["estado"] == "feita",
              ultima_troca(conta))
    registrar("a senha vista não abre mais o domínio, a nova abre", not abre(vista) and abre(no_cofre(org, conta)))

    print("== auditoria")
    acoes = {l["acao"] for l in api(admin, "GET", "/api/auditoria").json()["itens"]}
    registrar("troca, varredura e retirada ficam na auditoria", {"retirada.pedida", "senha.revelada", "retirada.devolvida"} <= acoes, acoes)
    registrar("a cadeia continua inteira", api(admin, "GET", "/api/auditoria/conferir").json()["inteira"])
finally:
    # A conta sai da rotação e a fila se esvazia antes de ler a senha: uma troca atrasada não pode mudar a senha do
    # laboratório depois que ela foi devolvida ao arquivo.
    if conta:
        banco.execute("UPDATE recursos SET rotacao_dias = NULL, rotacionar_apos_uso = false WHERE id = %s", (conta,))
        banco.execute("UPDATE retiradas SET estado = 'encerrada', fechada_em = now() WHERE recurso_id = %s AND estado = 'em_uso'", (conta,))
        banco.execute("UPDATE rotacoes SET estado = 'falhou', erro = 'teste encerrado' WHERE recurso_id = %s AND estado = 'pendente'", (conta,))
        vale = no_cofre(org, conta)
        if vale != senha_do_laboratorio and abre(vale):
            open(LABORATORIO, "w").write(texto.replace(senha_do_laboratorio, vale))

fim()
