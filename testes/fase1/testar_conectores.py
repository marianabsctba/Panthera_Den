"""Fase 1: os conectores de aplicação web, SQL Server, Oracle e equipamento de rede, contra a instalação de verdade.

    sudo bash infra/laboratorio.sh
    sudo bash testes/rodar.sh testes/fase1/testar_conectores.py

Aplicação web: quem tem o acesso abre o painel de laboratório pela porta das aplicações do bastion já com o login (o Basic
que o Den põe a partir do cofre), sem ver a senha; quem não tem não abre; a senha nova gravada no cofre vale na hora; com
o acesso revogado, o login sai do bastion.

SQL Server e Oracle (fora do bastion): o Den troca a senha pela própria conta (a nova entra, a antiga não), dá motivo
claro com a senha errada, acha quem administra o banco, e a senha retirada com controle duplo é trocada quando volta.

Equipamento de rede (o SIMULADOR do Den com o dialeto do Cisco IOS / IOS-XE): o Den troca a senha local mantendo o
privilege 15 e grava a configuração, acha as contas com privilege 15 e o enable secret, e a sessão de quem tem o acesso
passa pelo bastion e fica gravada.

No fim, cada conta de laboratório volta à senha do arquivo do laboratório, para a próxima rodada.
"""

import re
import sys
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "trabalhador"))
from apoio import (RODADA, SENHAS, VALORES, abrir_ssh, api, banco, entrar_no_bastion, esperar, fim, ler_ate, organizacao,  # noqa: E402
                   pessoa, registrar)
from den_trabalhador import bastion, troca, troca_banco, troca_rede  # noqa: E402

COFRE = VALORES["DEN_COFRE_ENDERECO"] + "/v1"
RAIZ = {"X-Vault-Token": VALORES["DEN_COFRE_RAIZ"]}
APLICACOES = VALORES.get("DEN_APLICACOES_PUBLICO", "https://localhost:8444")
LAB = open("/opt/panthera-den/laboratorio.txt", encoding="utf-8").read()
portao = bastion.Bastion.do_env(VALORES)


def do_lab(rotulo):
    achado = re.search(rf"^{re.escape(rotulo)}: (\S+)", LAB, re.M)
    if not achado:
        sys.exit(f"falta no laboratório: {rotulo}. Suba de novo: sudo bash infra/laboratorio.sh")
    return achado[1]


PAINEL = do_lab("Senha do painel")
BANCOS = {"sqlserver": {"porta": 11433, "banco": None, "senha": do_lab("Senha do SQL Server")},
          "oracle": {"porta": 11521, "banco": "FREEPDB1", "senha": do_lab("Senha do Oracle")}}
REDE = {"porta": 12222, "senha": do_lab("Senha do equipamento")}


def conhecidas_da_rede():
    return troca.chaves_conhecidas(portao._pedir("GET", "/ssh/known-hosts").json(), "127.0.0.1", REDE["porta"])


def abre_banco(protocolo, senha):
    try:
        troca_banco.entrar(protocolo, "127.0.0.1", BANCOS[protocolo]["porta"], "den_dba", senha, BANCOS[protocolo]["banco"], False)
        return True
    except Exception:
        return False


def abre_rede(senha):
    try:
        troca_rede.entrar("127.0.0.1", REDE["porta"], "den_admin", senha, conhecidas_da_rede()).fechar()
        return True
    except Exception:
        return False


for protocolo in BANCOS:
    if not abre_banco(protocolo, BANCOS[protocolo]["senha"]):
        sys.exit(f"a senha do laboratório não abre o {protocolo}: suba de novo o laboratório")
if not conhecidas_da_rede() or not abre_rede(REDE["senha"]):
    sys.exit("o equipamento de laboratório não abre com a senha do arquivo (ou o bastion não conhece a chave dele)")


def no_cofre(org, recurso):
    return httpx.get(f"{COFRE}/den/data/{org}/{recurso}", headers=RAIZ).json()["data"]["data"]


def ultima_troca(recurso):
    return banco.execute("SELECT motivo, estado, erro FROM rotacoes WHERE recurso_id = %s ORDER BY pedida_em DESC LIMIT 1", (recurso,)).fetchone()


def trocou(recurso, motivo=None):
    u = ultima_troca(recurso)
    return u is not None and (u["estado"] != "pendente" or u["erro"] is not None) and (motivo is None or u["motivo"] == motivo)


def varredura(recurso):
    return banco.execute("SELECT estado, encontradas, erro FROM varreduras WHERE recurso_id = %s ORDER BY pedida_em DESC LIMIT 1", (recurso,)).fetchone()


def descobrir(recurso, prefixo):
    api(admin, "POST", f"/api/recursos/{recurso}/descobrir")
    feita = esperar(lambda: (v := varredura(recurso)) and v["estado"] != "pendente", 120) and varredura(recurso)["estado"] == "feita"
    contas = {c["nome"]: c for c in api(auditor, "GET", "/api/descobertas").json()["contas"] if c["destino"].startswith(prefixo)}
    return feita, contas


def saida_vazia():
    return esperar(lambda: banco.execute("SELECT count(*) AS n FROM saida WHERE organizacao_id = %s AND concluida_em IS NULL",
                                         (org,)).fetchone()["n"] == 0, 30)


def liberar(recurso, quem, motivo):
    direito = api(admin, "POST", f"/api/recursos/{recurso}/direitos", json={"nome": "uso", "privilegiado": True, "exige_aprovacao": True,
                                                                           "horas_maximas": 2}).json()["id"]
    pedido = api(quem, "POST", "/api/pedidos", json={"direito_id": direito, "motivo": motivo, "horas": 1}).json()["id"]
    api(aprovador, "POST", f"/api/pedidos/{pedido}/decidir", json={"aprovar": True, "motivo": "ok"})
    saida_vazia()
    return direito, banco.execute("SELECT id FROM concessoes WHERE pedido_id = %s", (pedido,)).fetchone()["id"]


def cabecalho_no_bastion(recurso):
    alvo = portao._achar("/targets", f"den-{recurso}")
    return portao._pedir("GET", f"/targets/{alvo['id']}").json()["options"].get("headers") if alvo else None


print(f"== rodada {RODADA}")
org = organizacao(f"conectores-{RODADA}")
admin = pessoa(org, "Ana", "administrador")
aprovador = pessoa(org, "Beto", "aprovador")
membro = pessoa(org, "Cris", "membro")
outro = pessoa(org, "Duda", "membro")
auditor = pessoa(org, "Edu", "auditor")
eu = api(membro, "GET", "/api/eu").json()
eu_outro = api(outro, "GET", "/api/eu").json()
criados = {}
try:
    print("== aplicação web")
    r = api(admin, "POST", "/api/recursos", json={"tipo": "servidor", "nome": f"w-{RODADA}", "alvo_url": "https://127.0.0.1:18443", "alvo_usuario": "operador"})
    registrar("endereço web só em aplicação", r.status_code == 422, r.text)
    r = api(admin, "POST", "/api/recursos", json={"tipo": "aplicacao", "nome": f"w-{RODADA}", "alvo_url": "javascript:alert(1)", "alvo_usuario": "operador"})
    registrar("endereço que não é http(s) é recusado", r.status_code == 422, r.status_code)
    r = api(admin, "POST", "/api/recursos", json={"tipo": "aplicacao", "nome": f"painel-{RODADA}", "alvo_url": "https://127.0.0.1:18443",
                                                   "alvo_usuario": "operador", "alvo_conferir_certificado": False})
    registrar("a aplicação web entra no catálogo", r.status_code == 201, r.text)
    web = criados["web"] = r.json()["id"]
    item = banco.execute("SELECT alvo_protocolo, alvo_host, alvo_porta, alvo_autenticacao, alvo_url, rotaciona FROM recursos WHERE id = %s", (web,)).fetchone()
    registrar("como web, com o endereço e a porta tirados da URL, sem troca automática", item["alvo_protocolo"] == "web" and item["alvo_host"] == "127.0.0.1"
              and item["alvo_porta"] == 18443 and item["alvo_autenticacao"] == "senha" and not item["rotaciona"], item)
    api(admin, "PUT", f"/api/recursos/{web}/credencial", json={"senha": PAINEL})
    registrar("sem ninguém com acesso, o login não está no bastion", not cabecalho_no_bastion(web), cabecalho_no_bastion(web))
    _, concessao_web = liberar(web, membro, "olhar o painel de filas")
    servidores = api(membro, "GET", "/api/meus-servidores").json()
    registrar("a aplicação aparece em Meus servidores, com o endereço das aplicações", any(s["recurso_id"] == web and s["protocolo"] == "web"
              for s in servidores["servidores"]) and servidores["endereco_das_aplicacoes"] == APLICACOES, servidores)
    registrar("com o acesso, o login está no bastion", (cabecalho_no_bastion(web) or {}).get("Authorization", "").startswith("Basic "))
    navegador = entrar_no_bastion(eu["email"], SENHAS[eu["email"]])
    r = navegador.get(f"{APLICACOES}/?warpgate-target=den-{web}", follow_redirects=True)
    registrar("quem tem o acesso abre a aplicação já logada", r.status_code == 200 and "entrou: operador" in r.text, (r.status_code, r.text[:200]))
    r = navegador.get(f"{APLICACOES}/relatorios/hoje")
    registrar("e navega nela", r.status_code == 200 and "/relatorios/hoje" in r.text, r.text[:200])
    registrar("a senha não chega ao navegador", PAINEL not in r.text and all(PAINEL not in v for v in r.headers.values()))
    r = httpx.get(f"{APLICACOES}/?warpgate-target=den-{web}", verify=False, follow_redirects=True)
    registrar("sem entrar no bastion, a aplicação não abre", "entrou:" not in r.text, r.status_code)
    navegador_outro = entrar_no_bastion(eu_outro["email"], SENHAS[eu_outro["email"]])
    r = navegador_outro.get(f"{APLICACOES}/?warpgate-target=den-{web}", follow_redirects=True)
    registrar("quem não tem o acesso não abre", "entrou:" not in r.text, (r.status_code, r.text[:120]))
    r = httpx.get(f"{APLICACOES}/@warpgate", verify=False, follow_redirects=False)
    registrar("as telas do bastion não existem na porta das aplicações", r.status_code in (301, 302) and r.headers["location"].endswith("/servidores"),
              r.status_code)
    sessoes = api(admin, "GET", "/api/sessoes").json()
    registrar("o acesso à aplicação fica nas sessões da console", any(s["alvo"] == f"painel-{RODADA}" for s in sessoes), sessoes[:3])
    api(admin, "PUT", f"/api/recursos/{web}/credencial", json={"senha": "senhaQueNaoE"})
    r = navegador.get(f"{APLICACOES}/?warpgate-target=den-{web}", follow_redirects=True)
    registrar("a senha gravada no cofre vale na hora (a errada não entra)", "entrou:" not in r.text, r.status_code)
    api(admin, "PUT", f"/api/recursos/{web}/credencial", json={"senha": PAINEL})
    r = navegador.get(f"{APLICACOES}/?warpgate-target=den-{web}", follow_redirects=True)
    registrar("e a certa volta a entrar", "entrou: operador" in r.text, r.status_code)
    api(admin, "POST", f"/api/concessoes/{concessao_web}/revogar", json={"motivo": "fim do teste"})
    saida_vazia()
    registrar("com o acesso revogado, o login sai do bastion", esperar(lambda: not cabecalho_no_bastion(web), 30), cabecalho_no_bastion(web))
    r = navegador.get(f"{APLICACOES}/?warpgate-target=den-{web}", follow_redirects=True)
    registrar("e a aplicação não abre mais", "entrou:" not in r.text, r.status_code)

    for protocolo, nome in (("sqlserver", "SQL Server"), ("oracle", "Oracle")):
        lab = BANCOS[protocolo]
        print(f"== {nome}")
        base = {"tipo": "banco", "alvo_host": "127.0.0.1", "alvo_porta": lab["porta"], "alvo_protocolo": protocolo, "alvo_autenticacao": "senha",
                "alvo_conferir_certificado": False, "alvo_banco": lab["banco"], "rotacao_dias": None, "rotacionar_apos_uso": False}
        if protocolo == "oracle":
            r = api(admin, "POST", "/api/recursos", json={**base, "alvo_banco": None, "nome": f"o-{RODADA}", "alvo_usuario": "den_dba"})
            registrar("no Oracle, sem o serviço não entra", r.status_code == 422, r.text)
        r = api(admin, "POST", "/api/recursos", json={**base, "nome": f"{protocolo}-{RODADA}", "alvo_usuario": "den_dba"})
        registrar(f"o {nome} entra no catálogo", r.status_code == 201, r.text)
        recurso = criados[protocolo] = r.json()["id"]
        registrar("com troca automática", banco.execute("SELECT rotaciona FROM recursos WHERE id = %s", (recurso,)).fetchone()["rotaciona"])
        api(admin, "PUT", f"/api/recursos/{recurso}/credencial", json={"senha": lab["senha"]})
        api(admin, "POST", f"/api/recursos/{recurso}/trocar-senha")
        registrar(f"o Den troca a senha no {nome}", esperar(lambda: trocou(recurso, "manual"), 90) and ultima_troca(recurso)["estado"] == "feita",
                  ultima_troca(recurso))
        nova = no_cofre(org, recurso)["senha"]
        registrar("a nova entra, a antiga não", abre_banco(protocolo, nova) and not abre_banco(protocolo, lab["senha"]))
        registrar("nenhuma senha aparece na auditoria", banco.execute("SELECT count(*) AS n FROM auditoria WHERE dados::text LIKE %s OR dados::text LIKE %s",
                                                                      (f"%{nova}%", f"%{lab['senha']}%")).fetchone()["n"] == 0)

        errada = api(admin, "POST", "/api/recursos", json={**base, "nome": f"{protocolo}-errada-{RODADA}", "alvo_usuario": "app_leitura" if protocolo == "sqlserver"
                                                            else "app_ora"}).json()["id"]
        api(admin, "PUT", f"/api/recursos/{errada}/credencial", json={"senha": "naoEstaSenha123"})
        api(admin, "POST", f"/api/recursos/{errada}/trocar-senha")
        registrar("senha errada no cofre: a troca falha com o motivo claro", esperar(lambda: trocou(errada), 90) and ultima_troca(errada)["estado"] != "feita"
                  and "não abre" in (ultima_troca(errada)["erro"] or ""), ultima_troca(errada))
        banco.execute("UPDATE rotacoes SET estado = 'falhou' WHERE recurso_id = %s AND estado = 'pendente'", (errada,))
        api(admin, "DELETE", f"/api/recursos/{errada}/credencial")

        feita, contas = descobrir(recurso, f"{protocolo}://")
        registrar(f"a descoberta no {nome} é feita", feita, varredura(recurso))
        if protocolo == "sqlserver":
            registrar("sysadmin e securityadmin aparecem como privilegiados", contas.get("adm_sql", {}).get("motivos") == ["sysadmin"]
                      and contas.get("sec_ops", {}).get("motivos") == ["securityadmin"], (contas.get("adm_sql"), contas.get("sec_ops")))
            registrar("o login comum aparece sem privilégio", contas.get("app_leitura") and not contas["app_leitura"]["privilegiada"], contas.get("app_leitura"))
            registrar("a conta do Den aparece como no cofre", contas.get("den_dba", {}).get("situacao") == "gerenciada", contas.get("den_dba"))
        else:
            registrar("DBA e GRANT ANY PRIVILEGE aparecem como privilegiados", "DBA" in contas.get("ADM_ORA", {}).get("motivos", [])
                      and "GRANT ANY PRIVILEGE" in contas.get("SEC_ORA", {}).get("motivos", []), (contas.get("ADM_ORA"), contas.get("SEC_ORA")))
            registrar("a conta comum aparece sem privilégio", contas.get("APP_ORA") and not contas["APP_ORA"]["privilegiada"], contas.get("APP_ORA"))
            registrar("as contas do próprio Oracle não aparecem", "SYS" not in contas and "SYSTEM" not in contas, sorted(contas))

        direito, _ = liberar(recurso, membro, f"ajustar um job no {nome}")
        registrar("fora do bastion: não aparece em Meus servidores", not any(s["recurso_id"] == recurso for s in
                                                                         api(membro, "GET", "/api/meus-servidores").json()["servidores"]))
        registrar("e o bastion não ganha alvo dele", portao._achar("/targets", f"den-{recurso}") is None)
        api(admin, "PUT", f"/api/recursos/{recurso}/rotacao", json={"dias": None, "apos_uso": True})
        retirada = api(membro, "POST", "/api/retiradas", json={"recurso_id": recurso, "motivo": "job travado, chamado 77", "minutos": 30}).json()["id"]
        api(aprovador, "POST", f"/api/retiradas/{retirada}/decidir", json={"aprovar": True})
        vista = api(membro, "POST", f"/api/retiradas/{retirada}/revelar").json().get("senha")
        registrar("a senha retirada com controle duplo abre o banco", vista and abre_banco(protocolo, vista))
        api(membro, "POST", f"/api/retiradas/{retirada}/devolver")
        registrar("devolvida, o Den troca a senha vista", esperar(lambda: trocou(recurso, "retirada"), 90) and ultima_troca(recurso)["estado"] == "feita",
                  ultima_troca(recurso))
        registrar("a vista não entra mais", not abre_banco(protocolo, vista) and abre_banco(protocolo, no_cofre(org, recurso)["senha"]))

    print("== equipamento de rede (simulador IOS)")
    base = {"tipo": "rede", "alvo_host": "127.0.0.1", "alvo_porta": REDE["porta"], "rotacao_dias": None, "rotacionar_apos_uso": False}
    r = api(admin, "POST", "/api/recursos", json={**base, "alvo_protocolo": "ssh", "nome": f"r-{RODADA}", "alvo_usuario": "den_admin"})
    registrar("equipamento de rede só com o protocolo do IOS", r.status_code == 422, r.text)
    r = api(admin, "POST", "/api/recursos", json={**base, "nome": f"rtr-{RODADA}", "alvo_usuario": "den_admin"})
    registrar("o equipamento entra no catálogo", r.status_code == 201, r.text)
    rede = criados["rede"] = r.json()["id"]
    item = banco.execute("SELECT alvo_protocolo, alvo_autenticacao, rotaciona FROM recursos WHERE id = %s", (rede,)).fetchone()
    registrar("como IOS, com a senha no cofre e troca automática", item["alvo_protocolo"] == "ios" and item["alvo_autenticacao"] == "senha"
              and item["rotaciona"], item)
    api(admin, "PUT", f"/api/recursos/{rede}/credencial", json={"senha": REDE["senha"]})
    api(admin, "POST", f"/api/recursos/{rede}/trocar-senha")
    registrar("o Den troca a senha local no equipamento", esperar(lambda: trocou(rede, "manual"), 90) and ultima_troca(rede)["estado"] == "feita",
              ultima_troca(rede))
    nova = no_cofre(org, rede)["senha"]
    registrar("a nova entra, a antiga não", abre_rede(nova) and not abre_rede(REDE["senha"]))
    console = troca_rede.entrar("127.0.0.1", REDE["porta"], "den_admin", nova, conhecidas_da_rede())
    gravada = console.comando("show startup-config | include ^username den_admin ")
    console.fechar()
    registrar("a conta segue com privilege 15 e a configuração foi gravada", "privilege 15" in gravada and console.privilegiado, gravada)

    feita, contas = descobrir(rede, "ios://")
    registrar("a descoberta no equipamento é feita", feita, varredura(rede))
    registrar("netops com privilege 15 aparece como privilegiada", contas.get("netops", {}).get("privilegiada"), contas.get("netops"))
    registrar("suporte com privilege 1 aparece sem privilégio", contas.get("suporte") and not contas["suporte"]["privilegiada"], contas.get("suporte"))
    registrar("o enable secret aparece como segredo privilegiado", contas.get("enable", {}).get("tipo") == "segredo" and contas["enable"]["privilegiada"],
              contas.get("enable"))
    registrar("a conta do Den aparece como no cofre", contas.get("den_admin", {}).get("situacao") == "gerenciada", contas.get("den_admin"))

    _, concessao_rede = liberar(rede, membro, "conferir a tabela de rotas")
    registrar("o equipamento aparece em Meus servidores", any(s["recurso_id"] == rede and s["protocolo"] == "ios"
                                                              for s in api(membro, "GET", "/api/meus-servidores").json()["servidores"]))
    navegador = entrar_no_bastion(eu["email"], SENHAS[eu["email"]])
    transporte = abrir_ssh(f"{eu['email']}:den-{rede}", navegador)
    registrar("o SSH pelo bastion abre depois da aprovação", transporte.is_authenticated())
    canal = transporte.open_session()
    canal.get_pty(width=120, height=40)
    canal.invoke_shell()
    ler_ate(canal, "#")
    canal.send("show version\r")
    saida = ler_ate(canal, "uptime")
    registrar("o console do equipamento responde no modo privilegiado, sem a pessoa saber a senha", "simulador" in saida and "den-lab-rtr1#" in saida,
              saida[-300:])
    ativa = next((s for s in api(admin, "GET", "/api/sessoes", params={"ativas": True}).json() if s["alvo"] == f"rtr-{RODADA}"), None)
    registrar("a console mostra a sessão no equipamento", ativa is not None and ativa["pessoa"] == eu["email"])
    api(admin, "POST", f"/api/concessoes/{concessao_rede}/revogar", json={"motivo": "fim do teste"})
    registrar("revogar derruba a sessão", esperar(lambda: canal.closed or canal.exit_status_ready() or not transporte.is_active(), 30))
    transporte.close()
    registrar("a sessão no equipamento ficou gravada", bool(ativa and esperar(lambda: [g for g in portao.gravacoes(ativa["id"]) if g["kind"] == "Terminal"], 20)))

    print("== auditoria")
    registrar("a cadeia continua inteira", api(admin, "GET", "/api/auditoria/conferir").json()["inteira"])
finally:
    # Cada conta do laboratório volta à senha do arquivo, e nada fica trocando sozinho.
    for chave, recurso in criados.items():
        banco.execute("UPDATE recursos SET rotacao_dias = NULL, rotacionar_apos_uso = false WHERE id = %s", (recurso,))
        banco.execute("UPDATE retiradas SET estado = 'encerrada', fechada_em = now() WHERE recurso_id = %s AND estado = 'em_uso'", (recurso,))
        banco.execute("UPDATE rotacoes SET estado = 'falhou', erro = 'teste encerrado' WHERE recurso_id = %s AND estado = 'pendente'", (recurso,))
        try:
            vale = no_cofre(org, recurso)["senha"]
        except Exception:
            continue
        try:
            if chave in BANCOS and vale != BANCOS[chave]["senha"]:
                troca_banco.trocar(chave, "127.0.0.1", BANCOS[chave]["porta"], "den_dba", vale, BANCOS[chave]["senha"], BANCOS[chave]["banco"], False)
            elif chave == "rede" and vale != REDE["senha"]:
                troca_rede.trocar("127.0.0.1", REDE["porta"], "den_admin", vale, REDE["senha"], conhecidas_da_rede())
        except Exception as erro:
            print(f"!! a conta de laboratório de {chave} não voltou à senha do arquivo: {erro}")
fim()
