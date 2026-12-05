"""Fase 1: descoberta de contas privilegiadas, contra a instalação de verdade.

    sudo bash infra/laboratorio.sh
    sudo bash testes/rodar.sh testes/fase1/testar_descoberta.py

Varre o servidor Linux, o PostgreSQL, o MySQL e o cluster do laboratório com a credencial do cofre, confere que
as contas privilegiadas aparecem (e a do Den como gerenciada), traz uma conta para o cofre, ignora outra com motivo,
e confere que a próxima varredura respeita as decisões e marca a conta que sumiu.
"""

import re
import secrets
import sys
from pathlib import Path

import psycopg

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apoio import RODADA, api, banco, esperar, fim, organizacao, pessoa, registrar  # noqa: E402

LABORATORIO = "/opt/panthera-den/laboratorio.txt"
texto = open(LABORATORIO).read()
senhas = {
    "ssh": re.search(r"Senha \(para testar o cofre\): (\S+)", texto).group(1),
    "postgres": re.search(r"Senha do PostgreSQL: (\S+)", texto).group(1),
    "mysql": re.search(r"Senha do MySQL: (\S+)", texto).group(1),
    "kubernetes": re.search(r"Token do Kubernetes: (\S+)", texto).group(1),
}
destinos = {
    "ssh": {"tipo": "servidor", "alvo_porta": 2242, "alvo_usuario": "den"},
    "postgres": {"tipo": "banco", "alvo_porta": 5462, "alvo_usuario": "den_dba", "alvo_banco": "loja", "alvo_conferir_certificado": False},
    "mysql": {"tipo": "banco", "alvo_porta": 3316, "alvo_usuario": "den_dba", "alvo_banco": "loja", "alvo_conferir_certificado": False},
    "kubernetes": {"tipo": "cluster", "alvo_porta": 16443, "alvo_usuario": "den-admin", "alvo_conferir_certificado": False},
}

print(f"== rodada {RODADA}")
org = organizacao(f"desc-{RODADA}")
admin = pessoa(org, "Rui", "administrador")
auditor = pessoa(org, "Ana", "auditor")
membro = pessoa(org, "Bia", "membro")

# Um papel de banco privilegiado e passageiro, para ver a conta aparecer e depois sumir.
temporario = f"tmp_{RODADA}"
with psycopg.connect(host="127.0.0.1", port=5462, user="den_dba", password=senhas["postgres"], dbname="loja", autocommit=True) as pg:
    pg.execute(f"CREATE ROLE {temporario} LOGIN SUPERUSER PASSWORD '{secrets.token_hex(12)}'")

recursos = {}
try:
    print("== varredura")
    for protocolo, dados in destinos.items():
        recursos[protocolo] = api(admin, "POST", "/api/recursos", json={"nome": f"{protocolo}-{RODADA}", "alvo_host": "127.0.0.1", "alvo_protocolo": protocolo,
                                                                       "alvo_autenticacao": "senha", "rotacao_dias": None, "rotacionar_apos_uso": False,
                                                                       **dados}).json()["id"]
    r = api(admin, "POST", f"/api/recursos/{recursos['ssh']}/descobrir")
    registrar("sem credencial no cofre, não há como varrer", r.status_code == 422, r.text)
    for protocolo, recurso in recursos.items():
        api(admin, "PUT", f"/api/recursos/{recurso}/credencial", json={"senha": senhas[protocolo]})
    r = api(membro, "GET", "/api/descobertas")
    registrar("membro não vê as contas descobertas", r.status_code == 403, r.status_code)

    def ultima(recurso):
        return banco.execute("SELECT estado, encontradas, erro, motivo FROM varreduras WHERE recurso_id = %s ORDER BY pedida_em DESC LIMIT 1",
                             (recurso,)).fetchone()
    # A agenda pega os recursos novos sozinha: gravada a credencial, a primeira varredura vem sem ninguém pedir.
    feitas = esperar(lambda: all((u := ultima(r)) and u["estado"] != "pendente" for r in recursos.values()), 90)
    registrar("gravada a credencial, a agenda varre os quatro destinos", feitas, {p: ultima(r) for p, r in recursos.items()})
    for protocolo, recurso in recursos.items():
        registrar(f"varredura de {protocolo} feita, com contas", (ultima(recurso) or {}).get("estado") == "feita" and ultima(recurso)["encontradas"] > 0,
                  ultima(recurso))

    contas = {(c["destino"].split(":")[0], c["nome"]): c for c in api(auditor, "GET", "/api/descobertas").json()["contas"]}
    def conta(protocolo, nome):
        return contas.get((protocolo, nome)) or {}
    registrar("Linux: root aparece privilegiada e fora do cofre", conta("ssh", "root").get("privilegiada") and conta("ssh", "root")["situacao"] == "nova"
              and "uid 0 (root)" in conta("ssh", "root")["motivos"], conta("ssh", "root"))
    registrar("Linux: conta de sistema que não entra (halt, sync) não vira ruído", not conta("ssh", "halt") and not conta("ssh", "sync"))
    registrar("Linux: a conta do Den aparece como no cofre", conta("ssh", "den").get("situacao") == "gerenciada", conta("ssh", "den"))
    registrar("PostgreSQL: o papel superusuário novo aparece fora do cofre",
              conta("postgres", temporario).get("privilegiada") and "superusuário" in conta("postgres", temporario)["motivos"], conta("postgres", temporario))
    registrar("MySQL: root aparece com os privilégios de administração", any(n.startswith("root@") and c["privilegiada"]
                                                                            for (p, n), c in contas.items() if p == "mysql"))
    registrar("MySQL: a conta do Den aparece como no cofre", conta("mysql", "den_dba@%").get("situacao") == "gerenciada", conta("mysql", "den_dba@%"))
    registrar("Kubernetes: quem é cluster-admin aparece, com a conta de serviço do Den no cofre",
              conta("kubernetes", "kube-system/den-admin").get("situacao") == "gerenciada"
              and "cluster-admin em todo o cluster" in conta("kubernetes", "kube-system/den-admin")["motivos"]
              and conta("kubernetes", "Group system:masters").get("privilegiada"), [n for p, n in contas if p == "kubernetes"])
    fora = api(admin, "GET", "/api/panorama").json()["privilegiadas_fora_do_cofre"]
    registrar("o panorama conta as privilegiadas fora do cofre", fora >= 3, fora)

    print("== decisões")
    root = conta("ssh", "root")
    r = api(membro, "POST", f"/api/descobertas/{root['id']}/ignorar", json={"motivo": "teste"})
    registrar("membro não decide", r.status_code == 403, r.status_code)
    r = api(admin, "POST", f"/api/descobertas/{root['id']}/ignorar", json={"motivo": "x"})
    registrar("ignorar exige motivo", r.status_code == 422, r.status_code)
    r = api(admin, "POST", f"/api/descobertas/{root['id']}/ignorar", json={"motivo": "root só entra pelo console físico"})
    registrar("root do Linux ignorado com motivo", r.status_code == 200, r.text)
    tmp = conta("postgres", temporario)
    r = api(admin, "POST", f"/api/descobertas/{tmp['id']}/gerenciar", json={"nome": f"{temporario} na loja"})
    registrar("o superusuário novo vira recurso do catálogo, no mesmo banco", r.status_code == 201, r.text)
    novo = next(x for x in api(admin, "GET", "/api/recursos").json() if x["id"] == r.json()["recurso_id"])
    registrar("o recurso novo entra com a conta descoberta, pelo cofre, e com troca automática",
              novo["alvo_usuario"] == temporario and novo["alvo_porta"] == 5462 and novo["alvo_autenticacao"] == "senha" and novo["rotacao_dias"] == 30, novo)
    masters = conta("kubernetes", "Group system:masters")
    r = api(admin, "POST", f"/api/descobertas/{masters['id']}/gerenciar", json={"nome": "masters"})
    registrar("grupo não vem para o cofre: não tem senha", r.status_code == 422, r.text)

    print("== próxima varredura")
    with psycopg.connect(host="127.0.0.1", port=5462, user="den_dba", password=senhas["postgres"], dbname="loja", autocommit=True) as pg:
        pg.execute(f"DROP ROLE {temporario}")
    for protocolo in ("ssh", "postgres"):
        r = api(admin, "POST", f"/api/recursos/{recursos[protocolo]}/descobrir")
        registrar(f"varredura de {protocolo} pedida na hora", r.status_code == 202, r.text)
    esperar(lambda: all(ultima(recursos[p])["motivo"] == "manual" and ultima(recursos[p])["estado"] != "pendente" for p in ("ssh", "postgres")), 60)
    contas = {(c["destino"].split(":")[0], c["nome"]): c for c in api(auditor, "GET", "/api/descobertas").json()["contas"]}
    registrar("a decisão de ignorar continua valendo", conta("ssh", "root").get("situacao") == "ignorada"
              and conta("ssh", "root")["motivo_da_decisao"] == "root só entra pelo console físico")
    registrar("o papel apagado do banco fica marcado como sumido", conta("postgres", temporario).get("sumiu_em") is not None, conta("postgres", temporario))

    print("== falha")
    errado = api(admin, "POST", "/api/recursos", json={"tipo": "banco", "nome": f"pg-errado-{RODADA}", "alvo_host": "127.0.0.1", "alvo_porta": 5462,
                                                        "alvo_usuario": "den_dba", "alvo_protocolo": "postgres", "alvo_autenticacao": "senha", "alvo_conferir_certificado": False}).json()["id"]
    api(admin, "PUT", f"/api/recursos/{errado}/credencial", json={"senha": "nao-e-esta-1A"})
    registrar("credencial errada: a varredura falha com o motivo claro",
              esperar(lambda: (u := ultima(errado)) is not None and u["estado"] == "falhou", 60) and "não abre" in (ultima(errado)["erro"] or ""), ultima(errado))
    acoes = {l["acao"] for l in api(admin, "GET", "/api/auditoria").json()["itens"]}
    registrar("varreduras e decisões ficam na auditoria", {"descoberta.feita", "descoberta.falhou", "descoberta.pedida", "conta.ignorada",
                                                          "conta.gerenciada"} <= acoes, acoes)
    registrar("a cadeia continua inteira", api(admin, "GET", "/api/auditoria/conferir").json()["inteira"])
finally:
    with psycopg.connect(host="127.0.0.1", port=5462, user="den_dba", password=senhas["postgres"], dbname="loja", autocommit=True) as pg:
        pg.execute(f"DROP ROLE IF EXISTS {temporario}")
    # Os recursos deste teste saem da agenda: a varredura diária deles não precisa continuar.
    banco.execute("UPDATE recursos SET credencial_gravada_em = NULL WHERE organizacao_id = %s", (org,))

fim()
