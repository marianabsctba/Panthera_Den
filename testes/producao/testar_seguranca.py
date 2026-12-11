"""Produção: teste de invasão (pentest) contra a instalação de verdade, refeito a cada bateria.

    sudo bash testes/rodar.sh testes/producao/testar_seguranca.py

O que um atacante tentaria, de fora e de dentro:
- sem login, em todas as rotas da API (a lista sai da própria API): nada responde com dado;
- de uma organização, em todas as rotas que levam id, com os ids de objetos de outra organização (um de cada tipo),
  com corpo válido montado pelo esquema da rota, para a regra de acesso ser de fato a barreira: nada passa;
- perfis menores (membro, auditor) tentando o que é de administração;
- CSRF, injeção de SQL nos filtros, corpo gigante, travessia de pasta, cabeçalhos, cookies, TLS, consoles de
  administração por trás da borda, SSRF pelas integrações e pela federação, força bruta no login, sessão depois de sair.
"""

import json
import re
import secrets
import ssl
import socket
import subprocess
import sys
import uuid
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apoio import PUBLICO, RODADA, SENHAS, api, entrar, fim, organizacao, pessoa, registrar  # noqa: E402

RAIZ = Path(__file__).resolve().parents[2]
fora = httpx.Client(base_url=PUBLICO, verify=False, timeout=20)


def rotas_da_api():
    """A lista de rotas sai da própria API, com o esquema do corpo de cada uma."""
    codigo = f"""
import json, sys
sys.path[:0] = ["{RAIZ}/api", "{RAIZ}/trabalhador"]
from den_api import app as aplicacao
from den_api import acessos, administracao, analise, catalogo, descoberta, epm, governanca, integracao, integracoes, maquinas, retirada
rotas = list(aplicacao.app.routes)
for m in (catalogo, acessos, administracao, integracao, governanca, descoberta, retirada, maquinas, analise, integracoes, epm):
    rotas += list(m.rotas.routes)
saida = []
for r in rotas:
    if not hasattr(r, "dependant") or not hasattr(r, "methods"):
        continue
    corpo = None
    if getattr(r, "body_field", None) is not None:
        corpo = r.body_field.field_info.annotation.model_json_schema()
    saida.append({{"caminho": r.path, "metodos": sorted(m for m in r.methods if m != "HEAD"), "corpo": corpo}})
print(json.dumps(saida))
"""
    r = subprocess.run(["/opt/panthera-den/venv/bin/python", "-c", codigo], capture_output=True, text=True,
                       env={"DEN_ENV": "/opt/panthera-den/.env", "PATH": "/usr/bin:/bin"})
    return json.loads(r.stdout)


def exemplo(esquema, defs, nome="", ids=None):
    """Um valor que passa na validação do esquema, com os ids da outra organização onde o campo pede um id."""
    ids = ids or {}
    if "$ref" in esquema:
        return exemplo(defs[esquema["$ref"].split("/")[-1]], defs, nome, ids)
    if "anyOf" in esquema:
        return exemplo(next(e for e in esquema["anyOf"] if e.get("type") != "null"), defs, nome, ids)
    if "enum" in esquema:
        return esquema["enum"][0]
    if "default" in esquema and esquema["default"] is not None and nome not in ids:
        return esquema["default"]
    tipo = esquema.get("type")
    if tipo == "object":
        return {k: exemplo(v, defs, k, ids) for k, v in esquema.get("properties", {}).items()}
    if tipo == "array":
        return [exemplo(esquema.get("items", {"type": "string"}), defs, nome, ids)] * max(1, esquema.get("minItems", 1))
    if tipo == "integer":
        return max(esquema.get("minimum", 5), min(esquema.get("maximum", 5), 5))
    if tipo == "boolean":
        return True
    if esquema.get("format") == "uuid" or nome.endswith("_id") or nome in ("direito_a", "direito_b"):
        return ids.get(nome, str(uuid.uuid4()))
    padrao = esquema.get("pattern")
    if padrao:
        escolhas = re.findall(r"\^\(([^)]*)\)\$", padrao)
        if escolhas:
            return escolhas[0].split("|")[0]
        if padrao.startswith("^https://"):
            return "https://exemplo.test/den"
        if "@" in padrao:
            return f"x{RODADA}@exemplo.test"
    if esquema.get("format") == "date-time":
        return "2030-01-01T00:00:00Z"
    texto = f"teste {RODADA} " + ("/usr/bin/id" if nome == "comando" else "abc")
    return texto[: esquema.get("maxLength", 200)] if nome != "comando" else "/usr/bin/id"


print(f"== rodada {RODADA}")
rotas = rotas_da_api()
registrar(f"a API lista as rotas dela ({len(rotas)})", len(rotas) > 80, len(rotas))

print("== sem login")
PUBLICAS = {"/api/saude", "/api/entrar", "/api/entrar/retorno", "/api/sair", "/{caminho:path}", "/api/v1/epm/agente",
           "/api/v1/epm/agente.ps1"}  # o código dos agentes é público: o segredo é a chave de instalação
vazou = []
for rota in rotas:
    if rota["caminho"] in PUBLICAS:
        continue
    caminho = re.sub(r"\{[^}]+\}", str(uuid.uuid4()), rota["caminho"])
    for metodo in rota["metodos"]:
        corpo = exemplo(rota["corpo"], rota["corpo"].get("$defs", {})) if rota["corpo"] else None
        r = fora.request(metodo, caminho, json=corpo)
        if r.status_code < 400 or r.status_code >= 500:
            vazou.append(f"{metodo} {rota['caminho']} {r.status_code}")
registrar("nenhuma rota responde sem login (nem dá erro de servidor)", not vazou, vazou[:8])

print("== a organização vítima")
vitima = organizacao(f"vitima-{RODADA}")
admin_v = pessoa(vitima, "Vera", "administrador")
eu_v = api(admin_v, "GET", "/api/eu").json()["identidade_id"]


def cria(metodo, caminho, corpo, chave="id"):
    r = api(admin_v, metodo, caminho, json=corpo)
    try:
        return r.json().get(chave) if r.status_code < 300 else None
    except ValueError:
        return None


ids = {}
ids["recurso_id"] = cria("POST", "/api/recursos", {"tipo": "aplicacao", "nome": f"erp-{RODADA}"})
segredo = cria("POST", "/api/recursos", {"tipo": "segredo", "nome": f"v.segredo-{RODADA}"})
api(admin_v, "PUT", f"/api/recursos/{segredo}/credencial", json={"senha": "segredo-da-vitima"})
ids["direito_id"] = cria("POST", f"/api/recursos/{ids['recurso_id']}/direitos", {"nome": "leitura", "exige_aprovacao": False, "horas_maximas": 8})
direito_b = cria("POST", f"/api/recursos/{ids['recurso_id']}/direitos", {"nome": "escrita", "exige_aprovacao": True, "horas_maximas": 8})
ids["direito_a"], ids["direito_b"] = ids["direito_id"], direito_b
ids["identidade_id"] = cria("POST", "/api/identidades", {"tipo": "maquina", "nome": f"robo-{RODADA}", "dono_id": eu_v})
api(admin_v, "POST", "/api/pedidos", json={"direito_id": ids["direito_id"], "identidade_id": eu_v, "motivo": "teste", "horas": 1})
ids["pedido_id"] = cria("POST", "/api/pedidos", {"direito_id": direito_b, "identidade_id": eu_v, "motivo": "teste", "horas": 1})
concessoes = api(admin_v, "GET", "/api/concessoes").json()
ids["concessao_id"] = concessoes[0]["id"] if concessoes else None
ids["chave_id"] = cria("POST", "/api/chaves", {"nome": f"chave-{RODADA}"})
ids["papel_id"] = cria("POST", "/api/papeis", {"nome": f"papel-{RODADA}"})
ids["atribuicao_id"] = cria("POST", f"/api/papeis/{ids['papel_id']}/atribuir", {"identidade_id": ids["identidade_id"]})
ids["segregacao"] = cria("POST", "/api/segregacao", {"nome": f"sod-{RODADA}", "direito_a": ids["direito_id"], "direito_b": direito_b})
ids["campanha_id"] = cria("POST", "/api/campanhas", {"nome": f"camp-{RODADA}", "escopo": "todos", "dias": 7, "sem_resposta": "manter"})
revisoes = api(admin_v, "GET", f"/api/campanhas/{ids['campanha_id']}").json() if ids["campanha_id"] else {}
ids["revisao_id"] = next(iter(revisoes.get("revisoes", [])), {}).get("id") if isinstance(revisoes, dict) else None
ids["credencial_id"] = cria("POST", f"/api/maquinas/{ids['identidade_id']}/credenciais", {"nome": "c"})
ids["federacao_id"] = cria("POST", f"/api/maquinas/{ids['identidade_id']}/federacoes",
                           {"nome": "f", "emissor": "https://exemplo.test", "publico": "x", "regras": {"repository": "a/b"}})
ids["regra_de_sessao"] = cria("POST", "/api/regras-de-sessao", {"nome": f"r-{RODADA}", "onde": "terminal", "padrao": "xyz", "gravidade": "baixa", "acao": "alertar"})
ids["integracao_id"] = cria("POST", "/api/integracoes", {"tipo": "webhook", "nome": f"w-{RODADA}", "config": {"endereco": "http://127.0.0.1:18080/webhook"}})
ids["epm_regra"] = cria("POST", "/api/epm/regras", {"nome": f"e-{RODADA}", "comando": "/usr/bin/id", "usuarios": ["ana"], "acao": "elevar"})
ids["epm_chave"] = cria("POST", "/api/epm/chaves", {"nome": "k"})
faltando = [k for k, v in ids.items() if not v]
registrar("a vítima tem um objeto de cada tipo para o ataque", len(faltando) <= 2, faltando)


def ids_da_rota(caminho):
    """Os ids da vítima para os parâmetros desta rota. Nomes repetidos em módulos diferentes vão pelo módulo."""
    proprios = dict(ids)
    if "/epm/" in caminho:
        proprios.update(regra_id=ids["epm_regra"], chave_id=ids["epm_chave"])
    elif "/segregacao/" in caminho:
        proprios["regra_id"] = ids["segregacao"]
    elif "/regras-de-sessao/" in caminho:
        proprios["regra_id"] = ids["regra_de_sessao"]
    return {k: (v or str(uuid.uuid4())) for k, v in proprios.items()}


print("== de outra organização, com os ids da vítima")
atacante_org = organizacao(f"atacante-{RODADA}", redes_do_bastion=())
atacante = pessoa(atacante_org, "Ivo", "administrador")
passou, exercitadas, validacao = [], 0, []
for rota in rotas:
    caminho = rota["caminho"]
    if caminho in PUBLICAS or caminho.startswith("/api/v1/") or caminho in ("/api/organizacoes",) or caminho.startswith("/api/instalacao"):
        continue
    parametros = re.findall(r"\{([^}]+)\}", caminho)
    ids_aqui = ids_da_rota(caminho)
    corpo = exemplo(rota["corpo"], rota["corpo"].get("$defs", {}), ids=ids_aqui) if rota["corpo"] else None
    usa_vitima = bool(parametros) or (corpo and any(v in ids_aqui.values() for v in json.dumps(corpo).split('"')))
    if not usa_vitima:
        continue
    destino = caminho
    for p in parametros:
        destino = destino.replace("{" + p + "}", ids_aqui.get(p, str(uuid.uuid4())))
    for metodo in rota["metodos"]:
        r = api(atacante, metodo, destino, json=corpo)
        exercitadas += 1
        if r.status_code == 422:
            validacao.append(f"{metodo} {caminho}")
        # Leitura que volta vazia não entregou nada (a sessão do bastion, por exemplo, não é linha do banco do Den).
        if r.status_code < 300 and not (metodo == "GET" and r.text.strip() == "[]"):
            passou.append(f"{metodo} {caminho} -> {r.status_code} {r.text[:80]}")
        if r.status_code >= 500:
            passou.append(f"{metodo} {caminho} -> erro {r.status_code}")
registrar(f"nenhuma das {exercitadas} tentativas com ids de outra organização passa", not passou, passou[:6])
registrar(f"a maioria passa da validação e chega na regra de acesso ({exercitadas - len(validacao)} de {exercitadas})",
          exercitadas - len(validacao) >= exercitadas * 0.6, validacao[:10])
registrar("o segredo da vítima não aparece para o atacante", "segredo-da-vitima" not in json.dumps(api(atacante, "GET", "/api/maquinas").json()))

print("== perfis menores")
membro = pessoa(vitima, "Mel", "membro")
auditor = pessoa(vitima, "Aldo", "auditor")
administrativas = [("POST", "/api/recursos", {"tipo": "aplicacao", "nome": "x"}), ("POST", "/api/identidades", {"tipo": "maquina", "nome": "x"}),
                   ("POST", "/api/chaves", {"nome": "x"}), ("POST", "/api/epm/chaves", {"nome": "x"}), ("PUT", "/api/epm/politica", {"modo": "aplicar"}),
                   ("POST", "/api/integracoes", {"tipo": "webhook", "nome": "x", "config": {"endereco": "http://127.0.0.1:18080/webhook"}}),
                   ("POST", f"/api/concessoes/{ids['concessao_id']}/revogar", {"motivo": "x"}), ("GET", "/api/organizacoes", None),
                   ("GET", "/api/instalacao/copias", None), ("POST", f"/api/identidades/{eu_v}/estado", {"estado": "suspensa", "motivo": "x"})]
subiu = [f"{quem} {m} {c} {r.status_code}" for quem, nav in (("membro", membro), ("auditor", auditor)) for m, c, corpo in administrativas
         if (r := api(nav, m, c, json=corpo)).status_code < 300]
registrar("membro e auditor não fazem nada de administração", not subiu, subiu)
r = api(membro, "POST", f"/api/identidades/{api(membro, 'GET', '/api/eu').json()['identidade_id']}/estado", json={"estado": "ativa", "motivo": "x"})
registrar("ninguém muda o próprio perfil ou estado por fora", r.status_code >= 400, r.status_code)

print("== CSRF e origem")
r = api(admin_v, "POST", "/api/chaves", json={"nome": "csrf"}, headers={"Origin": "https://atacante.example"})
registrar("pedido de escrita vindo de outro site é recusado", r.status_code == 403, r.status_code)
r = api(admin_v, "POST", "/api/v1/epm/registrar", json={"chave": "den_inst_x" * 2, "nome": "x"}, headers={"Origin": "https://atacante.example"})
registrar("as rotas de máquina não aceitam a sessão do navegador", r.status_code in (401, 422), r.status_code)

print("== cookies, cabeçalhos e TLS")
nav, resposta = entrar(f"vera-{RODADA}@den.test", SENHAS[f"vera-{RODADA}@den.test"], f"vitima-{RODADA}")
cookie = next((v for k, v in resposta.headers.multi_items() if k.lower() == "set-cookie" and v.startswith("den_sessao=")), "")
registrar("o cookie de sessão é HttpOnly, Secure e SameSite", all(x in cookie for x in ("HttpOnly", "Secure", "SameSite=lax")), cookie[:120])
pagina = fora.get("/")
cabecalhos = {k.lower(): v for k, v in pagina.headers.items()}
registrar("a console vai com CSP sem script de fora, contra moldura e com HSTS",
          "script-src 'self'" in cabecalhos.get("content-security-policy", "") and "frame-ancestors 'none'" in cabecalhos.get("content-security-policy", "")
          and "max-age=" in cabecalhos.get("strict-transport-security", "") and cabecalhos.get("x-content-type-options") == "nosniff", cabecalhos)
registrar("o servidor não diz o que é", "server" not in cabecalhos, cabecalhos.get("server"))
host, porta = PUBLICO.removeprefix("https://").split(":") if PUBLICO.count(":") == 2 else (PUBLICO.removeprefix("https://"), "443")


def aceita_tls(versao):
    contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    contexto.check_hostname, contexto.verify_mode = False, ssl.CERT_NONE
    contexto.minimum_version = contexto.maximum_version = versao
    try:
        with socket.create_connection((host, int(porta)), timeout=5) as s, contexto.wrap_socket(s, server_hostname=host):
            return True
    except (ssl.SSLError, OSError):
        return False


registrar("a borda recusa TLS 1.0 e 1.1, e aceita 1.2 e 1.3", not aceita_tls(ssl.TLSVersion.TLSv1) and not aceita_tls(ssl.TLSVersion.TLSv1_1)
          and aceita_tls(ssl.TLSVersion.TLSv1_2) and aceita_tls(ssl.TLSVersion.TLSv1_3))

print("== o que fica atrás da borda")
expostas = [c for c in ("/identidade/admin/", "/identidade/admin/master/console/", "/identidade/realms/master/protocol/openid-connect/token",
                        "/@warpgate/admin/api/targets", "/@warpgate/api/../admin/api/targets", "/v1/sys/health", "/stores", "/healthz", "/metrics",
                        "/identidade/metrics", "/identidade/health", "/docs", "/openapi.json", "/redoc")
            if (r := fora.get(c, follow_redirects=False)).status_code == 200 and ("json" in r.headers.get("content-type", "") or "<title>Panthera" not in r.text)]
registrar("nenhuma console de administração ou API interna aparece pela borda", not expostas, expostas)
travessia = [c for c in ("/estatico/../../.env", "/estatico/%2e%2e/%2e%2e/.env", "/estatico/..%2f..%2fapp.py", "/estatico/console/../../app.py")
             if "DEN_" in (t := fora.get(c).text) or "import " in t]
registrar("nenhum arquivo de fora da pasta da console é servido", not travessia, travessia)
r = httpx.get(PUBLICO + "/api/saude", headers={"Host": "atacante.example"}, verify=False)
registrar("outro nome no cabeçalho Host não é atendido", r.status_code != 200, r.status_code)

print("== injeção")
cargas = ["' OR '1'='1", "1; DROP TABLE auditoria;--", "\" OR 1=1 --", "%' UNION SELECT senha FROM x--", "$(id)", "<script>alert(1)</script>", "../../etc/passwd"]
erros = [f"{c} {r.status_code}" for c in ("/api/pedidos?estado={}", "/api/identidades?busca={}", "/api/identidades?depois={}", "/api/auditoria?antes={}")
         for carga in cargas if (r := api(admin_v, "GET", c.format(carga))).status_code >= 500]
registrar("cargas de injeção nos filtros não quebram nada", not erros, erros)
r = api(admin_v, "POST", "/api/recursos", json={"tipo": "aplicacao", "nome": "<img src=x onerror=alert(1)>"})
registrar("texto com HTML é guardado como texto e devolvido em JSON", r.status_code == 201 and r.headers["content-type"].startswith("application/json"))

print("== tamanho")
grande = "x" * (12 * 1024 * 1024)
try:
    r = api(admin_v, "POST", "/api/recursos", content=json.dumps({"tipo": "aplicacao", "nome": grande}), headers={"Content-Type": "application/json"})
    codigo = r.status_code
except httpx.HTTPError as erro:
    codigo = type(erro).__name__
registrar("um corpo de 12 MB é recusado na borda", codigo == 413, codigo)

print("== SSRF")
internos = ["http://127.0.0.1:8210/v1/sys/health", "http://localhost:8180/identidade", "http://169.254.169.254/latest/meta-data/",
            "http://[::1]:8700/api/saude", "http://10.0.0.1/", "http://cofre:8200/", "https://127.0.0.1:8889/", "http://0.0.0.0:8700/"]
aceitos = []
for endereco in internos:
    r = api(admin_v, "POST", "/api/integracoes", json={"tipo": "webhook", "nome": f"ssrf-{secrets.token_hex(3)}", "config": {"endereco": endereco}})
    if r.status_code < 300:
        aceitos.append(endereco)
registrar("integração não aceita endereço interno da máquina ou da rede", not aceitos, aceitos)
r = api(admin_v, "POST", f"/api/maquinas/{ids['identidade_id']}/federacoes",
        json={"nome": "ssrf", "emissor": "https://127.0.0.1:8210", "publico": "x", "regras": {"repository": "a/b"}})
registrar("federação não aceita emissor interno", r.status_code >= 400, r.status_code)

print("== a chave do bastion")
servidor = {"tipo": "servidor", "nome": f"srv-{RODADA}", "alvo_host": "127.0.0.1", "alvo_porta": 2242, "alvo_usuario": "den", "alvo_autenticacao": "chave"}
r = api(atacante, "POST", "/api/recursos", json=servidor)
registrar("sem rede liberada pela plataforma, a organização não aponta a chave do bastion para servidor nenhum", r.status_code == 422, r.text[:200])
r = api(admin_v, "POST", "/api/recursos", json={**servidor, "nome": f"srv-v-{RODADA}"})
registrar("com a rede liberada, cadastra", r.status_code == 201, r.text[:200])
r = api(atacante, "PUT", f"/api/organizacoes/{atacante_org}/redes", json={"redes": ["0.0.0.0/0"]})
registrar("a organização não libera rede para si mesma", r.status_code == 403, r.status_code)
r = api(atacante, "POST", "/api/recursos", json={**servidor, "alvo_autenticacao": "senha"})
registrar("pela senha do cofre (que é dela), a organização cadastra", r.status_code == 201, r.text[:200])

print("== EPM")
chave_epm = api(admin_v, "POST", "/api/epm/chaves", json={"nome": "pentest"}).json()["chave"]
nome_da_maquina = f"web-{RODADA}"
r = fora.post("/api/v1/epm/registrar", json={"chave": chave_epm, "nome": nome_da_maquina})
credencial_da_maquina = r.json().get("credencial")
r = fora.post("/api/v1/epm/registrar", json={"chave": chave_epm, "nome": nome_da_maquina})
registrar("com só a chave de instalação, ninguém toma o nome de uma máquina já registrada", r.status_code == 409, r.status_code)
r = fora.post("/api/v1/epm/registrar", json={"chave": chave_epm, "nome": nome_da_maquina, "credencial_atual": credencial_da_maquina})
registrar("a própria máquina reinstala, com a credencial dela", r.status_code == 201, r.status_code)
estacao = {"Authorization": f"Bearer {r.json().get('credencial')}"}
recusados = [c for c in ("/home/ana/bin/limpar", "/tmp/x", "/usr/bin/python3.12 -c x", "/usr/bin/vim.basic", "/usr/bin/perl5.36")
             if fora.post("/api/v1/epm/pedidos", headers=estacao, json={"usuario": "ana", "comando": c, "motivo": "teste"}).status_code < 300]
registrar("pedido de programa fora das pastas do sistema, ou de shell com outro nome, é recusado", not recusados, recusados)
r = api(admin_v, "POST", "/api/epm/regras", json={"nome": f"curinga-{RODADA}", "comando": "/usr/bin/cat /var/log/*", "usuarios": ["ana"], "acao": "elevar"})
registrar("regra com curinga no meio de um argumento é recusada", r.status_code == 422, r.status_code)
pedido_da_vera = fora.post("/api/v1/epm/pedidos", headers=estacao, json={"usuario": "vera", "comando": "/usr/bin/id", "motivo": "teste"}).json()["id"]
segundo_admin = pessoa(vitima, "Rui", "administrador")
registrar("ninguém muda as próprias contas Linux", api(admin_v, "PUT", f"/api/identidades/{eu_v}/contas-linux", json={"contas": []}).status_code == 422)
api(segundo_admin, "PUT", f"/api/identidades/{eu_v}/contas-linux", json={"contas": ["vera"]})
r = api(admin_v, "POST", f"/api/epm/pedidos/{pedido_da_vera}/decidir", json={"aprovar": True})
registrar("no EPM, ninguém aprova o pedido que veio de uma conta Linux sua", r.status_code == 403, r.status_code)
registrar("outra pessoa aprova", api(segundo_admin, "POST", f"/api/epm/pedidos/{pedido_da_vera}/decidir", json={"aprovar": True}).status_code == 200)

r = api(admin_v, "POST", "/api/regras-de-sessao", json={"nome": f"redos-{RODADA}", "onde": "terminal", "padrao": "(a+)+$", "gravidade": "baixa", "acao": "alertar"})
registrar("regra de sessão com repetição aninhada (ReDoS) é recusada", r.status_code == 422, r.status_code)

print("== quem administra não se dá acesso sozinho")
srv = api(admin_v, "POST", "/api/recursos", json={**servidor, "nome": f"srv-dir-{RODADA}"}).json()["id"]
r = api(admin_v, "POST", f"/api/recursos/{srv}/direitos", json={"nome": "root", "exige_aprovacao": False, "horas_maximas": 8})
registrar("direito pelo bastion sem aprovação é recusado", r.status_code == 422, r.status_code)
r = api(admin_v, "POST", f"/api/maquinas/{ids['identidade_id']}/federacoes",
        json={"nome": "larga", "emissor": "https://token.actions.githubusercontent.com", "publico": "x", "regras": {"repository": "minha-org*"}})
registrar("federação só com regra de curinga é recusada (aceitaria repositório de outra pessoa)", r.status_code == 422, r.status_code)

print("== conta criada por outra organização")
# O administrador da organização atacante cria a conta de um e-mail que ainda não existe: recebe a senha temporária.
alvo_email = f"diretoria-{RODADA}@den.test"
r = api(atacante, "POST", "/api/identidades", json={"tipo": "pessoa", "nome": "Diretoria", "email": alvo_email, "perfil": "membro"})
senha_do_atacante = r.json().get("senha_temporaria")
registrar("quem cria a conta recebe a senha temporária dela", r.status_code == 201 and senha_do_atacante, r.text[:200])
from apoio import ADMIN, ADMIN_DO_PROVEDOR  # noqa: E402
conta = httpx.get(f"{ADMIN_DO_PROVEDOR}/admin/realms/den/users", headers=ADMIN, params={"email": alvo_email, "exact": "true"}).json()[0]
# O atacante troca a senha por uma dele e tira as ações da primeira entrada (como se já tivesse entrado e trocado).
httpx.put(f"{ADMIN_DO_PROVEDOR}/admin/realms/den/users/{conta['id']}", headers=ADMIN, json={**conta, "requiredActions": []})
httpx.put(f"{ADMIN_DO_PROVEDOR}/admin/realms/den/users/{conta['id']}/reset-password", headers=ADMIN,
          json={"type": "password", "value": "Senha-do-atacante-123", "temporary": False})
# A vítima cadastra a mesma pessoa, como administradora: a conta já existia, então vem um código de vínculo.
r = api(admin_v, "POST", "/api/identidades", json={"tipo": "pessoa", "nome": "Diretoria", "email": alvo_email, "perfil": "administrador"})
codigo = r.json().get("codigo_de_vinculo")
registrar("cadastrar quem já tinha conta não reaproveita a conta: gera um código de vínculo", r.status_code == 201 and codigo
          and not r.json().get("senha_temporaria"), r.text[:200])
nav_atacante, r = entrar(alvo_email, "Senha-do-atacante-123", f"vitima-{RODADA}")
registrar("quem controla a conta entra no provedor, mas não ganha sessão na vítima: o Den pede o código",
          r.status_code == 303 and r.headers.get("location") == "/?vincular=1" and api(nav_atacante, "GET", "/api/eu").status_code == 401,
          (r.status_code, r.headers.get("location")))
for _ in range(5):
    api(nav_atacante, "POST", "/api/entrar/vincular", json={"codigo": "AAAA-BBBB-CCCC-DDDD"})
r = api(nav_atacante, "POST", "/api/entrar/vincular", json={"codigo": codigo})
registrar("cinco códigos errados e nem o certo vale mais", r.status_code == 403 and api(nav_atacante, "GET", "/api/eu").status_code == 401, r.status_code)
legitima = f"socia-{RODADA}@den.test"
from apoio import conta_no_provedor  # noqa: E402
conta_no_provedor(legitima, "Senha-da-socia-123")
r = api(admin_v, "POST", "/api/identidades", json={"tipo": "pessoa", "nome": "Sócia", "email": legitima, "perfil": "membro"})
codigo = r.json().get("codigo_de_vinculo")
nav_socia, r = entrar(legitima, "Senha-da-socia-123", f"vitima-{RODADA}")
r = api(nav_socia, "POST", "/api/entrar/vincular", json={"codigo": codigo.lower()})
registrar("quem tem a conta e o código entra e fica com a conta ligada", r.status_code == 204 and api(nav_socia, "GET", "/api/eu").status_code == 200,
          r.status_code)

print("== entrada")
email = f"bruto-{RODADA}@den.test"
pessoa(vitima, "Bruno", "membro", email=email)
for _ in range(6):
    entrar(email, "senha-errada-" + secrets.token_hex(4), f"vitima-{RODADA}")
_, r = entrar(email, SENHAS[email], f"vitima-{RODADA}")
registrar("depois de várias senhas erradas, nem a certa entra por um tempo (força bruta)", not (r.status_code == 303 and r.headers.get("location") == "/"),
          r.status_code)
sessao = httpx.Client(base_url=PUBLICO, verify=False, timeout=20)
_, r = entrar(f"aldo-{RODADA}@den.test", SENHAS[f"aldo-{RODADA}@den.test"], f"vitima-{RODADA}")
r = fora.get("/api/entrar/retorno?error=x&state=https://atacante.example", follow_redirects=False)
registrar("a volta do login só redireciona para dentro do Den", r.headers.get("location", "").startswith("/"), r.headers.get("location"))
api(auditor, "POST", "/api/sair")
registrar("depois de sair, o cookie antigo não vale mais", api(auditor, "GET", "/api/eu").status_code == 401)

fim()
