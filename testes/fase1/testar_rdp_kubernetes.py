"""Fase 1: área de trabalho remota (RDP) e cluster Kubernetes atrás do bastion, contra a instalação de verdade.

    sudo bash infra/laboratorio.sh
    sudo bash testes/rodar.sh testes/fase1/testar_rdp_kubernetes.py

Precisa do cliente FreeRDP e de uma tela virtual na máquina dos testes (apt install freerdp3-x11 xvfb).
Confere o cadastro, o kubeconfig com certificado só da pessoa (conferindo o certificado do bastion, sem desligar
nada), o bilhete do RDP dentro do arquivo .rdp, as gravações arquivadas (quadros da tela e chamadas ao cluster) e
o acesso que cai na revogação, certificado inclusive.
"""

import base64
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apoio import RODADA, api, banco, esperar, fim, organizacao, pessoa, registrar  # noqa: E402

LABORATORIO = "/opt/panthera-den/laboratorio.txt"


def kubeconfig_em_arquivos(texto):
    """Os três PEM e o endereço do kubeconfig, em arquivos, como o kubectl os usaria."""
    campos = {c: re.search(rf"{c}: (\S+)", texto).group(1) for c in ("server", "certificate-authority-data", "client-certificate-data", "client-key-data")}
    pasta = Path(tempfile.mkdtemp())
    for campo in ("certificate-authority-data", "client-certificate-data", "client-key-data"):
        (pasta / campo).write_bytes(base64.b64decode(campos[campo]))
    return campos["server"], pasta


def no_cluster(servidor, pasta, caminho):
    """Uma chamada à API do cluster pelo bastion, conferindo o certificado dele contra o do kubeconfig."""
    contexto = ssl.create_default_context(cafile=str(pasta / "certificate-authority-data"))
    contexto.load_cert_chain(str(pasta / "client-certificate-data"), str(pasta / "client-key-data"))
    try:
        return httpx.get(servidor + caminho, verify=contexto, timeout=20)
    except (httpx.HTTPError, ssl.SSLError) as erro:
        return erro


def abrir_rdp(arquivo, segundos=15):
    """O cliente FreeRDP abre o arquivo .rdp da console numa tela virtual, fica um pouco e sai."""
    pasta = Path(tempfile.mkdtemp())
    (pasta / "den.rdp").write_text(arquivo)
    usuario = re.search(r"username:s:(\S+)", arquivo).group(1)
    endereco = re.search(r"full address:s:(\S+)", arquivo).group(1)
    comando = ["timeout", str(segundos), "xvfb-run", "-a", "xfreerdp3", f"/v:{endereco}", f"/u:{usuario}", "/p:", "/sec:tls",
               "/cert:ignore", "/log-level:ERROR", "/size:1024x768"]
    return subprocess.run(comando, capture_output=True, text=True)


texto = open(LABORATORIO).read()
senha_rdp = re.search(r"Senha do RDP: (\S+)", texto).group(1)
token = re.search(r"Token do Kubernetes: (\S+)", texto).group(1)
print(f"== rodada {RODADA}")
org = organizacao(f"rdpk8s-{RODADA}")
admin = pessoa(org, "Íris", "administrador")
aprovador = pessoa(org, "Caio", "aprovador")
membro = pessoa(org, "Lia", "membro")

print("== cadastro")
r = api(admin, "POST", "/api/recursos", json={"tipo": "servidor", "nome": f"rdp-chave-{RODADA}", "alvo_host": "127.0.0.1", "alvo_porta": 23389,
                                              "alvo_usuario": "ubuntu", "alvo_protocolo": "rdp", "alvo_autenticacao": "chave"})
registrar("RDP não entra com a chave do bastion", r.status_code == 422, r.text)
r = api(admin, "POST", "/api/recursos", json={"tipo": "cluster", "nome": f"k8s-ssh-{RODADA}", "alvo_host": "127.0.0.1", "alvo_porta": 16443,
                                              "alvo_usuario": "den-admin", "alvo_protocolo": "ssh", "alvo_autenticacao": "senha"})
registrar("cluster não é SSH", r.status_code == 422, r.text)
area = api(admin, "POST", "/api/recursos", json={"tipo": "servidor", "nome": f"area-{RODADA}", "alvo_host": "127.0.0.1", "alvo_porta": 23389,
                                                 "alvo_usuario": "ubuntu", "alvo_protocolo": "rdp", "alvo_autenticacao": "senha",
                                                 # A área de trabalho do laboratório usa certificado próprio.
                                                 "alvo_conferir_certificado": False})
registrar("servidor com área de trabalho remota entra no catálogo", area.status_code == 201, area.text)
cluster = api(admin, "POST", "/api/recursos", json={"tipo": "cluster", "nome": f"cluster-{RODADA}", "alvo_host": "127.0.0.1", "alvo_porta": 16443,
                                                    "alvo_usuario": "den-admin", "alvo_autenticacao": "senha", "alvo_conferir_certificado": False})
registrar("cluster Kubernetes entra no catálogo, pela API do Kubernetes", cluster.status_code == 201, cluster.text)
area, cluster = area.json()["id"], cluster.json()["id"]
lista = {x["id"]: x for x in api(admin, "GET", "/api/recursos").json()}
registrar("o catálogo mostra os protocolos", lista[area]["alvo_protocolo"] == "rdp" and lista[cluster]["alvo_protocolo"] == "kubernetes")
registrar("o que o Den ainda não troca fica fora da rotação",
          lista[area]["rotacao_dias"] is None and not lista[area]["rotacionar_apos_uso"] and lista[cluster]["rotacao_dias"] is None)
api(admin, "PUT", f"/api/recursos/{area}/credencial", json={"senha": senha_rdp})
api(admin, "PUT", f"/api/recursos/{cluster}/credencial", json={"senha": token})
r = api(admin, "POST", f"/api/recursos/{area}/trocar-senha")
registrar("pedir a troca da senha do RDP explica que ainda é manual", r.status_code == 422 and "ainda não" in r.text, r.text)

print("== acesso")
concessoes = {}
for recurso in (area, cluster):
    direito = api(admin, "POST", f"/api/recursos/{recurso}/direitos", json={"nome": "admin", "privilegiado": True, "exige_aprovacao": True,
                                                                            "horas_maximas": 1}).json()["id"]
    pedido = api(admin, "POST", "/api/pedidos", json={"direito_id": direito, "motivo": "manutenção", "horas": 1}).json()["id"]
    api(aprovador, "POST", f"/api/pedidos/{pedido}/decidir", json={"aprovar": True, "motivo": "ok"})
    concessoes[recurso] = banco.execute("SELECT id FROM concessoes WHERE pedido_id = %s", (pedido,)).fetchone()["id"]
esperar(lambda: banco.execute("SELECT count(*) AS n FROM saida WHERE organizacao_id = %s AND concluida_em IS NULL", (org,)).fetchone()["n"] == 0, 30)
meus = {s["protocolo"] for s in api(admin, "GET", "/api/meus-servidores").json()["servidores"]}
registrar("Meus servidores lista a área de trabalho e o cluster", {"rdp", "kubernetes"} <= meus, meus)

r = api(membro, "POST", f"/api/meus-servidores/{cluster}/kubeconfig")
registrar("quem não tem o acesso não ganha kubeconfig", r.status_code == 404, r.status_code)
r = api(admin, "POST", f"/api/meus-servidores/{area}/kubeconfig")
registrar("kubeconfig é só para cluster", r.status_code == 422, r.status_code)
kube = api(admin, "POST", f"/api/meus-servidores/{cluster}/kubeconfig").json()["kubeconfig"]
servidor, pasta = kubeconfig_em_arquivos(kube)
registrar("o kubeconfig confere o certificado do bastion, sem desligar a conferência", "insecure-skip-tls-verify" not in kube)
resposta = no_cluster(servidor, pasta, "/api/v1/namespaces")
registrar("kubectl pelo bastion com o certificado da pessoa e o token do cofre",
          isinstance(resposta, httpx.Response) and resposta.status_code == 200 and "kube-system" in resposta.text,
          getattr(resposta, "status_code", resposta))
no_cluster(servidor, pasta, "/api/v1/namespaces/default/pods")
registrar("a chave do kubeconfig não fica no Den", banco.execute(
    "SELECT count(*) AS n FROM auditoria WHERE dados::text LIKE %s", (f"%{(pasta / 'client-key-data').read_text().splitlines()[1][:40]}%",)).fetchone()["n"] == 0)

bilhete = api(admin, "POST", f"/api/meus-servidores/{area}/bilhete").json()
registrar("o bilhete do RDP já vem dentro do arquivo .rdp", bilhete["usuario"] in bilhete.get("arquivo_rdp", "")
          and "enablecredsspsupport:i:0" in bilhete["arquivo_rdp"], list(bilhete))
if shutil.which("xfreerdp3") and shutil.which("xvfb-run"):
    abrir_rdp(bilhete["arquivo_rdp"])
else:
    registrar("cliente FreeRDP e tela virtual instalados (apt install freerdp3-x11 xvfb)", False)

print("== gravação")
def arquivada(recurso):
    return banco.execute("SELECT sessao_id, formato FROM gravacoes WHERE recurso_id = %s ORDER BY inicio DESC LIMIT 1", (recurso,)).fetchone()
registrar("a sessão de área de trabalho é arquivada no Den", esperar(lambda: arquivada(area), 90), arquivada(area))
if arquivada(area):
    r = api(admin, "GET", f"/api/sessoes/{arquivada(area)['sessao_id']}/gravacao")
    registrar("a gravação da área de trabalho são os quadros da tela, sem teclas nem cliques",
              r.headers.get("x-den-formato") == "tela-v1" and '"png_image"' in r.text and "_input" not in r.text, r.text[:120])

print("== revogação")
for recurso in (area, cluster):
    api(admin, "POST", f"/api/concessoes/{concessoes[recurso]}/revogar", json={"motivo": "manutenção concluída"})
esperar(lambda: banco.execute("SELECT count(*) AS n FROM saida WHERE organizacao_id = %s AND concluida_em IS NULL", (org,)).fetchone()["n"] == 0, 30)
depois = no_cluster(servidor, pasta, "/api/v1/namespaces")
registrar("revogado o acesso, o kubeconfig não abre mais o cluster", not (isinstance(depois, httpx.Response) and depois.status_code == 200),
          getattr(depois, "status_code", depois))
# O kubectl não "sai": a sessão do cluster fica aberta até o acesso cair (ou o prazo do bastion), e aí é arquivada.
registrar("derrubada na revogação, a sessão do cluster é arquivada no Den", esperar(lambda: arquivada(cluster), 90), arquivada(cluster))
if arquivada(cluster):
    r = api(admin, "GET", f"/api/sessoes/{arquivada(cluster)['sessao_id']}/gravacao")
    registrar("a gravação do cluster lista as chamadas à API, sem os corpos",
              r.headers.get("x-den-formato") == "kubernetes-v1" and "/api/v1/namespaces" in r.text and "kube-system" not in r.text, r.text[:200])
acoes = {l["acao"] for l in api(admin, "GET", "/api/auditoria").json()["itens"]}
registrar("kubeconfig, bilhete e gravações ficam na auditoria", {"bastion.kubeconfig", "bastion.bilhete", "gravacao.arquivada", "gravacao.assistida"} <= acoes, acoes)
registrar("a cadeia continua inteira", api(admin, "GET", "/api/auditoria/conferir").json()["inteira"])

fim()
