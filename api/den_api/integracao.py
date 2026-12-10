"""O Den para fora: chaves de API, a pergunta "pode?" dos sistemas da organização e as sessões do bastion."""

import base64
import gzip
import hashlib
import logging
import os
import re
import secrets
from datetime import UTC, datetime, timedelta
from uuid import UUID

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from den_api import permissoes
from den_api.nucleo import auditar, da_organizacao, exige
from den_trabalhador import troca_aws

rotas = APIRouter()
PREFIXO = "den_"
PORTA_SSH = 2232
log = logging.getLogger("den_api")
PORTAS = {"ssh": PORTA_SSH, "ios": PORTA_SSH, "rdp": 13389, "postgres": 55432, "mysql": 33306, "kubernetes": 6443}
# Bilhete de entrada: o tempo para começar a conexão (a sessão dura o que o acesso durar) e quantas conexões abre.
MINUTOS_DO_BILHETE = 15
USOS_DO_BILHETE = 5


def _resumo(chave):
    return hashlib.sha256(chave.encode()).hexdigest()


# ------------------------------------------------------------------ chaves de API

class NovaChave(BaseModel):
    nome: str = Field(min_length=1, max_length=120)


@rotas.get("/api/chaves")
def listar_chaves(request: Request, sessao=Depends(exige(permissoes.GERIR_CHAVES))):
    with da_organizacao(request, sessao) as con:
        return con.execute("""SELECT c.id, c.nome, c.inicio, c.criada_em, c.usada_em, c.revogada_em, i.nome AS criada_por
                                FROM chaves_de_api c JOIN identidades i ON i.id = c.criada_por ORDER BY c.criada_em DESC""").fetchall()


@rotas.post("/api/chaves", status_code=201)
def criar_chave(dados: NovaChave, request: Request, sessao=Depends(exige(permissoes.GERIR_CHAVES))):
    """A chave aparece uma vez só. O Den guarda o resumo dela e os primeiros caracteres, para reconhecer depois."""
    chave = PREFIXO + secrets.token_urlsafe(32)
    with da_organizacao(request, sessao) as con:
        linha = con.execute(
            "INSERT INTO chaves_de_api (organizacao_id, nome, inicio, resumo, criada_por) VALUES (%s, %s, %s, %s, %s) RETURNING id",
            (sessao["organizacao_id"], dados.nome.strip(), chave[:12], _resumo(chave), sessao["identidade_id"])).fetchone()
        auditar(con, request, sessao, "chave.criada", "chave", linha["id"], {"nome": dados.nome, "inicio": chave[:12]})
    return {"id": linha["id"], "chave": chave}


@rotas.post("/api/chaves/{chave_id}/revogar")
def revogar_chave(chave_id: UUID, request: Request, sessao=Depends(exige(permissoes.GERIR_CHAVES))):
    with da_organizacao(request, sessao) as con:
        linha = con.execute("UPDATE chaves_de_api SET revogada_em = now() WHERE id = %s AND revogada_em IS NULL RETURNING nome",
                            (chave_id,)).fetchone()
        if not linha:
            raise HTTPException(status_code=409, detail="Esta chave não está ativa.")
        auditar(con, request, sessao, "chave.revogada", "chave", chave_id, {"nome": linha["nome"]})
    return {"revogada": True}


# ------------------------------------------------------------------ pode?

class Pergunta(BaseModel):
    # O id da identidade no Den, o e-mail da pessoa ou o identificador da máquina ou do agente.
    identidade: str = Field(min_length=1, max_length=512)
    direito: UUID


def _organizacao_da_chave(request: Request):
    cabecalho = request.headers.get("authorization", "")
    chave = cabecalho[7:].strip() if cabecalho[:7].lower() == "bearer " else ""
    if not chave.startswith(PREFIXO) or len(chave) > 100:
        raise HTTPException(status_code=401, headers={"WWW-Authenticate": "Bearer"})
    with request.app.state.banco.connection() as con:
        linha = con.execute("SELECT * FROM den_chave(%s)", (_resumo(chave),)).fetchone()
    if not linha:
        raise HTTPException(status_code=401, headers={"WWW-Authenticate": "Bearer"})
    return linha["organizacao_id"]


@rotas.post("/api/v1/verificar")
def verificar(pergunta: Pergunta, request: Request):
    """Na dúvida, nega: identidade ou direito de outra organização, identidade parada ou motor fora do ar, a resposta é não.
    Só o motor de autorização decide, então o prazo de cada acesso vale aqui também."""
    organizacao = _organizacao_da_chave(request)
    with request.app.state.banco.connection() as con, con.transaction():
        con.execute("SELECT set_config('den.organizacao', %s, true)", (str(organizacao),))
        campo = "i.id = %s::uuid" if re.fullmatch(r"[0-9a-fA-F-]{36}", pergunta.identidade) else "(lower(i.email) = lower(%s) OR i.externo_id = %s)"
        valores = [pergunta.identidade] if "uuid" in campo else [pergunta.identidade, pergunta.identidade]
        quem = con.execute(f"""SELECT i.id FROM identidades i WHERE {campo} AND i.estado = 'ativa'
                                 AND (i.expira_em IS NULL OR i.expira_em > now())""", valores).fetchall()
        direito = con.execute("SELECT id FROM direitos WHERE id = %s", (pergunta.direito,)).fetchone()
    if len(quem) != 1 or not direito:
        return {"pode": False}
    try:
        return {"pode": request.app.state.motor.pode(quem[0]["id"], direito["id"])}
    except Exception:
        return {"pode": False, "motivo": "motor de autorização indisponível"}


# ------------------------------------------------------------------ sessões do bastion

def _alvos_da_organizacao(con):
    return {f"den-{r['id']}": r["nome"] for r in con.execute("SELECT id, nome FROM recursos WHERE alvo_host IS NOT NULL AND alvo_protocolo NOT IN ('ad', 'aws', 'sqlserver', 'oracle')").fetchall()}


def _sessoes_da_organizacao(request, sessao, so_ativas=False):
    if not request.app.state.bastion:
        raise HTTPException(status_code=503, detail="O bastion não está configurado nesta instalação.")
    with da_organizacao(request, sessao) as con:
        alvos = _alvos_da_organizacao(con)
    # Uma instalação, um bastion: o que é de outra organização nem sai daqui.
    resultado = []
    for s in request.app.state.bastion.sessoes(so_ativas=so_ativas, limite=500):
        nomes = [(t.get("target") or {}).get("name") for t in s.get("target_sessions", [])]
        da_org = [n for n in nomes if n in alvos]
        if da_org:
            resultado.append({"id": s["id"], "pessoa": s.get("username"), "protocolo": s.get("protocol"), "origem": s.get("remote_address"),
                              "inicio": s.get("started"), "fim": s.get("ended"), "alvo": alvos[da_org[0]], "ativa": not s.get("ended")})
    return resultado


def _sessoes_arquivadas(request, sessao):
    with da_organizacao(request, sessao) as con:
        return con.execute("""SELECT g.sessao_id::text AS id, g.pessoa, g.protocolo, g.origem, g.inicio, g.fim, r.nome AS alvo, g.resumo, g.tamanho
                                FROM gravacoes g JOIN recursos r ON r.id = g.recurso_id ORDER BY g.inicio DESC LIMIT 1000""").fetchall()


@rotas.get("/api/sessoes")
def listar_sessoes(request: Request, ativas: bool = False, sessao=Depends(exige(permissoes.VER_SESSOES))):
    """As sessões arquivadas vêm do Den, que guarda para sempre; as abertas e as recém-terminadas, do bastion.
    Com o bastion fora do ar, o histórico continua aqui."""
    arquivadas = [] if ativas else [{**g, "ativa": False, "arquivada": True} for g in _sessoes_arquivadas(request, sessao)]
    vistas = {g["id"] for g in arquivadas}
    try:
        recentes = [{**s, "arquivada": False} for s in _sessoes_da_organizacao(request, sessao, ativas) if s["id"] not in vistas]
    except Exception:
        if ativas:
            raise HTTPException(status_code=503, detail="O bastion não respondeu.") from None
        recentes = []
    todas = sorted(recentes + arquivadas, key=lambda s: str(s["inicio"]), reverse=True)
    # Os alertas da análise de cada sessão: quantos, e o mais grave.
    with da_organizacao(request, sessao) as con:
        alertas = {str(a["sessao_id"]): a for a in con.execute(
            """SELECT sessao_id, count(*) AS alertas,
                      (array_agg(gravidade ORDER BY CASE gravidade WHEN 'critica' THEN 0 WHEN 'alta' THEN 1 WHEN 'media' THEN 2 ELSE 3 END))[1] AS gravidade,
                      bool_or(acao <> 'alertou') AS derrubada
                 FROM eventos_de_sessao WHERE sessao_id = ANY(%s::uuid[]) GROUP BY sessao_id""", ([s["id"] for s in todas],)).fetchall()}
    return [{**s, "alertas": alertas.get(s["id"], {}).get("alertas", 0), "gravidade": alertas.get(s["id"], {}).get("gravidade"),
             "derrubada_pela_analise": alertas.get(s["id"], {}).get("derrubada", False)} for s in todas]


@rotas.get("/api/sessoes/{sessao_id}/gravacao")
def gravacao_da_sessao(sessao_id: UUID, request: Request, sessao=Depends(exige(permissoes.VER_SESSOES))):
    """A gravação de terminal da sessão, para o player da console. Do arquivo do Den quando já foi arquivada,
    conferida contra o resumo gravado; do bastion enquanto ainda não foi. Quem assistiu fica na auditoria."""
    with da_organizacao(request, sessao) as con:
        arquivo = con.execute("SELECT conteudo, resumo, formato FROM gravacoes WHERE sessao_id = %s", (sessao_id,)).fetchone()
    if arquivo:
        conteudo, formato = gzip.decompress(arquivo["conteudo"]), arquivo["formato"]
        if hashlib.sha256(conteudo).hexdigest() != arquivo["resumo"]:
            raise HTTPException(status_code=409, detail="A gravação arquivada não confere com o resumo gravado: ela foi alterada.")
    else:
        recente = next((s for s in _sessoes_da_organizacao(request, sessao) if s["id"] == str(sessao_id)), None)
        if not recente:
            raise HTTPException(status_code=404)
        gravacao = request.app.state.bastion.gravacao_da_sessao({"id": recente["id"], "protocol": recente["protocolo"], "started": recente["inicio"]})
        if not gravacao:
            raise HTTPException(status_code=404, detail="Esta sessão não tem gravação.")
        formato, conteudo = gravacao
    with da_organizacao(request, sessao) as con:
        auditar(con, request, sessao, "gravacao.assistida", "sessao_do_bastion", sessao_id, {"do_arquivo": bool(arquivo)})
    # Terminal vai em asciicast; o resto (consultas, quadros da tela, chamadas ao cluster) um item por linha, e o
    # cabeçalho diz qual é, para a console escolher como mostrar.
    return Response(conteudo, media_type="application/x-asciicast" if formato == "asciicast-v2" else "application/x-ndjson",
                    headers={"X-Den-Formato": formato})


@rotas.post("/api/sessoes/{sessao_id}/encerrar")
def encerrar_sessao(sessao_id: UUID, request: Request, sessao=Depends(exige(permissoes.REVOGAR_ACESSOS))):
    if str(sessao_id) not in {s["id"] for s in _sessoes_da_organizacao(request, sessao, True)}:
        raise HTTPException(status_code=404)
    request.app.state.bastion.encerrar(sessao_id)
    with da_organizacao(request, sessao) as con:
        auditar(con, request, sessao, "sessao.encerrada", "sessao_do_bastion", sessao_id)
    return {"encerrada": True}


@rotas.get("/api/meus-servidores")
def meus_servidores(request: Request, sessao=Depends(exige(permissoes.VER_CATALOGO))):
    """Os servidores e bancos que a pessoa pode acessar agora pelo bastion, com o que ela precisa para entrar."""
    with da_organizacao(request, sessao) as con:
        servidores = con.execute(
            """SELECT r.id AS recurso_id, r.nome, r.alvo_usuario, r.alvo_protocolo AS protocolo, r.alvo_banco AS banco,
                      d.nome AS direito, d.privilegiado, c.expira_em
                 FROM concessoes c JOIN direitos d ON d.id = c.direito_id JOIN recursos r ON r.id = d.recurso_id
                WHERE c.identidade_id = %s AND c.revogada_em IS NULL AND (c.expira_em IS NULL OR c.expira_em > now())
                  AND r.alvo_host IS NOT NULL AND r.alvo_protocolo NOT IN ('ad', 'sqlserver', 'oracle')
                ORDER BY r.nome""", (sessao["identidade_id"],)).fetchall()
    return {"email": sessao["email"], "porta_ssh": PORTA_SSH, "portas": PORTAS, "servidores": servidores,
            "endereco_das_aplicacoes": request.app.state.aplicacoes}


def _acesso_vigente(con, sessao, recurso_id):
    """O acesso que a pessoa tem agora àquele alvo, com o vencimento mais longo (None quando não vence)."""
    acesso = con.execute(
        """SELECT r.nome, r.alvo_protocolo, r.alvo_usuario, CASE WHEN bool_or(c.expira_em IS NULL) THEN NULL ELSE max(c.expira_em) END AS expira_em
             FROM concessoes c JOIN direitos d ON d.id = c.direito_id JOIN recursos r ON r.id = d.recurso_id
            WHERE c.identidade_id = %s AND r.id = %s AND c.revogada_em IS NULL AND (c.expira_em IS NULL OR c.expira_em > now())
              AND r.alvo_host IS NOT NULL AND r.alvo_protocolo NOT IN ('ad', 'sqlserver', 'oracle')
            GROUP BY r.nome, r.alvo_protocolo, r.alvo_usuario""", (sessao["identidade_id"], recurso_id)).fetchone()
    if not acesso:
        raise HTTPException(status_code=404, detail="Você não tem acesso liberado a este recurso agora.")
    return acesso


@rotas.post("/api/meus-servidores/{recurso_id}/aws")
def sessao_na_aws(recurso_id: UUID, request: Request, response: Response, sessao=Depends(exige(permissoes.VER_CATALOGO))):
    """Credenciais temporárias do papel da conta da AWS, para quem tem o acesso agora, pelo tempo que resta dele (no máximo
    uma hora; a AWS não emite menos de 15 minutos). O e-mail vai como SourceIdentity: o CloudTrail mostra quem foi.
    Quando o acesso cai, o Den nega as sessões já emitidas. Na AWS de verdade vem também o link que abre a console."""
    if not request.app.state.cofre_da_retirada:
        raise HTTPException(status_code=503, detail="O cofre não está configurado nesta instalação.")
    response.headers["Cache-Control"] = "no-store"
    with da_organizacao(request, sessao) as con:
        acesso = _acesso_vigente(con, sessao, recurso_id)
        if acesso["alvo_protocolo"] != "aws":
            raise HTTPException(status_code=422, detail="Sessão temporária é de conta da AWS.")
        recurso = con.execute("SELECT alvo_host, alvo_porta, alvo_nuvem_papel, alvo_conferir_certificado FROM recursos WHERE id = %s",
                              (recurso_id,)).fetchone()
        if not recurso["alvo_nuvem_papel"]:
            raise HTTPException(status_code=422, detail="Esta conta da AWS não tem papel cadastrado: peça a quem administra o catálogo.")
        segundos = troca_aws.SESSAO_MAXIMA
        if acesso["expira_em"]:
            segundos = min(segundos, int((acesso["expira_em"] - datetime.now(UTC)).total_seconds()))
        try:
            guardado = request.app.state.cofre_da_retirada.ler(str(sessao["organizacao_id"]), str(recurso_id))
        except Exception:
            log.exception("falha ao ler do cofre")
            raise HTTPException(status_code=503, detail="O cofre não respondeu. Tente de novo em instantes.") from None
        if not guardado or not guardado.get("chave_de_acesso"):
            raise HTTPException(status_code=409, detail="A chave da conta da AWS não está no cofre.")
        try:
            credenciais = troca_aws.emitir_sessao(recurso["alvo_host"], recurso["alvo_porta"], guardado["chave_de_acesso"], guardado["senha"],
                                                  recurso["alvo_nuvem_papel"], sessao["email"], segundos, recurso["alvo_conferir_certificado"])
        except Exception as erro:
            log.warning("a AWS recusou a sessão: %s", erro)
            raise HTTPException(status_code=502, detail="A AWS não emitiu a sessão: confira o papel e a confiança dele no usuário do Den.") from None
        link = None
        if recurso["alvo_host"] == troca_aws.AWS:
            try:
                link = troca_aws.link_do_console(credenciais)
            except Exception:
                log.warning("a federação da AWS não devolveu o link da console")
        auditar(con, request, sessao, "nuvem.sessao_emitida", "recurso", recurso_id,
                {"recurso": acesso["nome"], "papel": recurso["alvo_nuvem_papel"], "identidade": credenciais["identidade"],
                 "expira_em": credenciais["expira_em"], "chave_temporaria": credenciais["chave_de_acesso"]})
    return {**credenciais, "papel": recurso["alvo_nuvem_papel"], "link_do_console": link}


def _arquivo_rdp(host, usuario):
    """O arquivo .rdp que abre a conexão no cliente de área de trabalho remota com o bilhete já preenchido.

    O bastion autentica pelo bilhete na camada TLS do RDP, então o cliente não tenta a autenticação de rede (NLA).
    """
    return "\r\n".join([
        f"full address:s:{host}:{PORTAS['rdp']}", f"username:s:{usuario}", "prompt for credentials:i:0",
        "enablecredsspsupport:i:0", "authentication level:i:0", "negotiate security layer:i:1", "screen mode id:i:2", "",
    ])


@rotas.post("/api/meus-servidores/{recurso_id}/bilhete", status_code=201)
def bilhete_de_entrada(recurso_id: UUID, request: Request, sessao=Depends(exige(permissoes.VER_CATALOGO))):
    """Um bilhete para entrar pelo bastion com o cliente que não mostra o aviso de aprovação (MySQL, RDP e
    ferramentas gráficas de banco).

    Quem pede já entrou na console com o autenticador, e o bilhete é dela: vale por pouco tempo, para poucas
    conexões, só no alvo dela, e cai junto com o acesso. Aparece uma vez só.
    """
    if not request.app.state.bastion:
        raise HTTPException(status_code=503, detail="O bastion não está configurado nesta instalação.")
    with da_organizacao(request, sessao) as con:
        acesso = _acesso_vigente(con, sessao, recurso_id)
        if acesso["alvo_protocolo"] not in ("postgres", "mysql", "rdp"):
            raise HTTPException(status_code=422, detail="Bilhete é para banco e área de trabalho remota. No SSH, aprove a entrada aqui; no cluster, baixe o kubeconfig.")
        vence = datetime.now(UTC) + timedelta(minutes=MINUTOS_DO_BILHETE)
        if acesso["expira_em"]:
            vence = min(vence, acesso["expira_em"])
        try:
            segredo = request.app.state.bastion.emitir_bilhete(sessao["email"], recurso_id, vence.isoformat(), USOS_DO_BILHETE,
                                                               f"Den: {sessao['nome']}")
        except Exception:
            raise HTTPException(status_code=503, detail="O bastion não emitiu o bilhete. Tente de novo em instantes.") from None
        auditar(con, request, sessao, "bastion.bilhete", "recurso", recurso_id,
                {"recurso": acesso["nome"], "vence_em": vence.isoformat(), "usos": USOS_DO_BILHETE})
    usuario = f"ticket-{segredo}"
    resposta = {"usuario": usuario, "vence_em": vence, "usos": USOS_DO_BILHETE, "porta": PORTAS[acesso["alvo_protocolo"]]}
    if acesso["alvo_protocolo"] == "rdp":
        resposta["arquivo_rdp"] = _arquivo_rdp(request.url.hostname, usuario)
    return resposta


CERTIFICADO_DO_KUBERNETES = os.getenv("DEN_KUBERNETES_CERTIFICADO", "/opt/panthera-den/bastion-kubernetes.crt")


def _kubeconfig(host, alvo, nome, certificado_pem, chave_pem, autoridade_pem):
    em_base64 = lambda texto: base64.b64encode(texto.encode()).decode()  # noqa: E731
    contexto = f"den-{nome}"
    return "\n".join([
        "apiVersion: v1",
        "kind: Config",
        "clusters:",
        f"- name: {contexto}",
        "  cluster:",
        # O nome do alvo no começo do caminho é como o bastion sabe para qual cluster a chamada vai.
        f"    server: https://{host}:{PORTAS['kubernetes']}/{alvo}",
        f"    certificate-authority-data: {em_base64(autoridade_pem)}",
        "users:",
        f"- name: {contexto}",
        "  user:",
        f"    client-certificate-data: {em_base64(certificado_pem)}",
        f"    client-key-data: {em_base64(chave_pem)}",
        "contexts:",
        f"- name: {contexto}",
        "  context:",
        f"    cluster: {contexto}",
        f"    user: {contexto}",
        f"current-context: {contexto}",
        "",
    ])


@rotas.post("/api/meus-servidores/{recurso_id}/kubeconfig", status_code=201)
def kubeconfig(recurso_id: UUID, request: Request, sessao=Depends(exige(permissoes.VER_CATALOGO))):
    """O kubeconfig para usar o cluster pelo bastion: um certificado só desta pessoa, assinado pelo bastion.

    A chave nasce aqui e vai direto para o arquivo: o Den não a guarda e o bastion nunca a vê. O certificado só
    abre o cluster enquanto o acesso valer, e é revogado quando o acesso cai. O token do cluster fica no cofre.
    """
    if not request.app.state.bastion:
        raise HTTPException(status_code=503, detail="O bastion não está configurado nesta instalação.")
    with da_organizacao(request, sessao) as con:
        acesso = _acesso_vigente(con, sessao, recurso_id)
        if acesso["alvo_protocolo"] != "kubernetes":
            raise HTTPException(status_code=422, detail="Kubeconfig é para cluster Kubernetes.")
        chave = ec.generate_private_key(ec.SECP256R1())
        publica = chave.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        try:
            certificado = request.app.state.bastion.emitir_certificado(sessao["email"], recurso_id, publica)
            autoridade = open(CERTIFICADO_DO_KUBERNETES, encoding="utf-8").read()
        except Exception:
            raise HTTPException(status_code=503, detail="O bastion não emitiu o certificado. Tente de novo em instantes.") from None
        auditar(con, request, sessao, "bastion.kubeconfig", "recurso", recurso_id, {"recurso": acesso["nome"]})
    privada = chave.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    nome = re.sub(r"[^a-z0-9-]+", "-", acesso["nome"].lower()).strip("-") or "cluster"
    return {"nome": nome, "kubeconfig": _kubeconfig(request.url.hostname, f"den-{recurso_id}", nome,
                                                     certificado.replace("\r\n", "\n"), privada, autoridade)}
