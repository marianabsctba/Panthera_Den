"""Segredos para aplicações e CI/CD.

A aplicação se apresenta ao Den de um de dois jeitos:
- com uma credencial de máquina (`den_maq_...`), que aparece uma vez só e o Den guarda só o resumo;
- pela federação: o pipeline de CI/CD manda o token de identidade que o provedor dele emite (GitHub Actions, GitLab,
  qualquer OIDC), o Den confere assinatura, emissor, público e as regras (repositório, ramo, ambiente), e devolve um
  token curto do Den. Nenhum segredo fica guardado no CI.
Com isso ela lê os segredos que tem acesso vigente para ler: o segredo é um recurso do catálogo, e o acesso a ele segue
o mesmo caminho de qualquer outro (pedido, aprovação, prazo, revisão). Cada leitura fica na auditoria.
"""

import fnmatch
import hashlib
import logging
import secrets
import time
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from uuid import UUID

import httpx
import jwt
from fastapi import APIRouter, Depends, HTTPException, Request
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field

from den_api import permissoes
from den_api.nucleo import auditar, da_organizacao, exige
from den_trabalhador import cofre, destinos

rotas = APIRouter()
log = logging.getLogger("den_api")

PREFIXO = "den_maq_"
EMISSOR_DO_DEN = "panthera-den"
PUBLICO_DO_DEN = "den-maquinas"
MINUTOS_DO_TOKEN = 15
ALGORITMOS_DOS_PROVEDORES = ["RS256", "RS384", "RS512", "ES256", "ES384", "PS256"]
# Chaves públicas dos provedores de fora (GitHub, GitLab), descobertas uma vez por hora.
_provedores: dict[str, tuple[float, jwt.PyJWKClient]] = {}


def _resumo(segredo):
    return hashlib.sha256(segredo.encode()).hexdigest()


# ------------------------------------------------------------------ cadastro, pela console

class NovaCredencial(BaseModel):
    nome: str = Field(min_length=1, max_length=120)
    dias: int | None = Field(default=90, ge=1, le=400)


class NovaFederacao(BaseModel):
    nome: str = Field(min_length=1, max_length=120)
    emissor: str = Field(pattern=r"^https://[^\s]+$", max_length=300)
    publico: str = Field(min_length=1, max_length=200)
    # Informação do token = valor exato, ou com * (ex.: "ref": "refs/heads/*").
    regras: dict[str, str] = Field(min_length=1, max_length=10)


@rotas.get("/api/maquinas")
def listar(request: Request, sessao=Depends(exige(permissoes.GERIR_CHAVES))):
    with da_organizacao(request, sessao) as con:
        maquinas = con.execute("""SELECT id, tipo, nome, externo_id, estado, expira_em FROM identidades WHERE tipo IN ('maquina', 'agente')
                                   ORDER BY nome""").fetchall()
        credenciais = con.execute("""SELECT c.id, c.identidade_id, c.nome, c.inicio, c.criada_em, c.expira_em, c.usada_em, i.nome AS criada_por
                                       FROM credenciais_de_maquina c JOIN identidades i ON i.id = c.criada_por
                                      WHERE c.revogada_em IS NULL ORDER BY c.criada_em DESC""").fetchall()
        federacoes = con.execute("""SELECT id, identidade_id, nome, emissor, publico, regras, criada_em, usada_em FROM federacoes
                                     WHERE revogada_em IS NULL ORDER BY criada_em DESC""").fetchall()
        segredos = con.execute(
            """SELECT r.id, r.nome, r.credencial_gravada_em, d.id AS direito_id,
                      coalesce((SELECT json_agg(json_build_object('nome', i.nome, 'expira_em', c.expira_em) ORDER BY i.nome)
                                  FROM concessoes c JOIN identidades i ON i.id = c.identidade_id JOIN direitos dd ON dd.id = c.direito_id
                                 WHERE dd.recurso_id = r.id AND c.revogada_em IS NULL), '[]') AS leitores
                 FROM recursos r LEFT JOIN direitos d ON d.recurso_id = r.id AND d.nome = 'leitura'
                WHERE r.tipo = 'segredo' ORDER BY r.nome""").fetchall()
    por_maquina = {}
    for c in credenciais:
        por_maquina.setdefault(c["identidade_id"], {"credenciais": [], "federacoes": []})["credenciais"].append(c)
    for f in federacoes:
        por_maquina.setdefault(f["identidade_id"], {"credenciais": [], "federacoes": []})["federacoes"].append(f)
    return {"maquinas": [{**m, **por_maquina.get(m["id"], {"credenciais": [], "federacoes": []})} for m in maquinas], "segredos": segredos}


def _maquina(con, identidade_id):
    maquina = con.execute("SELECT id, tipo, nome, estado FROM identidades WHERE id = %s", (identidade_id,)).fetchone()
    if not maquina:
        raise HTTPException(status_code=404)
    if maquina["tipo"] not in ("maquina", "agente"):
        raise HTTPException(status_code=422, detail="Credencial e federação são para máquina ou agente de IA. Pessoa entra pelo provedor.")
    return maquina


@rotas.post("/api/maquinas/{identidade_id}/credenciais", status_code=201)
def criar_credencial(identidade_id: UUID, dados: NovaCredencial, request: Request, sessao=Depends(exige(permissoes.GERIR_CHAVES))):
    """A credencial aparece uma vez só. O Den guarda o resumo dela e os primeiros caracteres, para reconhecer depois."""
    segredo = PREFIXO + secrets.token_urlsafe(32)
    with da_organizacao(request, sessao) as con:
        maquina = _maquina(con, identidade_id)
        linha = con.execute(
            """INSERT INTO credenciais_de_maquina (organizacao_id, identidade_id, nome, inicio, resumo, criada_por, expira_em)
               VALUES (%s, %s, %s, %s, %s, %s, now() + %s) RETURNING id, expira_em""",
            (sessao["organizacao_id"], identidade_id, dados.nome.strip(), segredo[:14], _resumo(segredo), sessao["identidade_id"],
             timedelta(days=dados.dias) if dados.dias else None)).fetchone()
        auditar(con, request, sessao, "credencial_de_maquina.criada", "identidade", identidade_id,
                {"maquina": maquina["nome"], "nome": dados.nome, "inicio": segredo[:14], "dias": dados.dias})
    return {"id": linha["id"], "credencial": segredo, "expira_em": linha["expira_em"]}


@rotas.post("/api/credenciais-de-maquina/{credencial_id}/revogar")
def revogar_credencial(credencial_id: UUID, request: Request, sessao=Depends(exige(permissoes.GERIR_CHAVES))):
    with da_organizacao(request, sessao) as con:
        linha = con.execute("""UPDATE credenciais_de_maquina SET revogada_em = now() WHERE id = %s AND revogada_em IS NULL
                               RETURNING identidade_id, nome""", (credencial_id,)).fetchone()
        if not linha:
            raise HTTPException(status_code=409, detail="Esta credencial não está ativa.")
        auditar(con, request, sessao, "credencial_de_maquina.revogada", "identidade", linha["identidade_id"], {"nome": linha["nome"]})
    return {"revogada": True}


@rotas.post("/api/maquinas/{identidade_id}/federacoes", status_code=201)
def criar_federacao(identidade_id: UUID, dados: NovaFederacao, request: Request, sessao=Depends(exige(permissoes.GERIR_CHAVES))):
    """Sem regra, qualquer pipeline daquele provedor entraria como esta máquina: pelo menos uma regra é obrigatória,
    e uma regra só com * não conta."""
    regras = {k.strip(): v.strip() for k, v in dados.regras.items() if k.strip()}
    if not regras or not any("*" not in v and "?" not in v for v in regras.values()):
        # Com só curingas, "minha-org*" aceita o repositório "minha-org-de-outra-pessoa": uma regra precisa ser exata.
        raise HTTPException(status_code=422, detail="Diga ao menos uma informação do token que tem de bater exatamente, sem * nem ? "
                                                    "(o repositório inteiro, ou o id dele, por exemplo).")
    # O Den vai buscar as chaves públicas no emissor: endereço de dentro da máquina ou da rede, só o do próprio Den.
    if dados.emissor.rstrip("/") != request.app.state.provedor.emissor:
        motivo = destinos.conferir_url(dados.emissor)
        if motivo:
            raise HTTPException(status_code=422, detail=motivo)
    with da_organizacao(request, sessao) as con:
        maquina = _maquina(con, identidade_id)
        linha = con.execute(
            """INSERT INTO federacoes (organizacao_id, identidade_id, nome, emissor, publico, regras, criada_por)
               VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING id""",
            (sessao["organizacao_id"], identidade_id, dados.nome.strip(), dados.emissor.rstrip("/"), dados.publico, Jsonb(regras),
             sessao["identidade_id"])).fetchone()
        auditar(con, request, sessao, "federacao.criada", "identidade", identidade_id,
                {"maquina": maquina["nome"], "nome": dados.nome, "emissor": dados.emissor, "publico": dados.publico, "regras": regras})
    return linha


@rotas.post("/api/federacoes/{federacao_id}/revogar")
def revogar_federacao(federacao_id: UUID, request: Request, sessao=Depends(exige(permissoes.GERIR_CHAVES))):
    with da_organizacao(request, sessao) as con:
        linha = con.execute("""UPDATE federacoes SET revogada_em = now() WHERE id = %s AND revogada_em IS NULL
                               RETURNING identidade_id, nome""", (federacao_id,)).fetchone()
        if not linha:
            raise HTTPException(status_code=409, detail="Esta federação não está ativa.")
        auditar(con, request, sessao, "federacao.revogada", "identidade", linha["identidade_id"], {"nome": linha["nome"]})
    return {"revogada": True}


# ------------------------------------------------------------------ a máquina se apresenta

@contextmanager
def da_maquina(request: Request, maquina):
    """Transação sob o RLS da organização da máquina."""
    with request.app.state.banco.connection() as con, con.transaction():
        con.execute("SELECT set_config('den.organizacao', %s, true), set_config('den.plataforma', '', true)", (str(maquina["organizacao_id"]),))
        yield con


def maquina_atual(request: Request):
    """Quem chama: credencial de máquina ou token curto do Den. Máquina parada ou vencida não entra."""
    cabecalho = request.headers.get("authorization", "")
    token = cabecalho[7:].strip() if cabecalho[:7].lower() == "bearer " else ""
    if not token or len(token) > 4096:
        raise HTTPException(status_code=401, headers={"WWW-Authenticate": "Bearer"})
    if token.startswith(PREFIXO):
        with request.app.state.banco.connection() as con:
            linha = con.execute("SELECT * FROM den_credencial_de_maquina(%s)", (_resumo(token),)).fetchone()
        if not linha:
            raise HTTPException(status_code=401, headers={"WWW-Authenticate": "Bearer"})
        maquina = {"organizacao_id": linha["organizacao_id"], "identidade_id": linha["identidade_id"], "via": "credencial",
                   "referencia": str(linha["credencial_id"])}
    else:
        try:
            dados = jwt.decode(token, request.app.state.chave_de_maquinas, algorithms=["HS256"], issuer=EMISSOR_DO_DEN, audience=PUBLICO_DO_DEN,
                               options={"require": ["exp", "iat", "sub", "org"]})
        except jwt.PyJWTError:
            raise HTTPException(status_code=401, headers={"WWW-Authenticate": "Bearer"}) from None
        maquina = {"organizacao_id": dados["org"], "identidade_id": dados["sub"], "via": "federacao", "referencia": dados.get("fed")}
    # O token curto vale 15 minutos, mas a máquina desligada ou vencida no meio deles já não entra.
    with da_maquina(request, maquina) as con:
        identidade = con.execute("""SELECT nome FROM identidades WHERE id = %s AND estado = 'ativa' AND tipo IN ('maquina', 'agente')
                                      AND (expira_em IS NULL OR expira_em > now())""", (maquina["identidade_id"],)).fetchone()
    if not identidade:
        raise HTTPException(status_code=401, headers={"WWW-Authenticate": "Bearer"})
    # O formato que a auditoria espera de quem age.
    return {**maquina, "nome": identidade["nome"]}


def _chaves_do_provedor(request, emissor):
    """As chaves públicas que assinam os tokens do provedor. O provedor do próprio Den é lido pela rede interna."""
    provedor = request.app.state.provedor
    if emissor == provedor.emissor:
        provedor.descoberta()
        return provedor._chaves
    guardado = _provedores.get(emissor)
    if guardado and time.monotonic() - guardado[0] < 3600:
        return guardado[1]
    motivo = destinos.conferir_url(emissor)
    if motivo:
        raise ValueError(motivo)
    r = httpx.get(f"{emissor}/.well-known/openid-configuration", timeout=5)
    r.raise_for_status()
    dados = r.json()
    if dados.get("issuer", "").rstrip("/") != emissor:
        raise ValueError("o provedor responde com outro emissor")
    # As chaves podem morar em outro endereço que o provedor indica: a mesma conferência vale para ele.
    motivo = destinos.conferir_url(dados.get("jwks_uri", ""))
    if motivo:
        raise ValueError(motivo)
    cliente = jwt.PyJWKClient(dados["jwks_uri"], cache_keys=True, lifespan=3600, timeout=5)
    _provedores[emissor] = (time.monotonic(), cliente)
    return cliente


def _bate(regras, informacoes):
    return all(fnmatch.fnmatchcase(str(informacoes.get(chave, "")), valor) for chave, valor in regras.items())


class Troca(BaseModel):
    token: str = Field(min_length=20, max_length=8192)


@rotas.post("/api/v1/maquinas/token")
def trocar_token(dados: Troca, request: Request):
    """O pipeline troca o token de identidade do provedor dele por um token curto do Den. Na dúvida, recusa."""
    try:
        sem_conferir = jwt.decode(dados.token, options={"verify_signature": False})
        emissor = str(sem_conferir.get("iss", "")).rstrip("/")
        publicos = sem_conferir.get("aud") or []
        publicos = [publicos] if isinstance(publicos, str) else list(publicos)
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Token inválido.") from None
    candidatas = []
    with request.app.state.banco.connection() as con:
        for publico in publicos[:5]:
            candidatas += con.execute("SELECT * FROM den_federacoes(%s, %s)", (emissor, publico)).fetchall()
    if not candidatas:
        raise HTTPException(status_code=401, detail="Nenhuma federação aceita tokens deste emissor com este público.")
    try:
        chave = _chaves_do_provedor(request, emissor).get_signing_key_from_jwt(dados.token)
        informacoes = jwt.decode(dados.token, chave.key, algorithms=ALGORITMOS_DOS_PROVEDORES, issuer=sem_conferir["iss"],
                                 audience=publicos, options={"require": ["exp", "iat", "iss", "aud"]}, leeway=30)
    except Exception:
        log.info("token de federação recusado de %s", emissor, exc_info=True)
        raise HTTPException(status_code=401, detail="O token não confere com o provedor que o emitiu.") from None
    federacao = next((f for f in candidatas if _bate(f["regras"], informacoes)), None)
    if not federacao:
        raise HTTPException(status_code=403, detail="O token é válido, mas nenhuma regra de federação bate com ele.")
    agora = datetime.now(UTC)
    vence = agora + timedelta(minutes=MINUTOS_DO_TOKEN)
    token = jwt.encode({"iss": EMISSOR_DO_DEN, "aud": PUBLICO_DO_DEN, "sub": str(federacao["identidade_id"]), "org": str(federacao["organizacao_id"]),
                        "fed": str(federacao["federacao_id"]), "iat": agora, "exp": vence, "jti": str(uuid.uuid4())},
                       request.app.state.chave_de_maquinas, algorithm="HS256")
    maquina = {"organizacao_id": federacao["organizacao_id"], "identidade_id": federacao["identidade_id"]}
    with da_maquina(request, maquina) as con:
        nome = con.execute("SELECT nome FROM identidades WHERE id = %s", (federacao["identidade_id"],)).fetchone()["nome"]
        con.execute("UPDATE federacoes SET usada_em = now() WHERE id = %s", (federacao["federacao_id"],))
        resumo = {k: informacoes.get(k) for k in ("sub", "repository", "ref", "environment", "workflow", "azp") if informacoes.get(k) is not None}
        auditar(con, request, {**maquina, "nome": nome}, "federacao.token", "identidade", federacao["identidade_id"],
                {"federacao": federacao["nome"], "emissor": emissor, "token_do_provedor": resumo})
    return {"token": token, "tipo": "Bearer", "expira_em": vence}


# ------------------------------------------------------------------ segredos

def _legiveis(con, identidade_id):
    return con.execute(
        """SELECT DISTINCT r.id, r.nome FROM concessoes c JOIN direitos d ON d.id = c.direito_id JOIN recursos r ON r.id = d.recurso_id
            WHERE c.identidade_id = %s AND c.revogada_em IS NULL AND (c.expira_em IS NULL OR c.expira_em > now())
              AND r.tipo = 'segredo' AND r.credencial_gravada_em IS NOT NULL ORDER BY r.nome""", (identidade_id,)).fetchall()


@rotas.get("/api/v1/segredos")
def segredos_legiveis(request: Request, maquina=Depends(maquina_atual)):
    """Os nomes dos segredos que esta máquina pode ler agora. Os valores, um a um."""
    with da_maquina(request, maquina) as con:
        return {"segredos": [s["nome"] for s in _legiveis(con, maquina["identidade_id"])]}


@rotas.get("/api/v1/segredos/{nome}")
def ler_segredo(nome: str, request: Request, maquina=Depends(maquina_atual)):
    if not request.app.state.cofre_dos_segredos:
        raise HTTPException(status_code=503, detail="Os segredos de aplicação não estão configurados nesta instalação.")
    with da_maquina(request, maquina) as con:
        segredo = next((s for s in _legiveis(con, maquina["identidade_id"]) if s["nome"] == nome), None)
        if not segredo:
            # Não diz se o segredo existe: só que esta máquina não o lê.
            raise HTTPException(status_code=404, detail="Segredo não encontrado ou sem acesso vigente para esta máquina.")
        try:
            valor, versao = request.app.state.cofre_dos_segredos.ler_com_versao(str(maquina["organizacao_id"]), str(segredo["id"]),
                                                                                pasta=cofre.PASTA_DE_APLICACOES)
        except Exception:
            log.exception("falha ao ler segredo do cofre")
            raise HTTPException(status_code=503, detail="O cofre não respondeu. Tente de novo em instantes.") from None
        if not valor:
            raise HTTPException(status_code=404, detail="Segredo não encontrado ou sem acesso vigente para esta máquina.")
        auditar(con, request, maquina, "segredo.lido", "recurso", segredo["id"], {"segredo": nome, "versao": versao, "via": maquina["via"]})
    return {"nome": nome, "valor": valor["senha"], "versao": versao}
