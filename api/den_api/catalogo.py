"""Catálogo: identidades (pessoas, máquinas e agentes de IA), recursos e os direitos que se pede em cada um."""

import base64
import logging
import re
import urllib.parse
from datetime import timedelta
from typing import Literal
from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from den_api import acessos, governanca, permissoes
from den_trabalhador import cofre, redes, troca
from den_api.nucleo import DIAS_DO_VINCULO, codigo_de_vinculo, resumo_do_vinculo, TAMANHO_DA_PAGINA, auditar, avisar_saida, da_organizacao, exige

rotas = APIRouter()
log = logging.getLogger("den_api")

DIAS_MAXIMOS_DO_AGENTE = 90
# Onde o rotacionador sabe trocar a credencial.
ROTACIONAVEIS = ("ssh", "postgres", "mysql", "ad", "aws", "sqlserver", "oracle", "ios")


class NovaIdentidade(BaseModel):
    tipo: Literal["pessoa", "maquina", "agente"]
    nome: str = Field(min_length=1, max_length=200)
    email: str | None = Field(default=None, max_length=254, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    externo_id: str | None = Field(default=None, max_length=512)
    dono_id: UUID | None = None
    perfil: Literal["administrador", "aprovador", "auditor", "membro"] = "membro"
    finalidade: str | None = Field(default=None, max_length=500)
    dias_de_validade: int | None = Field(default=None, ge=1, le=400)
    departamento: str | None = Field(default=None, min_length=1, max_length=120)
    cargo: str | None = Field(default=None, min_length=1, max_length=120)
    gestor_id: UUID | None = None


class NovoEstado(BaseModel):
    estado: Literal["ativa", "suspensa", "desligada"]
    motivo: str = Field(min_length=3, max_length=1000)


@rotas.get("/api/identidades")
def listar_identidades(request: Request, tipo: str = "", busca: str = "", depois: str = "",
                       sessao=Depends(exige(permissoes.VER_CATALOGO))):
    """Página por nome e id: a próxima começa depois da última, sem OFFSET, então a milésima página custa o mesmo que a primeira."""
    filtros, valores = [], []
    if tipo in ("pessoa", "maquina", "agente"):
        filtros.append("i.tipo = %s")
        valores.append(tipo)
    if busca:
        filtros.append("(i.nome ILIKE %s OR i.email ILIKE %s OR i.externo_id ILIKE %s)")
        termo = "%" + busca.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")[:100] + "%"
        valores += [termo, termo, termo]
    if depois:
        nome, _, ident = depois.rpartition("|")
        try:
            valores += [nome, str(UUID(ident))]
        except ValueError:
            raise HTTPException(status_code=422, detail="Página inválida.") from None
        filtros.append("(i.nome, i.id) > (%s, %s::uuid)")
    onde = ("WHERE " + " AND ".join(filtros)) if filtros else ""
    with da_organizacao(request, sessao) as con:
        linhas = con.execute(f"""
            SELECT i.id, i.tipo, i.nome, i.email, i.externo_id, i.perfil, i.estado, i.expira_em, i.finalidade, i.criada_em, i.contas_linux,
                   i.departamento, i.cargo, i.gestor_id, g.nome AS gestor,
                   d.id AS dono_id, d.nome AS dono, d.estado AS estado_do_dono,
                   (SELECT count(*) FROM concessoes c WHERE c.identidade_id = i.id AND c.revogada_em IS NULL) AS acessos
              FROM identidades i LEFT JOIN identidades d ON d.id = i.dono_id LEFT JOIN identidades g ON g.id = i.gestor_id
              {onde} ORDER BY i.nome, i.id LIMIT {TAMANHO_DA_PAGINA + 1}""", valores).fetchall()
    proxima = None
    if len(linhas) > TAMANHO_DA_PAGINA:
        linhas = linhas[:TAMANHO_DA_PAGINA]
        proxima = f"{linhas[-1]['nome']}|{linhas[-1]['id']}"
    return {"itens": linhas, "proxima": proxima}


@rotas.post("/api/identidades", status_code=201)
def criar_identidade(dados: NovaIdentidade, request: Request, sessao=Depends(exige(permissoes.GERIR_IDENTIDADES))):
    if dados.tipo == "pessoa":
        if not dados.email:
            raise HTTPException(status_code=422, detail="Pessoa precisa de e-mail.")
        if dados.dono_id or dados.finalidade:
            raise HTTPException(status_code=422, detail="Pessoa não tem responsável nem finalidade.")
    else:
        if not dados.dono_id:
            raise HTTPException(status_code=422, detail="Escolha a pessoa responsável.")
        if dados.email or dados.perfil != "membro":
            raise HTTPException(status_code=422, detail="Só pessoa tem e-mail e perfil.")
    if dados.tipo == "agente":
        if not dados.finalidade:
            raise HTTPException(status_code=422, detail="Agente de IA precisa de finalidade.")
        if not dados.dias_de_validade or dados.dias_de_validade > DIAS_MAXIMOS_DO_AGENTE:
            raise HTTPException(status_code=422, detail=f"Agente de IA vale no máximo {DIAS_MAXIMOS_DO_AGENTE} dias. Renove quando vencer.")
    validade = timedelta(days=dados.dias_de_validade) if dados.dias_de_validade else None
    sujeito, senha, vinculo = dados.externo_id, None, None
    if dados.tipo == "pessoa" and request.app.state.provedor_admin:
        # A conta no provedor nasce junto, com senha temporária e autenticador obrigatório na primeira entrada.
        # Se o e-mail já tem conta, ela pode ter sido criada por outra organização, e quem a criou pode estar com a senha:
        # a identidade nasce sem conta ligada, e a pessoa liga a dela com um código que esta administração lhe entrega.
        try:
            sujeito, senha = request.app.state.provedor_admin.criar_conta(dados.email, dados.nome)
            if senha is None:
                sujeito, vinculo = None, codigo_de_vinculo()
        except Exception:
            log.exception("falha ao criar a conta no provedor")
            raise HTTPException(status_code=503, detail="O provedor de identidade não respondeu. Tente de novo em instantes.") from None
    with da_organizacao(request, sessao) as con:
        if dados.dono_id:
            dono = con.execute("SELECT tipo, estado FROM identidades WHERE id = %s", (dados.dono_id,)).fetchone()
            if not dono or dono["tipo"] != "pessoa" or dono["estado"] != "ativa":
                raise HTTPException(status_code=422, detail="O responsável precisa ser uma pessoa ativa desta organização.")
        try:
            with con.transaction():
                linha = con.execute(
                    """INSERT INTO identidades (organizacao_id, tipo, nome, email, externo_id, dono_id, perfil, finalidade, expira_em,
                                                departamento, cargo, gestor_id, vinculo_resumo, vinculo_expira_em)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, now() + %s, %s, %s, %s, %s, now() + %s) RETURNING id""",
                    (sessao["organizacao_id"], dados.tipo, dados.nome.strip(), dados.email, sujeito, dados.dono_id,
                     dados.perfil, dados.finalidade, validade, dados.departamento if dados.tipo == "pessoa" else None,
                     dados.cargo if dados.tipo == "pessoa" else None, dados.gestor_id if dados.tipo == "pessoa" else None,
                     resumo_do_vinculo(vinculo) if vinculo else None, timedelta(days=DIAS_DO_VINCULO) if vinculo else None)).fetchone()
        except psycopg.errors.UniqueViolation:
            raise HTTPException(status_code=409, detail="Já existe uma identidade com este e-mail ou identificador.") from None
        # Entrada: quem chega numa área já recebe os papéis automáticos dela.
        if dados.tipo == "pessoa" and dados.departamento:
            governanca.recalcular_area(con, request, sessao, linha["id"])
        auditar(con, request, sessao, "identidade.criada", "identidade", linha["id"],
                {"tipo": dados.tipo, "nome": dados.nome, "perfil": dados.perfil, "dono_id": str(dados.dono_id) if dados.dono_id else None,
                 "conta_nova_no_provedor": senha is not None, "vinculo_pendente": vinculo is not None})
    # A senha temporária, ou o código de vínculo, aparece uma vez só, para quem criou entregar à pessoa. O Den não guarda.
    return {**linha, "senha_temporaria": senha, "codigo_de_vinculo": vinculo}


class ContasLinux(BaseModel):
    contas: list[str] = Field(max_length=20)


@rotas.put("/api/identidades/{identidade_id}/contas-linux")
def mudar_contas_linux(identidade_id: UUID, dados: ContasLinux, request: Request, sessao=Depends(exige(permissoes.GERIR_IDENTIDADES))):
    """As contas Linux da pessoa, para o controle duplo do EPM: ela não aprova pedido que veio de uma conta dela. Quem
    aprova não mexe nas próprias contas (tiraria a conta da lista para se aprovar)."""
    if identidade_id == sessao["identidade_id"]:
        raise HTTPException(status_code=422, detail="Peça a outra pessoa administradora para mudar as suas contas.")
    contas = sorted({c.strip() for c in dados.contas if c.strip()})
    errada = next((c for c in contas if not re.fullmatch(r"[a-z_][a-z0-9_.-]{0,31}", c)), None)
    if errada:
        raise HTTPException(status_code=422, detail=f"{errada!r} não é um nome de conta Linux.")
    with da_organizacao(request, sessao) as con:
        alvo = con.execute("UPDATE identidades SET contas_linux = %s, atualizada_em = now() WHERE id = %s AND tipo = 'pessoa' RETURNING nome",
                           (contas, identidade_id)).fetchone()
        if not alvo:
            raise HTTPException(status_code=404)
        auditar(con, request, sessao, "identidade.contas_linux", "identidade", identidade_id, {"pessoa": alvo["nome"], "contas": contas})
    return {"contas": contas}


@rotas.post("/api/identidades/{identidade_id}/estado")
def mudar_estado(identidade_id: UUID, dados: NovoEstado, request: Request, sessao=Depends(exige(permissoes.GERIR_IDENTIDADES))):
    """Suspender ou desligar tira todos os acessos na hora. Os agentes de IA de quem sai param junto:
    agem em nome de alguém, e esse alguém não responde mais por eles."""
    if identidade_id == sessao["identidade_id"]:
        raise HTTPException(status_code=422, detail="Peça a outra pessoa administradora para mudar o seu estado.")
    with da_organizacao(request, sessao) as con:
        alvo = con.execute("SELECT id, tipo, estado, externo_id FROM identidades WHERE id = %s FOR UPDATE", (identidade_id,)).fetchone()
        if not alvo:
            raise HTTPException(status_code=404)
        if alvo["estado"] == "desligada":
            raise HTTPException(status_code=409, detail="Identidade desligada não volta. Crie outra, se for o caso.")
        con.execute("UPDATE identidades SET estado = %s, atualizada_em = now() WHERE id = %s", (dados.estado, identidade_id))
        afetadas = [identidade_id]
        if dados.estado != "ativa" and alvo["tipo"] == "pessoa":
            agentes = con.execute(
                "UPDATE identidades SET estado = 'suspensa', atualizada_em = now() WHERE dono_id = %s AND tipo = 'agente' AND estado = 'ativa' RETURNING id",
                (identidade_id,)).fetchall()
            afetadas += [a["id"] for a in agentes]
        retiradas = 0
        if dados.estado != "ativa":
            vigentes = con.execute("SELECT id FROM concessoes WHERE identidade_id = ANY(%s) AND revogada_em IS NULL FOR UPDATE",
                                   (afetadas,)).fetchall()
            retiradas = acessos.revogar(con, request, sessao, [c["id"] for c in vigentes], f"identidade {dados.estado}: {dados.motivo}")
        # A conta no provedor acompanha: bloqueada, ninguém entra nem continua logado. Mas a mesma pessoa pode
        # estar ativa em outra organização, e aí a conta continua de pé.
        if alvo["tipo"] == "pessoa" and alvo["externo_id"] and dados.estado != alvo["estado"]:
            outras = con.execute("SELECT den_contas_ativas_em_outras(%s, %s) AS n", (alvo["externo_id"], identidade_id)).fetchone()["n"]
            if not outras:
                avisar_saida(con, sessao["organizacao_id"], "provedor.liberar" if dados.estado == "ativa" else "provedor.bloquear",
                             f"provedor:{alvo['externo_id']}", {"sujeito": alvo["externo_id"]})
        auditar(con, request, sessao, "identidade.estado", "identidade", identidade_id,
                {"de": alvo["estado"], "para": dados.estado, "motivo": dados.motivo, "acessos_retirados": retiradas,
                 "agentes_suspensos": len(afetadas) - 1})
    return {"acessos_retirados": retiradas, "agentes_suspensos": len(afetadas) - 1}


# ------------------------------------------------------------------ recursos e direitos

class NovoRecurso(BaseModel):
    tipo: Literal["aplicacao", "servidor", "banco", "cluster", "segredo", "diretorio", "nuvem", "rede"]
    nome: str = Field(min_length=1, max_length=200)
    # Servidor, banco ou cluster atrás do bastion: onde ele está e com que conta o bastion entra.
    alvo_host: str | None = Field(default=None, max_length=253, pattern=r"^[A-Za-z0-9.:_-]+$")
    alvo_porta: int | None = Field(default=None, ge=1, le=65535)
    alvo_usuario: str | None = Field(default=None, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
    # Servidor entra por SSH ou RDP; banco, por PostgreSQL ou MySQL; cluster, pela API do Kubernetes.
    # Sem escolher, servidor é SSH e cluster é Kubernetes.
    alvo_protocolo: Literal["ssh", "rdp", "postgres", "mysql", "kubernetes", "ad", "aws", "web", "sqlserver", "oracle", "ios"] | None = None
    # Aplicação web atrás do bastion: o endereço dela (o endereço e a porta saem daqui).
    alvo_url: str | None = Field(default=None, max_length=2048, pattern=r"^https?://[A-Za-z0-9.:_\[\]-]+(/[^\s]*)?$")
    alvo_banco: str | None = Field(default=None, max_length=63, pattern=r"^[A-Za-z0-9_$-]+$")
    # Windows (RDP): a porta do WinRM em HTTPS liga a troca da senha e a descoberta pela própria conta.
    alvo_porta_winrm: int | None = Field(default=None, ge=1, le=65535)
    # Conta da AWS: o número da conta e, se houver, o papel que o Den empresta por sessão temporária a quem tem o acesso.
    alvo_nuvem_conta: str | None = Field(default=None, pattern=r"^[0-9]{12}$")
    alvo_nuvem_papel: str | None = Field(default=None, max_length=600, pattern=r"^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}$")
    # O bastion confere o certificado TLS do banco, do RDP e do cluster. Desligar só para certificado próprio.
    alvo_conferir_certificado: bool = True
    # "chave": o bastion entra com a chave própria. "senha": a senha vai para o cofre e o bastion a busca lá.
    # Banco, RDP e cluster são sempre pelo cofre (no cluster, o token da conta de serviço).
    alvo_autenticacao: Literal["chave", "senha"] = "chave"
    # Com a credencial no cofre, no SSH ela pode ser a chave privada da própria conta, em vez da senha.
    alvo_credencial: Literal["senha", "chave_ssh"] = "senha"
    # Senha no cofre é trocada sozinha: a cada tantos dias (nenhum para não trocar por prazo) e depois de cada uso.
    rotacao_dias: int | None = Field(default=30, ge=1, le=365)
    rotacionar_apos_uso: bool = True


class Rotacao(BaseModel):
    dias: int | None = Field(default=None, ge=1, le=365)
    apos_uso: bool = True


class Credencial(BaseModel):
    # A senha, o token, ou a chave privada SSH (OpenSSH ou PEM) da conta.
    senha: str = Field(min_length=1, max_length=16384)
    # Conta da AWS: a chave de acesso (AKIA...) do usuário do IAM; a "senha" é a chave secreta.
    chave_de_acesso: str | None = Field(default=None, pattern=r"^[A-Z0-9]{16,128}$")


class NovoDireito(BaseModel):
    nome: str = Field(min_length=1, max_length=120)
    privilegiado: bool = False
    exige_aprovacao: bool = True
    horas_maximas: int | None = Field(default=None, ge=1, le=9600)


@rotas.get("/api/recursos")
def listar_recursos(request: Request, sessao=Depends(exige(permissoes.VER_CATALOGO))):
    with da_organizacao(request, sessao) as con:
        recursos = con.execute("""SELECT r.id, r.tipo, r.nome, r.criado_em, r.alvo_host, r.alvo_porta, r.alvo_usuario, r.alvo_autenticacao,
                                         r.alvo_protocolo, r.alvo_banco, r.alvo_conferir_certificado, r.alvo_porta_winrm, r.rotaciona,
                                         r.alvo_nuvem_conta, r.alvo_nuvem_papel, r.alvo_credencial, r.alvo_chave_publica, r.alvo_url,
                                         r.credencial_gravada_em, r.credencial_trocada_em, r.rotacao_dias, r.rotacionar_apos_uso,
                                         u.estado AS ultima_troca, u.erro AS erro_da_ultima_troca, u.pedida_em AS ultima_troca_em
                                    FROM recursos r
                                    LEFT JOIN LATERAL (SELECT estado, erro, pedida_em FROM rotacoes x WHERE x.recurso_id = r.id
                                                        ORDER BY x.pedida_em DESC LIMIT 1) u ON true
                                   ORDER BY r.nome""").fetchall()
        direitos = con.execute(
            """SELECT d.id, d.recurso_id, d.nome, d.privilegiado, d.exige_aprovacao,
                      (extract(epoch FROM d.duracao_maxima) / 3600)::int AS horas_maximas,
                      (SELECT count(*) FROM concessoes c WHERE c.direito_id = d.id AND c.revogada_em IS NULL) AS vigentes
                 FROM direitos d ORDER BY d.nome""").fetchall()
    por_recurso = {}
    for d in direitos:
        por_recurso.setdefault(d["recurso_id"], []).append(d)
    return [{**r, "direitos": por_recurso.get(r["id"], []),
             "impressao_da_chave": troca.impressao(r["alvo_chave_publica"]) if r["alvo_chave_publica"] else None} for r in recursos]


@rotas.post("/api/recursos", status_code=201)
def criar_recurso(dados: NovoRecurso, request: Request, sessao=Depends(exige(permissoes.GERIR_CATALOGO))):
    if dados.alvo_url:
        # Aplicação web: o endereço e a porta vêm do endereço da aplicação.
        if dados.tipo != "aplicacao":
            raise HTTPException(status_code=422, detail="Endereço web é de aplicação.")
        partes = urllib.parse.urlsplit(dados.alvo_url)
        dados.alvo_host, dados.alvo_protocolo = partes.hostname, "web"
        dados.alvo_porta = partes.port or (443 if partes.scheme == "https" else 80)
        dados.alvo_autenticacao = "senha"
    if dados.tipo == "rede":
        # No equipamento de rede o bastion entra com a conta local e a senha do cofre (a chave do bastion não vai para o IOS).
        dados.alvo_autenticacao = "senha"
    alvo = (dados.alvo_host, dados.alvo_porta, dados.alvo_usuario)
    if any(alvo) and not all(alvo):
        raise HTTPException(status_code=422, detail="Para usar o bastion, informe endereço, porta e usuário do servidor.")
    protocolo = None
    if all(alvo):
        protocolo = dados.alvo_protocolo or {"servidor": "ssh", "cluster": "kubernetes", "diretorio": "ad", "nuvem": "aws", "rede": "ios"}.get(dados.tipo)
        if dados.tipo == "servidor" and protocolo not in ("ssh", "rdp"):
            raise HTTPException(status_code=422, detail="Servidor entra pelo bastion por SSH ou RDP.")
        if dados.tipo == "banco" and protocolo not in ("postgres", "mysql", "sqlserver", "oracle"):
            raise HTTPException(status_code=422, detail="Escolha se o banco é PostgreSQL, MySQL, SQL Server ou Oracle.")
        if protocolo == "oracle" and not dados.alvo_banco:
            raise HTTPException(status_code=422, detail="No Oracle, informe o serviço (por exemplo FREEPDB1).")
        if dados.tipo == "aplicacao" and protocolo != "web":
            raise HTTPException(status_code=422, detail="Aplicação atrás do bastion é web: informe o endereço dela.")
        if dados.tipo == "rede" and protocolo != "ios":
            raise HTTPException(status_code=422, detail="Equipamento de rede, por enquanto, é Cisco IOS ou IOS-XE.")
        if dados.tipo == "cluster" and protocolo != "kubernetes":
            raise HTTPException(status_code=422, detail="Cluster entra pelo bastion pela API do Kubernetes.")
        if dados.tipo == "diretorio" and protocolo != "ad":
            raise HTTPException(status_code=422, detail="Conta de diretório é do Active Directory.")
        if dados.tipo == "nuvem" and protocolo != "aws":
            raise HTTPException(status_code=422, detail="Conta de nuvem, por enquanto, é da AWS.")
        if dados.tipo not in ("servidor", "banco", "cluster", "diretorio", "nuvem", "aplicacao", "rede"):
            raise HTTPException(status_code=422, detail="Só servidor, banco e cluster ficam atrás do bastion.")
        if protocolo == "aws" and not dados.alvo_nuvem_conta:
            raise HTTPException(status_code=422, detail="Informe o número da conta da AWS (12 dígitos).")
        if dados.alvo_nuvem_papel and dados.alvo_nuvem_papel.split(":")[4] != dados.alvo_nuvem_conta:
            raise HTTPException(status_code=422, detail="O papel tem de ser da mesma conta da AWS.")
        if protocolo != "ssh" and dados.alvo_autenticacao != "senha":
            raise HTTPException(status_code=422, detail="Só o SSH entra com a chave do bastion: aqui a credencial fica no cofre.")
        if protocolo == "ssh" and dados.alvo_autenticacao == "chave":
            # A chave do bastion é uma só na célula: entrar com ela só nas redes que a plataforma liberou a esta organização.
            with da_organizacao(request, sessao) as con:
                liberadas = [r["rede"] for r in con.execute(
                    "SELECT rede::text AS rede FROM redes_do_bastion WHERE organizacao_id = %s", (sessao["organizacao_id"],)).fetchall()]
            if not redes.liberado(dados.alvo_host, liberadas):
                raise HTTPException(status_code=422, detail="Este endereço não está numa rede liberada para a sua organização entrar pela chave do "
                                                            "bastion. Peça a liberação a quem administra a plataforma, ou cadastre a senha do servidor no cofre.")
        if dados.alvo_porta_winrm and protocolo != "rdp":
            raise HTTPException(status_code=422, detail="A porta do WinRM é só de servidor Windows (RDP).")
    if dados.alvo_credencial == "chave_ssh" and (protocolo != "ssh" or dados.alvo_autenticacao != "senha"):
        raise HTTPException(status_code=422, detail="Chave da conta no cofre é para servidor SSH com a credencial no cofre.")
    if (dados.alvo_nuvem_conta or dados.alvo_nuvem_papel) and protocolo != "aws":
        raise HTTPException(status_code=422, detail="Conta e papel são só de conta da AWS.")
    if not all(alvo) and (dados.alvo_protocolo or dados.alvo_banco or dados.alvo_porta_winrm):
        raise HTTPException(status_code=422, detail="Para usar o bastion, informe endereço, porta e usuário.")
    segredo = dados.tipo == "segredo"
    if segredo and any(alvo):
        raise HTTPException(status_code=422, detail="Segredo de aplicação não fica atrás do bastion: as aplicações o leem pela API do Den.")
    if dados.alvo_autenticacao == "senha" and not all(alvo) and not segredo:
        raise HTTPException(status_code=422, detail="Senha no cofre só vale para o que fica atrás do bastion.")
    # O Den troca sozinho a senha de servidor SSH, de banco, do AD e do Windows com WinRM. Token de cluster ainda não.
    winrm = dados.alvo_porta_winrm if protocolo == "rdp" else None
    rotaciona = protocolo in ROTACIONAVEIS or bool(winrm)
    with da_organizacao(request, sessao) as con:
        try:
            with con.transaction():
                linha = con.execute(
                    """INSERT INTO recursos (organizacao_id, tipo, nome, alvo_host, alvo_porta, alvo_usuario, alvo_autenticacao,
                                             alvo_protocolo, alvo_banco, alvo_conferir_certificado, rotacao_dias, rotacionar_apos_uso,
                                             alvo_porta_winrm, alvo_nuvem_conta, alvo_nuvem_papel, alvo_credencial, alvo_url)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id""",
                    (sessao["organizacao_id"], dados.tipo, dados.nome.strip(), *alvo, "senha" if segredo else dados.alvo_autenticacao,
                     protocolo, dados.alvo_banco if protocolo in ("postgres", "mysql", "sqlserver", "oracle") else None, dados.alvo_conferir_certificado,
                     dados.rotacao_dias if rotaciona else None, dados.rotacionar_apos_uso and rotaciona, winrm,
                     dados.alvo_nuvem_conta if protocolo == "aws" else None, dados.alvo_nuvem_papel if protocolo == "aws" else None,
                     dados.alvo_credencial, dados.alvo_url if protocolo == "web" else None)).fetchone()
                if segredo:
                    # O segredo nasce com o direito de leitura, que as máquinas pedem como qualquer acesso.
                    con.execute("""INSERT INTO direitos (organizacao_id, recurso_id, nome, privilegiado, exige_aprovacao)
                                   VALUES (%s, %s, 'leitura', false, true)""", (sessao["organizacao_id"], linha["id"]))
        except psycopg.errors.UniqueViolation:
            raise HTTPException(status_code=409, detail="Já existe um recurso com este nome.") from None
        auditar(con, request, sessao, "recurso.criado", "recurso", linha["id"],
                {"tipo": dados.tipo, "nome": dados.nome, "bastion": f"{dados.alvo_usuario}@{dados.alvo_host}:{dados.alvo_porta}" if all(alvo) else None,
                 "protocolo": protocolo, "autenticacao": dados.alvo_autenticacao if all(alvo) else None,
                 **({} if dados.alvo_conferir_certificado else {"sem_conferir_certificado": True})})
    return linha


@rotas.post("/api/recursos/{recurso_id}/direitos", status_code=201)
def criar_direito(recurso_id: UUID, dados: NovoDireito, request: Request, sessao=Depends(exige(permissoes.GERIR_CATALOGO))):
    if dados.privilegiado and (not dados.exige_aprovacao or not dados.horas_maximas or dados.horas_maximas > 12):
        raise HTTPException(status_code=422, detail="Acesso privilegiado sempre passa por aprovação e dura no máximo 12 horas.")
    with da_organizacao(request, sessao) as con:
        recurso = con.execute("SELECT alvo_host FROM recursos WHERE id = %s", (recurso_id,)).fetchone()
        if not recurso:
            raise HTTPException(status_code=404)
        if recurso["alvo_host"] and not dados.exige_aprovacao:
            # Entrar no servidor, no banco ou no cluster pelo bastion passa sempre por outra pessoa: sem isto, quem
            # administra o catálogo criaria um direito sem aprovação e se daria o acesso sozinho.
            raise HTTPException(status_code=422, detail="Acesso a servidor, banco, cluster ou conta do AD sempre passa por aprovação de outra pessoa.")
        try:
            with con.transaction():
                linha = con.execute(
                    """INSERT INTO direitos (organizacao_id, recurso_id, nome, privilegiado, exige_aprovacao, duracao_maxima)
                       VALUES (%s, %s, %s, %s, %s, %s) RETURNING id""",
                    (sessao["organizacao_id"], recurso_id, dados.nome.strip(), dados.privilegiado, dados.exige_aprovacao,
                     timedelta(hours=dados.horas_maximas) if dados.horas_maximas else None)).fetchone()
        except psycopg.errors.UniqueViolation:
            raise HTTPException(status_code=409, detail="Este recurso já tem um direito com este nome.") from None
        auditar(con, request, sessao, "direito.criado", "direito", linha["id"],
                {"recurso_id": str(recurso_id), "nome": dados.nome, "privilegiado": dados.privilegiado,
                 "exige_aprovacao": dados.exige_aprovacao, "horas_maximas": dados.horas_maximas})
    return linha


@rotas.put("/api/recursos/{recurso_id}/credencial", status_code=204)
def gravar_credencial(recurso_id: UUID, dados: Credencial, request: Request, sessao=Depends(exige(permissoes.GERIR_CATALOGO))):
    """A senha passa pelo Den só a caminho do cofre: não fica no banco, no registro nem na auditoria, e não volta para a tela."""
    if not request.app.state.cofre:
        raise HTTPException(status_code=503, detail="O cofre não está configurado nesta instalação.")
    with da_organizacao(request, sessao) as con:
        recurso = con.execute("SELECT tipo, alvo_autenticacao, alvo_protocolo, alvo_credencial, alvo_usuario FROM recursos WHERE id = %s FOR UPDATE",
                              (recurso_id,)).fetchone()
        if not recurso:
            raise HTTPException(status_code=404)
        if recurso["alvo_autenticacao"] != "senha":
            raise HTTPException(status_code=422, detail="Este servidor entra por chave: não precisa de senha.")
        aws = recurso["alvo_protocolo"] == "aws"
        if aws != bool(dados.chave_de_acesso):
            raise HTTPException(status_code=422, detail="Conta da AWS grava a chave de acesso (AKIA...) e a chave secreta." if aws
                                else "Chave de acesso é só de conta da AWS.")
        publica = None
        if recurso["alvo_credencial"] == "chave_ssh":
            try:
                publica = troca.chave_publica(dados.senha)
            except ValueError as erro:
                raise HTTPException(status_code=422, detail=f"Chave recusada: {erro}.") from None
            dados.senha = dados.senha.strip() + "\n"
        try:
            # Segredo de aplicação vai para a pasta dele, onde só a leitura de segredos alcança.
            pasta = cofre.PASTA_DE_APLICACOES if recurso["tipo"] == "segredo" else ""
            extra = {"chave_de_acesso": dados.chave_de_acesso} if aws else {}
            request.app.state.cofre.guardar(sessao["organizacao_id"], recurso_id, dados.senha, pasta=pasta, **extra)
        except Exception:
            log.exception("falha ao gravar no cofre")
            raise HTTPException(status_code=503, detail="O cofre não respondeu. A senha não foi gravada.") from None
        con.execute("UPDATE recursos SET credencial_gravada_em = now(), alvo_chave_publica = %s WHERE id = %s", (publica, recurso_id))
        auditar(con, request, sessao, "credencial.gravada", "recurso", recurso_id, {"impressao": troca.impressao(publica)} if publica else None)
    if recurso["alvo_protocolo"] == "web" and request.app.state.bastion:
        # Quem está com o acesso à aplicação passa a entrar com o login novo.
        try:
            request.app.state.bastion.trocar_login_web(str(recurso_id), "Basic " + base64.b64encode(f"{recurso['alvo_usuario']}:{dados.senha}".encode()).decode())
        except Exception:
            log.exception("o bastion não recebeu o login novo da aplicação")
    if publica and request.app.state.bastion:
        # O bastion guarda a parte pública da chave que leu do cofre: com a chave nova, ele lê de novo.
        try:
            request.app.state.bastion.renovar_chave(str(sessao["organizacao_id"]), str(recurso_id))
        except Exception:
            log.exception("o bastion não leu a chave nova")


@rotas.delete("/api/recursos/{recurso_id}/credencial", status_code=204)
def apagar_credencial(recurso_id: UUID, request: Request, sessao=Depends(exige(permissoes.GERIR_CATALOGO))):
    if not request.app.state.cofre:
        raise HTTPException(status_code=503, detail="O cofre não está configurado nesta instalação.")
    with da_organizacao(request, sessao) as con:
        recurso = con.execute("SELECT tipo FROM recursos WHERE id = %s FOR UPDATE", (recurso_id,)).fetchone()
        if not recurso:
            raise HTTPException(status_code=404)
        try:
            request.app.state.cofre.apagar(sessao["organizacao_id"], recurso_id,
                                           pasta=cofre.PASTA_DE_APLICACOES if recurso["tipo"] == "segredo" else "")
        except Exception:
            log.exception("falha ao apagar do cofre")
            raise HTTPException(status_code=503, detail="O cofre não respondeu. A senha continua lá.") from None
        con.execute("UPDATE recursos SET credencial_gravada_em = NULL WHERE id = %s", (recurso_id,))
        auditar(con, request, sessao, "credencial.apagada", "recurso", recurso_id)


# ------------------------------------------------------------------ rotação

def _servidor_com_senha(con, recurso_id):
    recurso = con.execute("SELECT alvo_autenticacao, alvo_protocolo, rotaciona, credencial_gravada_em FROM recursos WHERE id = %s FOR UPDATE",
                          (recurso_id,)).fetchone()
    if not recurso:
        raise HTTPException(status_code=404)
    if recurso["alvo_autenticacao"] != "senha":
        raise HTTPException(status_code=422, detail="Este servidor entra por chave: não tem senha para trocar.")
    if not recurso["rotaciona"]:
        raise HTTPException(status_code=422, detail="O Den ainda não troca esta credencial sozinho: troque no destino e grave a nova no cofre "
                                                    "(no Windows, informe a porta do WinRM no cadastro).")
    return recurso


@rotas.put("/api/recursos/{recurso_id}/rotacao")
def regra_de_rotacao(recurso_id: UUID, dados: Rotacao, request: Request, sessao=Depends(exige(permissoes.GERIR_CATALOGO))):
    with da_organizacao(request, sessao) as con:
        _servidor_com_senha(con, recurso_id)
        con.execute("UPDATE recursos SET rotacao_dias = %s, rotacionar_apos_uso = %s WHERE id = %s", (dados.dias, dados.apos_uso, recurso_id))
        auditar(con, request, sessao, "rotacao.regra", "recurso", recurso_id, {"dias": dados.dias, "apos_uso": dados.apos_uso})
    return {"dias": dados.dias, "apos_uso": dados.apos_uso}


@rotas.post("/api/recursos/{recurso_id}/trocar-senha", status_code=202)
def trocar_senha(recurso_id: UUID, request: Request, sessao=Depends(exige(permissoes.GERIR_CATALOGO))):
    """Põe a troca na fila do rotacionador, que a faz em segundos. A senha nova ninguém vê: ela vai direto para o cofre."""
    with da_organizacao(request, sessao) as con:
        recurso = _servidor_com_senha(con, recurso_id)
        if not recurso["credencial_gravada_em"]:
            raise HTTPException(status_code=422, detail="Grave a senha atual no cofre antes: o Den troca a partir dela.")
        try:
            with con.transaction():
                linha = con.execute("""INSERT INTO rotacoes (organizacao_id, recurso_id, motivo, pedida_por) VALUES (%s, %s, 'manual', %s)
                                       RETURNING id""", (sessao["organizacao_id"], recurso_id, sessao["nome"])).fetchone()
        except psycopg.errors.UniqueViolation:
            raise HTTPException(status_code=409, detail="Já tem uma troca na fila para este servidor.") from None
        auditar(con, request, sessao, "rotacao.pedida", "recurso", recurso_id)
    return {"id": linha["id"]}


@rotas.get("/api/recursos/{recurso_id}/rotacoes")
def historico_de_rotacao(recurso_id: UUID, request: Request, sessao=Depends(exige(permissoes.VER_CATALOGO))):
    with da_organizacao(request, sessao) as con:
        # Recurso que não é desta organização não existe: 404, como em toda rota com id.
        if not con.execute("SELECT 1 FROM recursos WHERE id = %s", (recurso_id,)).fetchone():
            raise HTTPException(status_code=404)
        return con.execute("""SELECT id, motivo, estado, pedida_por, pedida_em, feita_em, tentativas, erro FROM rotacoes
                               WHERE recurso_id = %s ORDER BY pedida_em DESC LIMIT 30""", (recurso_id,)).fetchall()
