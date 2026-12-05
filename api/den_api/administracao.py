"""Panorama, auditoria e organizações."""

import logging
import re

import psycopg
from psycopg.types.json import Jsonb
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from den_api import permissoes
from den_api.nucleo import TAMANHO_DA_PAGINA, auditar, da_organizacao, exige, exige_plataforma, sessao_atual

rotas = APIRouter()


@rotas.get("/api/eu")
def eu(sessao=Depends(sessao_atual)):
    return {**sessao, "permissoes": permissoes.do_perfil(sessao["perfil"])}


@rotas.get("/api/panorama")
def panorama(request: Request, sessao=Depends(exige(permissoes.VER_CATALOGO))):
    with da_organizacao(request, sessao) as con:
        identidades = con.execute(
            "SELECT tipo, estado, count(*) AS total FROM identidades GROUP BY tipo, estado ORDER BY tipo, estado").fetchall()
        numeros = con.execute("""
            SELECT
              (SELECT count(*) FROM pedidos WHERE estado = 'pendente') AS pedidos_pendentes,
              (SELECT count(*) FROM concessoes WHERE revogada_em IS NULL) AS acessos_vigentes,
              (SELECT count(*) FROM concessoes c JOIN direitos d ON d.id = c.direito_id
                WHERE c.revogada_em IS NULL AND d.privilegiado) AS privilegiados_vigentes,
              (SELECT count(*) FROM concessoes WHERE revogada_em IS NULL AND expira_em IS NULL) AS acessos_sem_prazo,
              (SELECT count(*) FROM identidades WHERE tipo = 'agente' AND estado = 'ativa'
                AND expira_em < now() + interval '7 days') AS agentes_vencendo,
              (SELECT count(*) FROM identidades i JOIN identidades d ON d.id = i.dono_id
                WHERE i.estado = 'ativa' AND d.estado <> 'ativa') AS sem_responsavel_ativo,
              (SELECT count(*) FROM saida WHERE concluida_em IS NULL AND criada_em < now() - interval '1 minute') AS entregas_atrasadas,
              (SELECT count(DISTINCT recurso_id) FROM rotacoes x WHERE x.estado = 'falhou'
                 AND NOT EXISTS (SELECT 1 FROM rotacoes y WHERE y.recurso_id = x.recurso_id AND y.pedida_em > x.pedida_em AND y.estado = 'feita'))
                AS senhas_sem_troca,
              (SELECT count(*) FROM contas_descobertas WHERE privilegiada AND situacao = 'nova' AND sumiu_em IS NULL)
                AS privilegiadas_fora_do_cofre,
              (SELECT count(*) FROM retiradas WHERE estado = 'em_uso') AS senhas_retiradas,
              (SELECT count(*) FROM retiradas WHERE estado = 'pendente') AS retiradas_pendentes,
              (SELECT count(*) FROM eventos_de_sessao WHERE gravidade IN ('alta', 'critica') AND criado_em > now() - interval '24 hours')
                AS alertas_de_sessao,
              (SELECT count(*) FROM pedidos_de_elevacao WHERE estado = 'pendente') AS elevacoes_pendentes,
              (SELECT count(*) FROM estacoes WHERE desligada_em IS NULL AND (contato_em IS NULL OR contato_em < now() - interval '90 seconds'))
                AS estacoes_sem_contato,
              (SELECT count(*) FROM eventos_de_elevacao WHERE resultado = 'negado' AND ocorrido_em > now() - interval '24 hours')
                AS sudo_recusado
        """).fetchone()
    return {"identidades": identidades, **numeros}


@rotas.get("/api/auditoria")
def ver_auditoria(request: Request, antes: int | None = None, sessao=Depends(exige(permissoes.VER_AUDITORIA))):
    with da_organizacao(request, sessao) as con:
        linhas = con.execute(f"""
            SELECT posicao, ocorrido_em, ator, acao, alvo_tipo, alvo_id, dados, host(origem) AS origem, encode(hash, 'hex') AS hash
              FROM auditoria WHERE %s::bigint IS NULL OR posicao < %s
             ORDER BY posicao DESC LIMIT {TAMANHO_DA_PAGINA}""", (antes, antes)).fetchall()
    return {"itens": linhas, "antes": linhas[-1]["posicao"] if len(linhas) == TAMANHO_DA_PAGINA else None}


@rotas.get("/api/auditoria/conferir")
def conferir_auditoria(request: Request, sessao=Depends(exige(permissoes.VER_AUDITORIA))):
    with da_organizacao(request, sessao) as con:
        falha = con.execute("SELECT * FROM den_conferir_auditoria(%s)", (sessao["organizacao_id"],)).fetchone()
        total = con.execute("SELECT count(*) AS total FROM auditoria").fetchone()["total"]
    return {"inteira": falha is None, "registros": total, "falha": falha}


# ------------------------------------------------------------------ organizações

class NovaOrganizacao(BaseModel):
    apelido: str = Field(min_length=3, max_length=40)
    nome: str = Field(min_length=2, max_length=120)
    administrador_nome: str = Field(min_length=1, max_length=200)
    administrador_email: str = Field(max_length=254, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


@rotas.get("/api/organizacoes")
def listar_organizacoes(request: Request, sessao=Depends(exige_plataforma)):
    with da_organizacao(request, sessao) as con:
        return con.execute("SELECT id, apelido, nome, celula, estado, criada_em FROM organizacoes ORDER BY nome").fetchall()


@rotas.post("/api/organizacoes", status_code=201)
def criar_organizacao(dados: NovaOrganizacao, request: Request, sessao=Depends(exige_plataforma)):
    """A organização nasce com a primeira pessoa administradora. Ela entra pelo provedor com esse e-mail."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,38}[a-z0-9]", dados.apelido):
        raise HTTPException(status_code=422, detail="Use letras minúsculas, números e hífen no apelido.")
    sujeito, senha = None, None
    if request.app.state.provedor_admin:
        try:
            sujeito, senha = request.app.state.provedor_admin.criar_conta(dados.administrador_email, dados.administrador_nome)
        except Exception:
            logging.getLogger("den_api").exception("falha ao criar a conta no provedor")
            raise HTTPException(status_code=503, detail="O provedor de identidade não respondeu. Tente de novo em instantes.") from None
    with da_organizacao(request, sessao) as con:
        try:
            with con.transaction():
                nova = con.execute("INSERT INTO organizacoes (apelido, nome) VALUES (%s, %s) RETURNING id, celula",
                                   (dados.apelido, dados.nome.strip())).fetchone()
        except psycopg.errors.UniqueViolation:
            raise HTTPException(status_code=409, detail="Já existe uma organização com este apelido.") from None
        auditar(con, request, sessao, "organizacao.criada", "organizacao", nova["id"], {"apelido": dados.apelido, "nome": dados.nome})
        # Os dados da nova só se gravam sob o RLS dela.
        con.execute("SELECT set_config('den.organizacao', %s, true)", (str(nova["id"]),))
        admin = con.execute(
            """INSERT INTO identidades (organizacao_id, tipo, nome, email, externo_id, perfil) VALUES (%s, 'pessoa', %s, %s, %s, 'administrador')
               RETURNING id""", (nova["id"], dados.administrador_nome.strip(), dados.administrador_email, sujeito)).fetchone()
        con.execute(
            """INSERT INTO auditoria (organizacao_id, ator_id, ator, acao, alvo_tipo, alvo_id, dados)
               VALUES (%s, NULL, %s, 'organizacao.criada', 'identidade', %s, %s)""",
            (nova["id"], f"plataforma: {sessao['nome']}", str(admin["id"]), Jsonb({"administrador": str(admin["id"])})))
        con.execute("SELECT set_config('den.organizacao', %s, true)", (str(sessao["organizacao_id"]),))
    return {"id": nova["id"], "celula": nova["celula"], "administrador_id": admin["id"], "senha_temporaria": senha}


# ------------------------------------------------------------------ instalação

@rotas.get("/api/instalacao/copias")
def ver_copias(request: Request, sessao=Depends(exige_plataforma)):
    """As cópias de segurança e os ensaios de restauração da célula (infra/copia.py), para quem administra a instalação."""
    with da_organizacao(request, sessao) as con:
        linhas = con.execute("""SELECT id, tipo, comecou_em, terminou_em, ok, arquivo, tamanho, resumo, detalhes, erro FROM copias
                                 ORDER BY terminou_em DESC LIMIT 60""").fetchall()
        situacao = con.execute(
            """SELECT (SELECT max(terminou_em) FROM copias WHERE tipo = 'copia' AND ok) AS ultima_copia,
                      (SELECT max(terminou_em) FROM copias WHERE tipo = 'ensaio' AND ok) AS ultimo_ensaio,
                      (SELECT ok FROM copias WHERE tipo = 'copia' ORDER BY terminou_em DESC LIMIT 1) AS ultima_deu_certo,
                      coalesce((SELECT max(terminou_em) FROM copias WHERE tipo = 'copia' AND ok) < now() - interval '26 hours', true) AS copia_atrasada,
                      coalesce((SELECT max(terminou_em) FROM copias WHERE tipo = 'ensaio' AND ok) < now() - interval '31 days', true) AS ensaio_atrasado"""
        ).fetchone()
    return {**situacao, "registros": linhas}
