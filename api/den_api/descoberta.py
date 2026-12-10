"""Contas descobertas: o que o descobridor achou nos servidores, bancos e clusters, e a decisão sobre cada conta.

Conta privilegiada que ninguém gerencia é risco: alguém tem uma senha que o Den não troca nem grava. A saída é
trazer para o cofre (vira um recurso do catálogo com aquela conta) ou ignorar com um motivo, que fica na auditoria.
"""

from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from den_api import permissoes
from den_api.nucleo import auditar, da_organizacao, exige

rotas = APIRouter()

TIPO_DO_PROTOCOLO = {"ssh": "servidor", "rdp": "servidor", "postgres": "banco", "mysql": "banco", "kubernetes": "cluster", "ad": "diretorio", "aws": "nuvem", "sqlserver": "banco", "oracle": "banco", "ios": "rede"}


class Ignorar(BaseModel):
    motivo: str = Field(min_length=3, max_length=1000)


class Gerenciar(BaseModel):
    nome: str = Field(min_length=1, max_length=200)


@rotas.get("/api/descobertas")
def listar(request: Request, sessao=Depends(exige(permissoes.VER_AUDITORIA))):
    with da_organizacao(request, sessao) as con:
        contas = con.execute(
            """SELECT c.id, c.destino, c.nome, c.login, c.tipo, c.privilegiada, c.motivos, c.detalhes, c.situacao, c.motivo_da_decisao,
                      c.decidida_por, c.decidida_em, c.primeira_vez, c.ultima_vez, c.sumiu_em, r.nome AS recurso, r.alvo_protocolo AS protocolo,
                      g.nome AS recurso_gerenciado
                 FROM contas_descobertas c JOIN recursos r ON r.id = c.recurso_id LEFT JOIN recursos g ON g.id = c.recurso_gerenciado_id
                ORDER BY c.sumiu_em IS NOT NULL, c.privilegiada DESC, c.situacao = 'nova' DESC, c.destino, c.nome LIMIT 2000""").fetchall()
        varreduras = con.execute(
            """SELECT r.id AS recurso_id, r.nome, r.alvo_protocolo AS protocolo, v.estado, v.pedida_em, v.feita_em, v.encontradas, v.erro
                 FROM recursos r
                 LEFT JOIN LATERAL (SELECT estado, pedida_em, feita_em, encontradas, erro FROM varreduras x WHERE x.recurso_id = r.id
                                     ORDER BY x.pedida_em DESC LIMIT 1) v ON true
                WHERE (r.alvo_protocolo IN ('ssh', 'postgres', 'mysql', 'kubernetes', 'ad', 'aws', 'sqlserver', 'oracle', 'ios') OR r.alvo_porta_winrm IS NOT NULL) AND r.alvo_autenticacao = 'senha'
                ORDER BY r.nome""").fetchall()
    return {"contas": contas, "varreduras": varreduras}


@rotas.post("/api/recursos/{recurso_id}/descobrir", status_code=202)
def descobrir(recurso_id: UUID, request: Request, sessao=Depends(exige(permissoes.GERIR_CATALOGO))):
    """Põe o recurso na fila do descobridor, que o varre em segundos."""
    with da_organizacao(request, sessao) as con:
        recurso = con.execute("SELECT alvo_protocolo, alvo_autenticacao, alvo_porta_winrm, credencial_gravada_em FROM recursos WHERE id = %s",
                              (recurso_id,)).fetchone()
        if not recurso:
            raise HTTPException(status_code=404)
        descobre = recurso["alvo_protocolo"] in ("ssh", "postgres", "mysql", "kubernetes", "ad", "aws", "sqlserver", "oracle", "ios") or recurso["alvo_porta_winrm"]
        if not descobre or recurso["alvo_autenticacao"] != "senha":
            raise HTTPException(status_code=422, detail="O Den descobre contas em servidor Linux, Windows com WinRM, banco, cluster, domínio do AD e conta da AWS "
                                                        "com a credencial no cofre.")
        if not recurso["credencial_gravada_em"]:
            raise HTTPException(status_code=422, detail="Grave a credencial no cofre antes: o Den entra com ela para listar as contas.")
        try:
            with con.transaction():
                linha = con.execute("""INSERT INTO varreduras (organizacao_id, recurso_id, motivo, pedida_por) VALUES (%s, %s, 'manual', %s)
                                       RETURNING id""", (sessao["organizacao_id"], recurso_id, sessao["nome"])).fetchone()
        except psycopg.errors.UniqueViolation:
            raise HTTPException(status_code=409, detail="Este recurso já está na fila da descoberta.") from None
        auditar(con, request, sessao, "descoberta.pedida", "recurso", recurso_id)
    return {"id": linha["id"]}


def _conta(con, conta_id):
    conta = con.execute("SELECT * FROM contas_descobertas WHERE id = %s FOR UPDATE", (conta_id,)).fetchone()
    if not conta:
        raise HTTPException(status_code=404)
    return conta


@rotas.post("/api/descobertas/{conta_id}/ignorar")
def ignorar(conta_id: UUID, dados: Ignorar, request: Request, sessao=Depends(exige(permissoes.GERIR_CATALOGO))):
    """Fica fora do cofre de propósito, com o motivo e quem decidiu. A próxima varredura respeita a decisão."""
    with da_organizacao(request, sessao) as con:
        conta = _conta(con, conta_id)
        if conta["situacao"] == "gerenciada":
            raise HTTPException(status_code=409, detail="Esta conta já está no cofre.")
        con.execute("""UPDATE contas_descobertas SET situacao = 'ignorada', motivo_da_decisao = %s, decidida_por = %s, decidida_em = now()
                        WHERE id = %s""", (dados.motivo, sessao["nome"], conta_id))
        auditar(con, request, sessao, "conta.ignorada", "conta_descoberta", conta_id,
                {"conta": conta["nome"], "destino": conta["destino"], "privilegiada": conta["privilegiada"], "motivo": dados.motivo})
    return {"situacao": "ignorada"}


@rotas.post("/api/descobertas/{conta_id}/reabrir")
def reabrir(conta_id: UUID, request: Request, sessao=Depends(exige(permissoes.GERIR_CATALOGO))):
    with da_organizacao(request, sessao) as con:
        conta = _conta(con, conta_id)
        if conta["situacao"] != "ignorada":
            raise HTTPException(status_code=409, detail="Só conta ignorada volta para a fila.")
        con.execute("""UPDATE contas_descobertas SET situacao = 'nova', motivo_da_decisao = NULL, decidida_por = %s, decidida_em = now()
                        WHERE id = %s""", (sessao["nome"], conta_id))
        auditar(con, request, sessao, "conta.reaberta", "conta_descoberta", conta_id, {"conta": conta["nome"], "destino": conta["destino"]})
    return {"situacao": "nova"}


@rotas.post("/api/descobertas/{conta_id}/gerenciar", status_code=201)
def gerenciar(conta_id: UUID, dados: Gerenciar, request: Request, sessao=Depends(exige(permissoes.GERIR_CATALOGO))):
    """Traz a conta para o cofre: vira um recurso do catálogo, no mesmo destino, entrando com ela.

    Falta só gravar a senha (ou o token) dela, e daí em diante o Den a troca e ninguém mais precisa conhecê-la.
    """
    with da_organizacao(request, sessao) as con:
        conta = _conta(con, conta_id)
        if conta["situacao"] == "gerenciada":
            raise HTTPException(status_code=409, detail="Esta conta já está no cofre.")
        if conta["tipo"] in ("grupo", "papel"):
            raise HTTPException(status_code=422, detail="Grupo e papel sem login não têm senha para guardar: revise quem está neles.")
        origem = con.execute("""SELECT tipo, alvo_host, alvo_porta, alvo_protocolo, alvo_banco, alvo_conferir_certificado, alvo_porta_winrm, rotaciona,
                                       alvo_nuvem_conta
                                  FROM recursos WHERE id = %s""", (conta["recurso_id"],)).fetchone()
        rotaciona = origem["rotaciona"]
        try:
            with con.transaction():
                recurso = con.execute(
                    """INSERT INTO recursos (organizacao_id, tipo, nome, alvo_host, alvo_porta, alvo_usuario, alvo_autenticacao, alvo_protocolo,
                                             alvo_banco, alvo_conferir_certificado, rotacao_dias, rotacionar_apos_uso, alvo_porta_winrm,
                                             alvo_nuvem_conta)
                       VALUES (%s, %s, %s, %s, %s, %s, 'senha', %s, %s, %s, %s, %s, %s, %s) RETURNING id""",
                    (sessao["organizacao_id"], TIPO_DO_PROTOCOLO[origem["alvo_protocolo"]], dados.nome.strip(), origem["alvo_host"],
                     origem["alvo_porta"], conta["login"], origem["alvo_protocolo"], origem["alvo_banco"], origem["alvo_conferir_certificado"],
                     30 if rotaciona else None, rotaciona, origem["alvo_porta_winrm"], origem["alvo_nuvem_conta"])).fetchone()
        except psycopg.errors.UniqueViolation:
            raise HTTPException(status_code=409, detail="Já existe um recurso com este nome.") from None
        except psycopg.errors.CheckViolation:
            raise HTTPException(status_code=422, detail="Este nome de conta não serve como usuário de entrada.") from None
        con.execute("""UPDATE contas_descobertas SET situacao = 'gerenciada', recurso_gerenciado_id = %s, decidida_por = %s, decidida_em = now(),
                              motivo_da_decisao = NULL WHERE id = %s""", (recurso["id"], sessao["nome"], conta_id))
        auditar(con, request, sessao, "conta.gerenciada", "conta_descoberta", conta_id,
                {"conta": conta["nome"], "destino": conta["destino"], "recurso_id": str(recurso["id"]), "recurso": dados.nome})
    return {"recurso_id": recurso["id"]}
