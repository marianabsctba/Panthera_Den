"""Governança: papéis (com os automáticos por área), mudança de área, segregação de funções e revisões de acesso."""

from datetime import timedelta
from typing import Literal
from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from den_api import acessos, permissoes, segregacao
from den_api.nucleo import auditar, da_organizacao, exige

rotas = APIRouter()


# ------------------------------------------------------------------ papéis

class NovoPapel(BaseModel):
    nome: str = Field(min_length=1, max_length=120)
    descricao: str | None = Field(default=None, max_length=500)
    # Com área, o papel vai sozinho para quem é dela, e sai de quem deixa de ser.
    area_automatica: str | None = Field(default=None, min_length=1, max_length=120)


class DireitoNoPapel(BaseModel):
    direito_id: UUID


class Atribuicao(BaseModel):
    identidade_id: UUID


class Remocao(BaseModel):
    motivo: str = Field(min_length=3, max_length=1000)


def _direitos_do_papel(con, papel_id):
    return con.execute("""SELECT d.id, d.nome, d.privilegiado FROM papel_direitos pd JOIN direitos d ON d.id = pd.direito_id
                           WHERE pd.papel_id = %s""", (papel_id,)).fetchall()


def atribuir(con, request, sessao, identidade_id, papel_id, origem):
    """Dá o papel e todos os direitos dele. Direito que a pessoa já tem por outro caminho fica como está."""
    identidade = con.execute("SELECT id, tipo, estado, expira_em FROM identidades WHERE id = %s", (identidade_id,)).fetchone()
    if not identidade or identidade["estado"] != "ativa":
        raise HTTPException(status_code=422, detail="A identidade não está ativa.")
    direitos = _direitos_do_papel(con, papel_id)
    segregacao.barrar(con, identidade_id, [d["id"] for d in direitos])
    try:
        with con.transaction():
            atribuicao = con.execute(
                """INSERT INTO atribuicoes (organizacao_id, identidade_id, papel_id, origem, atribuida_por) VALUES (%s, %s, %s, %s, %s)
                   RETURNING id""", (sessao["organizacao_id"], identidade_id, papel_id, origem, sessao["identidade_id"])).fetchone()["id"]
    except psycopg.errors.UniqueViolation:
        raise HTTPException(status_code=409, detail="A identidade já tem este papel.") from None
    for direito in direitos:
        if not con.execute("SELECT 1 FROM concessoes WHERE identidade_id = %s AND direito_id = %s AND revogada_em IS NULL",
                           (identidade_id, direito["id"])).fetchone():
            acessos.conceder(con, request, sessao, None, identidade, direito, None, atribuicao)
    auditar(con, request, sessao, "papel.atribuido", "atribuicao", atribuicao,
            {"identidade_id": str(identidade_id), "papel_id": str(papel_id), "origem": origem})
    return atribuicao


def remover(con, request, sessao, atribuicao_id, motivo):
    """Tira o papel e só os acessos que vieram dele."""
    linha = con.execute("""UPDATE atribuicoes SET removida_em = now(), removida_por = %s, motivo_da_remocao = %s
                            WHERE id = %s AND removida_em IS NULL RETURNING identidade_id, papel_id""",
                        (sessao["identidade_id"], motivo, atribuicao_id)).fetchone()
    if not linha:
        return 0
    do_papel = con.execute("SELECT id FROM concessoes WHERE atribuicao_id = %s AND revogada_em IS NULL", (atribuicao_id,)).fetchall()
    retiradas = acessos.revogar(con, request, sessao, [c["id"] for c in do_papel], f"papel removido: {motivo}")
    auditar(con, request, sessao, "papel.removido", "atribuicao", atribuicao_id,
            {"identidade_id": str(linha["identidade_id"]), "papel_id": str(linha["papel_id"]), "motivo": motivo, "acessos_retirados": retiradas})
    return retiradas


def recalcular_area(con, request, sessao, identidade_id):
    """Os papéis automáticos acompanham a área: entra no da área nova, sai do da antiga. Os manuais ficam."""
    pessoa = con.execute("SELECT departamento, estado FROM identidades WHERE id = %s", (identidade_id,)).fetchone()
    if not pessoa or pessoa["estado"] != "ativa":
        return
    atuais = con.execute("""SELECT a.id, a.papel_id, p.area_automatica FROM atribuicoes a JOIN papeis p ON p.id = a.papel_id
                             WHERE a.identidade_id = %s AND a.removida_em IS NULL AND a.origem = 'area'""", (identidade_id,)).fetchall()
    for a in atuais:
        if a["area_automatica"] != pessoa["departamento"]:
            remover(con, request, sessao, a["id"], f"mudou de área para {pessoa['departamento'] or 'nenhuma'}")
    if pessoa["departamento"]:
        devidos = con.execute(
            """SELECT p.id FROM papeis p WHERE p.area_automatica = %s
                 AND NOT EXISTS (SELECT 1 FROM atribuicoes a WHERE a.papel_id = p.id AND a.identidade_id = %s AND a.removida_em IS NULL)""",
            (pessoa["departamento"], identidade_id)).fetchall()
        for p in devidos:
            atribuir(con, request, sessao, identidade_id, p["id"], "area")


@rotas.get("/api/papeis")
def listar_papeis(request: Request, sessao=Depends(exige(permissoes.VER_CATALOGO))):
    with da_organizacao(request, sessao) as con:
        papeis = con.execute("""SELECT p.id, p.nome, p.descricao, p.area_automatica, p.criado_em,
                                       (SELECT count(*) FROM atribuicoes a WHERE a.papel_id = p.id AND a.removida_em IS NULL) AS pessoas
                                  FROM papeis p ORDER BY p.nome""").fetchall()
        direitos = con.execute("""SELECT pd.papel_id, d.id, d.nome, r.nome AS recurso FROM papel_direitos pd
                                    JOIN direitos d ON d.id = pd.direito_id JOIN recursos r ON r.id = d.recurso_id ORDER BY r.nome, d.nome""").fetchall()
        quem = con.execute("""SELECT a.id, a.papel_id, a.origem, a.inicio, i.id AS identidade_id, i.nome FROM atribuicoes a
                                JOIN identidades i ON i.id = a.identidade_id WHERE a.removida_em IS NULL ORDER BY i.nome""").fetchall()
    return [{**p, "direitos": [d for d in direitos if d["papel_id"] == p["id"]], "atribuicoes": [a for a in quem if a["papel_id"] == p["id"]]}
            for p in papeis]


@rotas.post("/api/papeis", status_code=201)
def criar_papel(dados: NovoPapel, request: Request, sessao=Depends(exige(permissoes.GERIR_GOVERNANCA))):
    with da_organizacao(request, sessao) as con:
        try:
            with con.transaction():
                linha = con.execute("INSERT INTO papeis (organizacao_id, nome, descricao, area_automatica) VALUES (%s, %s, %s, %s) RETURNING id",
                                    (sessao["organizacao_id"], dados.nome.strip(), dados.descricao, dados.area_automatica)).fetchone()
        except psycopg.errors.UniqueViolation:
            raise HTTPException(status_code=409, detail="Já existe um papel com este nome.") from None
        auditar(con, request, sessao, "papel.criado", "papel", linha["id"], dados.model_dump())
    return linha


@rotas.post("/api/papeis/{papel_id}/direitos", status_code=201)
def incluir_direito(papel_id: UUID, dados: DireitoNoPapel, request: Request, sessao=Depends(exige(permissoes.GERIR_GOVERNANCA))):
    """Quem já tem o papel ganha o direito novo na hora. Privilegiado e com prazo não entram em papel: esses só por pedido."""
    with da_organizacao(request, sessao) as con:
        if not con.execute("SELECT 1 FROM papeis WHERE id = %s FOR UPDATE", (papel_id,)).fetchone():
            raise HTTPException(status_code=404)
        direito = con.execute("SELECT id, nome, privilegiado, duracao_maxima FROM direitos WHERE id = %s", (dados.direito_id,)).fetchone()
        if not direito:
            raise HTTPException(status_code=404, detail="Direito não encontrado.")
        if direito["privilegiado"] or direito["duracao_maxima"]:
            raise HTTPException(status_code=422, detail="Acesso privilegiado ou com prazo não entra em papel: ele é pedido e aprovado a cada vez.")
        try:
            with con.transaction():
                con.execute("INSERT INTO papel_direitos (organizacao_id, papel_id, direito_id) VALUES (%s, %s, %s)",
                            (sessao["organizacao_id"], papel_id, direito["id"]))
        except psycopg.errors.UniqueViolation:
            raise HTTPException(status_code=409, detail="O papel já tem este direito.") from None
        donos = con.execute("""SELECT a.id, a.identidade_id, i.expira_em FROM atribuicoes a JOIN identidades i ON i.id = a.identidade_id
                                WHERE a.papel_id = %s AND a.removida_em IS NULL""", (papel_id,)).fetchall()
        for a in donos:
            segregacao.barrar(con, a["identidade_id"], [direito["id"]])
            if not con.execute("SELECT 1 FROM concessoes WHERE identidade_id = %s AND direito_id = %s AND revogada_em IS NULL",
                               (a["identidade_id"], direito["id"])).fetchone():
                acessos.conceder(con, request, sessao, None, {"id": a["identidade_id"], "expira_em": a["expira_em"]}, direito, None, a["id"])
        auditar(con, request, sessao, "papel.direito_incluido", "papel", papel_id, {"direito_id": str(direito["id"]), "pessoas": len(donos)})
    return {"pessoas": len(donos)}


@rotas.delete("/api/papeis/{papel_id}/direitos/{direito_id}")
def tirar_direito(papel_id: UUID, direito_id: UUID, request: Request, sessao=Depends(exige(permissoes.GERIR_GOVERNANCA))):
    with da_organizacao(request, sessao) as con:
        if not con.execute("DELETE FROM papel_direitos WHERE papel_id = %s AND direito_id = %s RETURNING 1", (papel_id, direito_id)).fetchone():
            raise HTTPException(status_code=404)
        do_papel = con.execute("""SELECT c.id FROM concessoes c JOIN atribuicoes a ON a.id = c.atribuicao_id
                                   WHERE a.papel_id = %s AND c.direito_id = %s AND c.revogada_em IS NULL""", (papel_id, direito_id)).fetchall()
        retiradas = acessos.revogar(con, request, sessao, [c["id"] for c in do_papel], "direito saiu do papel")
        auditar(con, request, sessao, "papel.direito_retirado", "papel", papel_id, {"direito_id": str(direito_id), "acessos_retirados": retiradas})
    return {"acessos_retirados": retiradas}


@rotas.post("/api/papeis/{papel_id}/atribuir", status_code=201)
def atribuir_papel(papel_id: UUID, dados: Atribuicao, request: Request, sessao=Depends(exige(permissoes.GERIR_GOVERNANCA))):
    with da_organizacao(request, sessao) as con:
        if not con.execute("SELECT 1 FROM papeis WHERE id = %s", (papel_id,)).fetchone():
            raise HTTPException(status_code=404)
        return {"id": atribuir(con, request, sessao, dados.identidade_id, papel_id, "manual")}


@rotas.post("/api/atribuicoes/{atribuicao_id}/remover")
def remover_atribuicao(atribuicao_id: UUID, dados: Remocao, request: Request, sessao=Depends(exige(permissoes.GERIR_GOVERNANCA))):
    with da_organizacao(request, sessao) as con:
        origem = con.execute("SELECT origem FROM atribuicoes WHERE id = %s AND removida_em IS NULL", (atribuicao_id,)).fetchone()
        if not origem:
            raise HTTPException(status_code=404)
        if origem["origem"] == "area":
            raise HTTPException(status_code=422, detail="Este papel vem da área da pessoa: ele sai quando ela mudar de área.")
        return {"acessos_retirados": remover(con, request, sessao, atribuicao_id, dados.motivo)}


# ------------------------------------------------------------------ mudança de área

class Mudanca(BaseModel):
    departamento: str | None = Field(default=None, min_length=1, max_length=120)
    cargo: str | None = Field(default=None, min_length=1, max_length=120)
    gestor_id: UUID | None = None


@rotas.post("/api/identidades/{identidade_id}/mover")
def mover(identidade_id: UUID, dados: Mudanca, request: Request, sessao=Depends(exige(permissoes.GERIR_IDENTIDADES))):
    """Mudança de área: os papéis automáticos da área antiga saem e os da nova entram, numa transação só."""
    with da_organizacao(request, sessao) as con:
        antes = con.execute("SELECT tipo, estado, departamento, cargo, gestor_id FROM identidades WHERE id = %s FOR UPDATE", (identidade_id,)).fetchone()
        if not antes:
            raise HTTPException(status_code=404)
        if antes["tipo"] != "pessoa" or antes["estado"] != "ativa":
            raise HTTPException(status_code=422, detail="Só pessoa ativa muda de área.")
        if dados.gestor_id:
            gestor = con.execute("SELECT tipo, estado FROM identidades WHERE id = %s", (dados.gestor_id,)).fetchone()
            if not gestor or gestor["tipo"] != "pessoa" or gestor["estado"] != "ativa" or dados.gestor_id == identidade_id:
                raise HTTPException(status_code=422, detail="O gestor precisa ser outra pessoa ativa desta organização.")
        con.execute("UPDATE identidades SET departamento = %s, cargo = %s, gestor_id = %s, atualizada_em = now() WHERE id = %s",
                    (dados.departamento, dados.cargo, dados.gestor_id, identidade_id))
        recalcular_area(con, request, sessao, identidade_id)
        auditar(con, request, sessao, "identidade.movida", "identidade", identidade_id, {
            "de": {"departamento": antes["departamento"], "cargo": antes["cargo"], "gestor_id": str(antes["gestor_id"]) if antes["gestor_id"] else None},
            "para": {"departamento": dados.departamento, "cargo": dados.cargo, "gestor_id": str(dados.gestor_id) if dados.gestor_id else None},
        })
        papeis = con.execute("""SELECT p.nome, a.origem FROM atribuicoes a JOIN papeis p ON p.id = a.papel_id
                                 WHERE a.identidade_id = %s AND a.removida_em IS NULL ORDER BY p.nome""", (identidade_id,)).fetchall()
    return {"papeis": papeis}


# ------------------------------------------------------------------ segregação de funções

class NovaRegra(BaseModel):
    nome: str = Field(min_length=1, max_length=200)
    direito_a: UUID
    direito_b: UUID


@rotas.get("/api/segregacao")
def listar_regras(request: Request, sessao=Depends(exige(permissoes.VER_CATALOGO))):
    with da_organizacao(request, sessao) as con:
        return con.execute("""SELECT g.id, g.nome, g.criada_em, da.nome AS direito_a, ra.nome AS recurso_a, db.nome AS direito_b, rb.nome AS recurso_b
                                FROM regras_de_segregacao g
                                JOIN direitos da ON da.id = g.direito_a JOIN recursos ra ON ra.id = da.recurso_id
                                JOIN direitos db ON db.id = g.direito_b JOIN recursos rb ON rb.id = db.recurso_id
                               ORDER BY g.nome""").fetchall()


@rotas.post("/api/segregacao", status_code=201)
def criar_regra(dados: NovaRegra, request: Request, sessao=Depends(exige(permissoes.GERIR_GOVERNANCA))):
    if dados.direito_a == dados.direito_b:
        raise HTTPException(status_code=422, detail="Escolha dois direitos diferentes.")
    a, b = sorted([dados.direito_a, dados.direito_b], key=str)
    with da_organizacao(request, sessao) as con:
        if con.execute("SELECT count(*) AS n FROM direitos WHERE id = ANY(%s)", ([a, b],)).fetchone()["n"] != 2:
            raise HTTPException(status_code=404, detail="Direito não encontrado.")
        try:
            with con.transaction():
                linha = con.execute("INSERT INTO regras_de_segregacao (organizacao_id, nome, direito_a, direito_b) VALUES (%s, %s, %s, %s) RETURNING id",
                                    (sessao["organizacao_id"], dados.nome.strip(), a, b)).fetchone()
        except psycopg.errors.UniqueViolation:
            raise HTTPException(status_code=409, detail="Já existe uma regra para estes dois direitos.") from None
        auditar(con, request, sessao, "segregacao.criada", "regra", linha["id"], {"nome": dados.nome, "direito_a": str(a), "direito_b": str(b)})
    return linha


@rotas.delete("/api/segregacao/{regra_id}")
def apagar_regra(regra_id: UUID, request: Request, sessao=Depends(exige(permissoes.GERIR_GOVERNANCA))):
    with da_organizacao(request, sessao) as con:
        linha = con.execute("DELETE FROM regras_de_segregacao WHERE id = %s RETURNING nome", (regra_id,)).fetchone()
        if not linha:
            raise HTTPException(status_code=404)
        auditar(con, request, sessao, "segregacao.apagada", "regra", regra_id, {"nome": linha["nome"]})
    return {"apagada": True}


@rotas.get("/api/segregacao/violacoes")
def violacoes(request: Request, sessao=Depends(exige(permissoes.VER_CATALOGO))):
    """Quem já está em conflito: acessos que vieram antes da regra, ou por fora do Den."""
    with da_organizacao(request, sessao) as con:
        return con.execute("""SELECT g.nome AS regra, i.id AS identidade_id, i.nome AS identidade, da.nome AS direito_a, db.nome AS direito_b
                                FROM regras_de_segregacao g
                                JOIN concessoes ca ON ca.direito_id = g.direito_a AND ca.revogada_em IS NULL
                                JOIN concessoes cb ON cb.direito_id = g.direito_b AND cb.revogada_em IS NULL AND cb.identidade_id = ca.identidade_id
                                JOIN identidades i ON i.id = ca.identidade_id
                                JOIN direitos da ON da.id = g.direito_a JOIN direitos db ON db.id = g.direito_b
                               ORDER BY g.nome, i.nome""").fetchall()


# ------------------------------------------------------------------ revisões de acesso

class NovaCampanha(BaseModel):
    nome: str = Field(min_length=1, max_length=200)
    escopo: Literal["todos", "privilegiados", "recurso"] = "todos"
    recurso_id: UUID | None = None
    dias: int = Field(default=14, ge=1, le=90)
    sem_resposta: Literal["revogar", "manter"] = "revogar"


class Veredito(BaseModel):
    decisao: Literal["manter", "revogar"]
    comentario: str = Field(default="", max_length=1000)


@rotas.post("/api/campanhas", status_code=201)
def criar_campanha(dados: NovaCampanha, request: Request, sessao=Depends(exige(permissoes.GERIR_GOVERNANCA))):
    """Um item por acesso vigente no escopo. Revisa o gestor da pessoa ou quem responde pela máquina ou pelo agente;
    sem um, quem abriu a campanha. Ninguém revisa o próprio acesso: nesse caso o item fica sem revisor, à vista."""
    if (dados.escopo == "recurso") != (dados.recurso_id is not None):
        raise HTTPException(status_code=422, detail="Escolha o recurso quando o escopo for um recurso.")
    with da_organizacao(request, sessao) as con:
        campanha = con.execute(
            """INSERT INTO campanhas (organizacao_id, nome, escopo, recurso_id, responsavel_id, prazo, sem_resposta)
               VALUES (%s, %s, %s, %s, %s, now() + %s, %s) RETURNING id, prazo""",
            (sessao["organizacao_id"], dados.nome.strip(), dados.escopo, dados.recurso_id, sessao["identidade_id"],
             timedelta(days=dados.dias), dados.sem_resposta)).fetchone()
        filtro = {"todos": "", "privilegiados": "AND d.privilegiado", "recurso": "AND d.recurso_id = %(recurso)s"}[dados.escopo]
        itens = con.execute(f"""
            INSERT INTO revisoes (organizacao_id, campanha_id, concessao_id, identidade_id, direito_id, revisor_id)
            SELECT c.organizacao_id, %(campanha)s, c.id, c.identidade_id, c.direito_id,
                   CASE WHEN coalesce(i.gestor_id, i.dono_id, %(eu)s) <> c.identidade_id THEN coalesce(i.gestor_id, i.dono_id, %(eu)s) END
              FROM concessoes c JOIN direitos d ON d.id = c.direito_id JOIN identidades i ON i.id = c.identidade_id
             WHERE c.revogada_em IS NULL AND i.estado = 'ativa' {filtro}
            RETURNING id, revisor_id""", {"campanha": campanha["id"], "eu": sessao["identidade_id"], "recurso": dados.recurso_id}).fetchall()
        auditar(con, request, sessao, "campanha.aberta", "campanha", campanha["id"], {
            "nome": dados.nome, "escopo": dados.escopo, "itens": len(itens), "sem_revisor": sum(1 for i in itens if not i["revisor_id"]),
            "prazo": campanha["prazo"].isoformat(), "sem_resposta": dados.sem_resposta})
    return {"id": campanha["id"], "itens": len(itens)}


@rotas.get("/api/campanhas")
def listar_campanhas(request: Request, sessao=Depends(exige(permissoes.VER_GOVERNANCA))):
    with da_organizacao(request, sessao) as con:
        return con.execute("""SELECT c.id, c.nome, c.escopo, c.prazo, c.sem_resposta, c.estado, c.criada_em, c.encerrada_em, i.nome AS responsavel,
                                     count(r.id) AS itens, count(r.decisao) AS decididos, count(*) FILTER (WHERE r.decisao = 'revogar') AS revogados,
                                     count(r.id) FILTER (WHERE r.revisor_id IS NULL) AS sem_revisor
                                FROM campanhas c JOIN identidades i ON i.id = c.responsavel_id LEFT JOIN revisoes r ON r.campanha_id = c.id
                               GROUP BY c.id, i.nome ORDER BY c.criada_em DESC""").fetchall()


@rotas.get("/api/campanhas/{campanha_id}")
def itens_da_campanha(campanha_id: UUID, request: Request, sessao=Depends(exige(permissoes.VER_GOVERNANCA))):
    with da_organizacao(request, sessao) as con:
        if not con.execute("SELECT 1 FROM campanhas WHERE id = %s", (campanha_id,)).fetchone():
            raise HTTPException(status_code=404)
        return con.execute("""SELECT r.id, r.decisao, r.decidida_em, r.decidida_por, r.comentario, i.nome AS identidade, i.tipo AS tipo_da_identidade,
                                     d.nome AS direito, d.privilegiado, rc.nome AS recurso, rv.nome AS revisor
                                FROM revisoes r JOIN identidades i ON i.id = r.identidade_id JOIN direitos d ON d.id = r.direito_id
                                JOIN recursos rc ON rc.id = d.recurso_id LEFT JOIN identidades rv ON rv.id = r.revisor_id
                               WHERE r.campanha_id = %s ORDER BY (r.decisao IS NULL) DESC, i.nome""", (campanha_id,)).fetchall()


@rotas.get("/api/revisoes/minhas")
def minhas_revisoes(request: Request, sessao=Depends(exige(permissoes.VER_CATALOGO))):
    with da_organizacao(request, sessao) as con:
        return con.execute("""SELECT r.id, c.nome AS campanha, c.prazo, i.nome AS identidade, i.tipo AS tipo_da_identidade, i.cargo, i.departamento,
                                     d.nome AS direito, d.privilegiado, rc.nome AS recurso, cs.inicio, cs.expira_em,
                                     (cs.atribuicao_id IS NOT NULL) AS veio_de_papel
                                FROM revisoes r JOIN campanhas c ON c.id = r.campanha_id JOIN identidades i ON i.id = r.identidade_id
                                JOIN direitos d ON d.id = r.direito_id JOIN recursos rc ON rc.id = d.recurso_id JOIN concessoes cs ON cs.id = r.concessao_id
                               WHERE r.revisor_id = %s AND r.decisao IS NULL AND c.estado = 'aberta'
                               ORDER BY c.prazo, i.nome""", (sessao["identidade_id"],)).fetchall()


@rotas.post("/api/revisoes/{revisao_id}/decidir")
def decidir_revisao(revisao_id: UUID, dados: Veredito, request: Request, sessao=Depends(exige(permissoes.VER_CATALOGO))):
    if dados.decisao == "revogar" and len(dados.comentario.strip()) < 3:
        raise HTTPException(status_code=422, detail="Diga por que o acesso deve sair.")
    with da_organizacao(request, sessao) as con:
        item = con.execute("""SELECT r.*, c.estado, c.nome AS campanha FROM revisoes r JOIN campanhas c ON c.id = r.campanha_id
                               WHERE r.id = %s FOR UPDATE OF r""", (revisao_id,)).fetchone()
        if not item:
            raise HTTPException(status_code=404)
        # Quem revisa é quem foi designado. Item sem revisor fica com quem governa a organização.
        designado = item["revisor_id"] == sessao["identidade_id"]
        sem_revisor = item["revisor_id"] is None and permissoes.pode(sessao["perfil"], permissoes.GERIR_GOVERNANCA)
        if not (designado or sem_revisor) or item["identidade_id"] == sessao["identidade_id"]:
            raise HTTPException(status_code=403, detail="Esta revisão não é sua.")
        if item["estado"] != "aberta" or item["decisao"]:
            raise HTTPException(status_code=409, detail="Esta revisão já foi decidida ou a campanha terminou.")
        con.execute("UPDATE revisoes SET decisao = %s, decidida_em = now(), decidida_por = %s, comentario = %s WHERE id = %s",
                    (dados.decisao, sessao["nome"], dados.comentario.strip() or None, revisao_id))
        retiradas = 0
        if dados.decisao == "revogar":
            retiradas = acessos.revogar(con, request, sessao, [item["concessao_id"]], f"revisão {item['campanha']}: {dados.comentario.strip()}")
        auditar(con, request, sessao, f"revisao.{dados.decisao}", "revisao", revisao_id,
                {"campanha_id": str(item["campanha_id"]), "concessao_id": str(item["concessao_id"]), "comentario": dados.comentario.strip() or None})
    return {"decisao": dados.decisao, "acessos_retirados": retiradas}


@rotas.post("/api/campanhas/{campanha_id}/encerrar")
def encerrar_campanha(campanha_id: UUID, request: Request, sessao=Depends(exige(permissoes.GERIR_GOVERNANCA))):
    """Encerra antes do prazo, aplicando a regra de quem não respondeu, como o prazo faria."""
    with da_organizacao(request, sessao) as con:
        campanha = con.execute("SELECT nome, estado, sem_resposta FROM campanhas WHERE id = %s FOR UPDATE", (campanha_id,)).fetchone()
        if not campanha:
            raise HTTPException(status_code=404)
        if campanha["estado"] != "aberta":
            raise HTTPException(status_code=409, detail="Esta campanha já terminou.")
        pendentes = con.execute("""UPDATE revisoes SET decisao = %s, decidida_em = now(), decidida_por = 'Den: sem resposta'
                                    WHERE campanha_id = %s AND decisao IS NULL RETURNING concessao_id""",
                                (campanha["sem_resposta"], campanha_id)).fetchall()
        retiradas = 0
        if campanha["sem_resposta"] == "revogar":
            retiradas = acessos.revogar(con, request, sessao, [p["concessao_id"] for p in pendentes], f"revisão {campanha['nome']}: sem resposta")
        con.execute("UPDATE campanhas SET estado = 'encerrada', encerrada_em = now() WHERE id = %s", (campanha_id,))
        auditar(con, request, sessao, "campanha.encerrada", "campanha", campanha_id,
                {"sem_resposta": len(pendentes), "regra": campanha["sem_resposta"], "acessos_retirados": retiradas})
    return {"sem_resposta": len(pendentes), "acessos_retirados": retiradas}
