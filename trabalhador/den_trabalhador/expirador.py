"""Vence as concessões com prazo, as retiradas de senha e as revisões de acesso que passaram do prazo.

    DEN_ENV=/opt/panthera-den/.env python -m den_trabalhador.expirador

O motor já recusa o acesso vencido sozinho, pela condição gravada com a concessão. Este serviço deixa
o Den contando a mesma história e limpa o motor. Também roda em várias cópias sem atrapalhar.
"""

import logging
import os
import signal
import time

from psycopg.types.json import Jsonb

from den_trabalhador import comum

LOTE = 500
INTERVALO = 5
MINUTOS_DO_PEDIDO_DE_ELEVACAO = 60
log = logging.getLogger("den_expirador")
parar = False


def _avisar_retirada(con, c, ator, acao, extra):
    """Depois de marcar a concessão como retirada: avisa o motor, o bastion (se for servidor) e registra na auditoria."""
    dados = {"concessao_id": str(c["id"]), "identidade_id": str(c["identidade_id"]), "direito_id": str(c["direito_id"])}
    con.execute("INSERT INTO saida (organizacao_id, tipo, chave, dados) VALUES (%s, 'autorizacao.retirar', %s, %s)",
                (c["organizacao_id"], f"{c['identidade_id']}:{c['direito_id']}", Jsonb(dados)))
    # O bastion já corta sozinho no vencimento; a retirada derruba a sessão que ainda estiver aberta.
    alvo = con.execute(
        """SELECT i.email, r.id AS recurso_id, d.id AS direito_id, r.alvo_protocolo, r.alvo_host, r.alvo_porta, r.alvo_nuvem_papel,
                  r.alvo_conferir_certificado
             FROM identidades i, direitos d JOIN recursos r ON r.id = d.recurso_id
            WHERE i.id = %s AND d.id = %s AND r.alvo_host IS NOT NULL AND i.email IS NOT NULL AND r.alvo_protocolo NOT IN ('ad', 'sqlserver', 'oracle')""",
        (c["identidade_id"], c["direito_id"])).fetchone()
    if alvo and alvo["alvo_protocolo"] == "aws":
        # Conta da AWS: as sessões temporárias que a pessoa recebeu do papel deixam de valer.
        if alvo["alvo_nuvem_papel"]:
            con.execute("INSERT INTO saida (organizacao_id, tipo, chave, dados) VALUES (%s, 'nuvem.retirar', %s, %s)",
                        (c["organizacao_id"], f"nuvem:{c['identidade_id']}:{c['direito_id']}",
                         Jsonb({**dados, "email": alvo["email"],
                                "recurso": {"id": str(alvo["recurso_id"]), "host": alvo["alvo_host"], "porta": alvo["alvo_porta"],
                                            "papel": alvo["alvo_nuvem_papel"], "conferir_certificado": alvo["alvo_conferir_certificado"]}})))
    elif alvo:
        con.execute("INSERT INTO saida (organizacao_id, tipo, chave, dados) VALUES (%s, 'bastion.retirar', %s, %s)",
                    (c["organizacao_id"], f"bastion:{c['identidade_id']}:{c['direito_id']}",
                     Jsonb({**dados, "email": alvo["email"], "recurso": {"id": str(alvo["recurso_id"])}, "direito": {"id": str(alvo["direito_id"])}})))
    con.execute("""INSERT INTO auditoria (organizacao_id, ator, acao, alvo_tipo, alvo_id, dados)
                   VALUES (%s, %s, %s, 'concessao', %s, %s)""", (c["organizacao_id"], ator, acao, str(c["id"]), Jsonb({**dados, **extra})))


def vencer_concessoes(con):
    vencidas = con.execute(f"""
        WITH alvo AS (
          SELECT id FROM concessoes WHERE revogada_em IS NULL AND expira_em <= now()
           ORDER BY expira_em LIMIT {LOTE} FOR UPDATE SKIP LOCKED)
        UPDATE concessoes c SET revogada_em = now(), motivo_da_revogacao = 'venceu o prazo'
          FROM alvo WHERE c.id = alvo.id
        RETURNING c.id, c.organizacao_id, c.identidade_id, c.direito_id, c.expira_em""").fetchall()
    for c in vencidas:
        _avisar_retirada(con, c, "Den: prazo", "acesso.vencido", {"expira_em": c["expira_em"].isoformat()})
    return len(vencidas)


def encerrar_campanhas(con):
    """Campanha de revisão que passou do prazo: quem não respondeu segue a regra dela (revogar ou manter)."""
    campanhas = con.execute("""SELECT id, organizacao_id, nome, sem_resposta FROM campanhas WHERE estado = 'aberta' AND prazo <= now()
                                ORDER BY prazo LIMIT 20 FOR UPDATE SKIP LOCKED""").fetchall()
    for campanha in campanhas:
        pendentes = con.execute("""UPDATE revisoes SET decisao = %s, decidida_em = now(), decidida_por = 'Den: prazo'
                                    WHERE campanha_id = %s AND decisao IS NULL RETURNING concessao_id""",
                                (campanha["sem_resposta"], campanha["id"])).fetchall()
        retiradas = []
        if campanha["sem_resposta"] == "revogar" and pendentes:
            retiradas = con.execute(
                """UPDATE concessoes SET revogada_em = now(), motivo_da_revogacao = %s
                    WHERE id = ANY(%s) AND revogada_em IS NULL RETURNING id, organizacao_id, identidade_id, direito_id""",
                (f"revisão {campanha['nome']}: sem resposta no prazo", [p["concessao_id"] for p in pendentes])).fetchall()
            for c in retiradas:
                _avisar_retirada(con, c, "Den: prazo da revisão", "acesso.revogado", {"campanha_id": str(campanha["id"]), "motivo": "sem resposta"})
        con.execute("UPDATE campanhas SET estado = 'encerrada', encerrada_em = now() WHERE id = %s", (campanha["id"],))
        con.execute("""INSERT INTO auditoria (organizacao_id, ator, acao, alvo_tipo, alvo_id, dados)
                       VALUES (%s, 'Den: prazo da revisão', 'campanha.encerrada', 'campanha', %s, %s)""",
                    (campanha["organizacao_id"], str(campanha["id"]),
                     Jsonb({"sem_resposta": len(pendentes), "regra": campanha["sem_resposta"], "acessos_retirados": len(retiradas)})))
    return len(campanhas)


def vencer_retiradas(con):
    """A senha retirada volta sozinha no fim do prazo, e é trocada se alguém a viu e o Den sabe trocar ali."""
    vencidas = con.execute(f"""
        WITH alvo AS (
          SELECT id FROM retiradas WHERE estado = 'em_uso' AND vence_em <= now() ORDER BY vence_em LIMIT {LOTE} FOR UPDATE SKIP LOCKED)
        UPDATE retiradas x SET estado = 'vencida', fechada_em = now(), fechada_por = 'Den: prazo'
          FROM alvo, recursos r WHERE x.id = alvo.id AND r.id = x.recurso_id
        RETURNING x.id, x.organizacao_id, x.recurso_id, x.vezes_revelada, r.nome, r.rotaciona""").fetchall()
    for v in vencidas:
        troca = v["rotaciona"] and v["vezes_revelada"] > 0
        if troca:
            con.execute("""INSERT INTO rotacoes (organizacao_id, recurso_id, motivo, pedida_por) VALUES (%s, %s, 'retirada', 'Den: prazo da retirada')
                           ON CONFLICT DO NOTHING""", (v["organizacao_id"], v["recurso_id"]))
        con.execute("""INSERT INTO auditoria (organizacao_id, ator, acao, alvo_tipo, alvo_id, dados)
                       VALUES (%s, 'Den: prazo', 'retirada.vencida', 'retirada', %s, %s)""",
                    (v["organizacao_id"], str(v["id"]), Jsonb({"recurso": v["nome"], "vezes_revelada": v["vezes_revelada"], "troca_na_fila": troca})))
    return len(vencidas)


def vencer_elevacoes(con):
    """EPM: pedido sem resposta em uma hora vence; elevação aprovada fecha no fim do prazo. O sudo já recusa sozinho
    depois do prazo (a data vai escrita na regra); isto deixa o Den contando a mesma história."""
    fechados = con.execute(f"""
        WITH alvo AS (
          SELECT id FROM pedidos_de_elevacao
           WHERE (estado = 'pendente' AND pedido_em <= now() - interval '{MINUTOS_DO_PEDIDO_DE_ELEVACAO} minutes')
              OR (estado = 'aprovado' AND valido_ate <= now())
           LIMIT {LOTE} FOR UPDATE SKIP LOCKED)
        UPDATE pedidos_de_elevacao p SET estado = CASE WHEN p.estado = 'pendente' THEN 'vencido' ELSE 'encerrado' END,
               encerrado_em = now(), encerrado_por = 'Den: prazo'
          FROM alvo WHERE p.id = alvo.id
        RETURNING p.id, p.organizacao_id, p.estado, p.usuario, p.comando""").fetchall()
    for p in fechados:
        con.execute("""INSERT INTO auditoria (organizacao_id, ator, acao, alvo_tipo, alvo_id, dados)
                       VALUES (%s, 'Den: prazo', %s, 'pedido_de_elevacao', %s, %s)""",
                    (p["organizacao_id"], "elevacao.vencida" if p["estado"] == "vencido" else "elevacao.fim_do_prazo", str(p["id"]),
                     Jsonb({"usuario": p["usuario"], "comando": p["comando"]})))
    return len(fechados)


def uma_volta(banco):
    with banco.connection() as con, con.transaction():
        return vencer_concessoes(con) + vencer_retiradas(con) + encerrar_campanhas(con) + vencer_elevacoes(con)


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    banco = comum.banco(comum.ler_env(), "den_trabalhador", "DEN_TRABALHADOR_SENHA")

    def encerrar(*_):
        global parar
        parar = True
    signal.signal(signal.SIGTERM, encerrar)
    signal.signal(signal.SIGINT, encerrar)
    log.info("expirador ligado (pid %d)", os.getpid())
    while not parar:
        try:
            if uma_volta(banco) == LOTE:
                continue
        except Exception:
            log.exception("volta do expirador falhou")
        time.sleep(INTERVALO)
    banco.close()


if __name__ == "__main__":
    main()
