"""Vence as concessões com prazo: marca no Den, avisa o motor de autorização e registra na auditoria.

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
log = logging.getLogger("den_expirador")
parar = False


def uma_volta(banco):
    with banco.connection() as con, con.transaction():
        vencidas = con.execute(f"""
            WITH alvo AS (
              SELECT id FROM concessoes WHERE revogada_em IS NULL AND expira_em <= now()
               ORDER BY expira_em LIMIT {LOTE} FOR UPDATE SKIP LOCKED)
            UPDATE concessoes c SET revogada_em = now(), motivo_da_revogacao = 'venceu o prazo'
              FROM alvo WHERE c.id = alvo.id
            RETURNING c.id, c.organizacao_id, c.identidade_id, c.direito_id, c.expira_em""").fetchall()
        for c in vencidas:
            dados = {"concessao_id": str(c["id"]), "identidade_id": str(c["identidade_id"]), "direito_id": str(c["direito_id"])}
            con.execute("INSERT INTO saida (organizacao_id, tipo, chave, dados) VALUES (%s, 'autorizacao.retirar', %s, %s)",
                        (c["organizacao_id"], f"{c['identidade_id']}:{c['direito_id']}", Jsonb(dados)))
            # O bastion já corta sozinho no vencimento; a retirada derruba a sessão que ainda estiver aberta.
            alvo = con.execute(
                """SELECT i.email, r.id AS recurso_id, d.id AS direito_id FROM identidades i, direitos d JOIN recursos r ON r.id = d.recurso_id
                    WHERE i.id = %s AND d.id = %s AND r.alvo_host IS NOT NULL AND i.email IS NOT NULL""",
                (c["identidade_id"], c["direito_id"])).fetchone()
            if alvo:
                con.execute("INSERT INTO saida (organizacao_id, tipo, chave, dados) VALUES (%s, 'bastion.retirar', %s, %s)",
                            (c["organizacao_id"], f"bastion:{c['identidade_id']}:{c['direito_id']}",
                             Jsonb({**dados, "email": alvo["email"], "recurso": {"id": str(alvo["recurso_id"])}, "direito": {"id": str(alvo["direito_id"])}})))
            con.execute(
                """INSERT INTO auditoria (organizacao_id, ator, acao, alvo_tipo, alvo_id, dados)
                   VALUES (%s, 'Den: prazo', 'acesso.vencido', 'concessao', %s, %s)""",
                (c["organizacao_id"], str(c["id"]), Jsonb({**dados, "expira_em": c["expira_em"].isoformat()})))
        return len(vencidas)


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
