"""Arquiva no Den as gravações das sessões que terminaram no bastion.

    DEN_ENV=/opt/panthera-den/.env python -m den_trabalhador.arquivador

O bastion apaga as gravações dele depois de um prazo. O Den guarda a sua cópia para sempre: compactada, sem
UPDATE nem DELETE no banco, e com o resumo SHA-256 na trilha de auditoria da organização, que é encadeada.
Sessão de terminal vira asciicast; sessão de banco, a lista das consultas que a pessoa fez.
Gravação que ainda não fechou espera a próxima volta. Roda em várias cópias sem arquivar duas vezes.
"""

import gzip
import hashlib
import logging
import os
import signal
import time

from psycopg.types.json import Jsonb

from den_trabalhador import bastion, comum

INTERVALO = 15
log = logging.getLogger("den_arquivador")
parar = False


def uma_volta(banco, portao):
    arquivadas = 0
    with banco.connection() as con:
        recursos = {f"den-{r['id']}": r for r in con.execute(
            "SELECT id, organizacao_id FROM recursos WHERE alvo_host IS NOT NULL").fetchall()}
        ja = {str(r["sessao_id"]) for r in con.execute(
            "SELECT sessao_id FROM gravacoes WHERE arquivada_em > now() - interval '60 days'").fetchall()}
    for sessao in portao.sessoes(limite=500):
        if not sessao.get("ended") or sessao["id"] in ja:
            continue
        nomes = [(t.get("target") or {}).get("name") for t in sessao.get("target_sessions", [])]
        recurso = next((recursos[n] for n in nomes if n in recursos), None)
        if not recurso:
            continue
        if sessao.get("protocol") in ("PostgreSQL", "MySQL"):
            formato, cast = "consultas-v1", portao.consultas_da_sessao(sessao["id"], sessao["started"]).encode()
        else:
            terminais = [g for g in portao.gravacoes(sessao["id"]) if g["kind"] == "Terminal"]
            if not terminais:
                continue
            formato, cast = "asciicast-v2", portao.gravacao_em_asciicast(terminais[0]["id"]).encode()
        resumo = hashlib.sha256(cast).hexdigest()
        with banco.connection() as con, con.transaction():
            linha = con.execute(
                """INSERT INTO gravacoes (sessao_id, organizacao_id, recurso_id, pessoa, protocolo, origem, inicio, fim, formato, conteudo,
                                          tamanho, resumo)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                   ON CONFLICT (sessao_id) DO NOTHING RETURNING sessao_id""",
                (sessao["id"], recurso["organizacao_id"], recurso["id"], sessao.get("username"), sessao.get("protocol"),
                 sessao.get("remote_address"), sessao["started"], sessao["ended"], formato, gzip.compress(cast), len(cast), resumo)).fetchone()
            if linha:
                con.execute("""INSERT INTO auditoria (organizacao_id, ator, acao, alvo_tipo, alvo_id, dados)
                               VALUES (%s, 'Den: arquivo', 'gravacao.arquivada', 'sessao_do_bastion', %s, %s)""",
                            (recurso["organizacao_id"], sessao["id"],
                             Jsonb({"recurso_id": str(recurso["id"]), "pessoa": sessao.get("username"), "sha256": resumo, "bytes": len(cast)})))
                arquivadas += 1
    return arquivadas


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    valores = comum.ler_env()
    banco = comum.banco(valores, "den_trabalhador", "DEN_TRABALHADOR_SENHA")
    portao = bastion.Bastion.do_env(valores)

    def encerrar(*_):
        global parar
        parar = True
    signal.signal(signal.SIGTERM, encerrar)
    signal.signal(signal.SIGINT, encerrar)
    log.info("arquivador ligado (pid %d)", os.getpid())
    while not parar:
        try:
            n = uma_volta(banco, portao)
            if n:
                log.info("%d gravações arquivadas", n)
        except Exception:
            log.exception("volta do arquivador falhou")
        time.sleep(INTERVALO)
    banco.close()


if __name__ == "__main__":
    main()
