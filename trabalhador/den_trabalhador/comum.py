"""Configuração e banco dos trabalhadores."""

import atexit
import logging
import os
import socket
import sys
import threading
import time

import psycopg
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

SEGUNDOS_ENTRE_BATIMENTOS = 10
log = logging.getLogger("den_trabalhador")


def ler_env():
    valores = {}
    with open(os.getenv("DEN_ENV", "/opt/panthera-den/.env"), encoding="utf-8") as f:
        for linha in f:
            if "=" in linha and not linha.startswith("#"):
                k, v = linha.strip().split("=", 1)
                valores[k] = v
    return valores


def url(valores, papel, chave_da_senha):
    endereco = os.getenv("DEN_BANCO_ENDERECO", valores.get("DEN_BANCO_ENDERECO", "127.0.0.1:5455"))
    opcoes = valores.get("DEN_BANCO_OPCOES")
    return f"postgresql://{papel}:{valores[chave_da_senha]}@{endereco}/den" + (f"?{opcoes}" if opcoes else "")


def banco(valores, papel, chave_da_senha):
    pool = ConnectionPool(url(valores, papel, chave_da_senha), min_size=1, max_size=4, open=True, timeout=5,
                          kwargs={"row_factory": dict_row})
    modulo = getattr(getattr(sys.modules.get("__main__"), "__spec__", None), "name", "") or ""
    if modulo.startswith("den_trabalhador."):
        bater(pool, modulo.rsplit(".", 1)[-1])
    return pool


def bater(pool, nome, detalhe=None):
    """Diz ao banco, a cada 10 segundos, que este processo está vivo. A tela Instalação conta as cópias de cada parte
    por aqui, em quantas máquinas forem. Falhar ao bater não derruba o processo: só ele some da tela até voltar."""
    maquina, pid = socket.gethostname(), os.getpid()

    def laco():
        while True:
            try:
                with pool.connection() as con:
                    con.execute("SELECT den_batimento(%s, %s, %s, %s)", (nome, maquina, pid, detalhe))
            except Exception:
                log.debug("batimento de %s falhou", nome, exc_info=True)
            time.sleep(SEGUNDOS_ENTRE_BATIMENTOS)

    def ao_sair():
        # Na saída o processo já fechou o próprio conjunto de conexões: uma conexão avulsa, rápida.
        try:
            with psycopg.connect(pool.conninfo, connect_timeout=2, autocommit=True) as con:
                con.execute("SELECT den_batimento_fim(%s, %s, %s)", (nome, maquina, pid))
        except Exception:
            pass

    threading.Thread(target=laco, name=f"batimento-{nome}", daemon=True).start()
    atexit.register(ao_sair)
