"""Configuração e banco dos trabalhadores."""

import os

from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool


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
    return f"postgresql://{papel}:{valores[chave_da_senha]}@{endereco}/den"


def banco(valores, papel, chave_da_senha):
    return ConnectionPool(url(valores, papel, chave_da_senha), min_size=1, max_size=4, open=True, timeout=5,
                          kwargs={"row_factory": dict_row})
