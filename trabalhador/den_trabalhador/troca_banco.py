"""Troca a senha de uma conta de banco (PostgreSQL ou MySQL) com a própria senha atual. Sem conta de administrador.

No PostgreSQL a senha nova sai daqui já cifrada (SCRAM): ela não passa pela rede nem cai no registro do servidor
em texto. No MySQL vai pelo comando de troca do próprio usuário, que exige a senha atual. Nos dois, a troca só vale
se a senha nova abre o banco.
"""

import psycopg
import pymysql
from psycopg import sql

TEMPO = 15


def _postgres(host, porta, usuario, senha, banco):
    return psycopg.connect(host=host, port=porta, user=usuario, password=senha, dbname=banco or "postgres",
                           connect_timeout=TEMPO, sslmode="prefer", autocommit=True)


def _mysql(host, porta, usuario, senha, banco):
    return pymysql.connect(host=host, port=porta, user=usuario, password=senha, database=banco or None,
                           connect_timeout=TEMPO, read_timeout=TEMPO, write_timeout=TEMPO, autocommit=True)


def entrar(protocolo, host, porta, usuario, senha, banco=None):
    """Abre e fecha uma conexão: levanta erro se a senha não abre o banco."""
    conexao = (_postgres if protocolo == "postgres" else _mysql)(host, porta, usuario, senha, banco)
    conexao.close()


def trocar(protocolo, host, porta, usuario, atual, nova, banco=None):
    if protocolo == "postgres":
        with _postgres(host, porta, usuario, atual, banco) as con:
            cifrada = con.pgconn.encrypt_password(nova.encode(), usuario.encode(), b"scram-sha-256").decode()
            con.execute(sql.SQL("ALTER ROLE {} PASSWORD {}").format(sql.Identifier(usuario), sql.Literal(cifrada)))
    else:
        con = _mysql(host, porta, usuario, atual, banco)
        try:
            with con.cursor() as cursor:
                cursor.execute("ALTER USER CURRENT_USER() IDENTIFIED BY %s REPLACE %s", (nova, atual))
        finally:
            con.close()
    entrar(protocolo, host, porta, usuario, nova, banco)


def senha_recusada(erro):
    """A senha do cofre não abre o banco (e não um problema de rede)."""
    if isinstance(erro, psycopg.OperationalError):
        return "password authentication failed" in str(erro) or "autenticação" in str(erro)
    return isinstance(erro, pymysql.err.OperationalError) and erro.args and erro.args[0] == 1045
