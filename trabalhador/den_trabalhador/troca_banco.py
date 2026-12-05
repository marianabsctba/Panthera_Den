"""Troca a senha de uma conta de banco (PostgreSQL ou MySQL) com a própria senha atual. Sem conta de administrador.

No PostgreSQL a senha nova sai daqui já cifrada (SCRAM): ela não passa pela rede nem cai no registro do servidor
em texto. No MySQL vai pelo comando de troca do próprio usuário, que exige a senha atual. Nos dois, a troca só vale
se a senha nova abre o banco.

A conexão é sempre por TLS, e conferindo o certificado do banco quando o cadastro pede (alvo_conferir_certificado):
quem se pusesse no caminho, fingindo ser o banco, receberia a senha atual e a nova. No PostgreSQL, só autenticação
SCRAM (a senha não passa em claro nem a um falso servidor que peça); no MySQL, banco sem TLS não recebe a senha.
"""

import ssl

import psycopg
import pymysql
from psycopg import sql

TEMPO = 15


def _postgres(host, porta, usuario, senha, banco, conferir=True):
    tls = {"sslmode": "verify-full", "sslrootcert": "system"} if conferir else {"sslmode": "require"}
    return psycopg.connect(host=host, port=porta, user=usuario, password=senha, dbname=banco or "postgres",
                           connect_timeout=TEMPO, require_auth="scram-sha-256", sslcertmode="disable", autocommit=True, **tls)


def _mysql(host, porta, usuario, senha, banco, conferir=True):
    contexto = ssl.create_default_context()
    if not conferir:
        contexto.check_hostname = False
        contexto.verify_mode = ssl.CERT_NONE
    con = pymysql.connect(host=host, port=porta, user=usuario, password=senha, database=banco or None, ssl=contexto, defer_connect=True,
                          connect_timeout=TEMPO, read_timeout=TEMPO, write_timeout=TEMPO, autocommit=True)
    # TLS obrigatório: banco que não oferece TLS não recebe a senha (o pymysql, sozinho, seguiria sem ele).
    con._ssl_required = True
    con.connect()
    return con


def entrar(protocolo, host, porta, usuario, senha, banco=None, conferir=True):
    """Abre e fecha uma conexão: levanta erro se a senha não abre o banco."""
    conexao = (_postgres if protocolo == "postgres" else _mysql)(host, porta, usuario, senha, banco, conferir)
    conexao.close()


def trocar(protocolo, host, porta, usuario, atual, nova, banco=None, conferir=True):
    if protocolo == "postgres":
        with _postgres(host, porta, usuario, atual, banco, conferir) as con:
            cifrada = con.pgconn.encrypt_password(nova.encode(), usuario.encode(), b"scram-sha-256").decode()
            con.execute(sql.SQL("ALTER ROLE {} PASSWORD {}").format(sql.Identifier(usuario), sql.Literal(cifrada)))
    else:
        con = _mysql(host, porta, usuario, atual, banco, conferir)
        try:
            with con.cursor() as cursor:
                cursor.execute("ALTER USER CURRENT_USER() IDENTIFIED BY %s REPLACE %s", (nova, atual))
        finally:
            con.close()
    entrar(protocolo, host, porta, usuario, nova, banco, conferir)


def senha_recusada(erro):
    """A senha do cofre não abre o banco (e não um problema de rede)."""
    if isinstance(erro, psycopg.OperationalError):
        return "password authentication failed" in str(erro) or "autenticação" in str(erro)
    return isinstance(erro, pymysql.err.OperationalError) and erro.args and erro.args[0] == 1045
