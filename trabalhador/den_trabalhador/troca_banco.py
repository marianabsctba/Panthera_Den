"""Troca a senha de uma conta de banco (PostgreSQL, MySQL, SQL Server ou Oracle) com a própria senha atual. Sem conta
de administrador.

No PostgreSQL a senha nova sai daqui já cifrada (SCRAM): ela não passa pela rede nem cai no registro do servidor
em texto. No MySQL vai pelo comando de troca do próprio usuário, que exige a senha atual. Nos dois, a troca só vale
se a senha nova abre o banco.

A conexão é sempre por TLS, e conferindo o certificado do banco quando o cadastro pede (alvo_conferir_certificado):
quem se pusesse no caminho, fingindo ser o banco, receberia a senha atual e a nova. No PostgreSQL, só autenticação
SCRAM (a senha não passa em claro nem a um falso servidor que peça); no MySQL, banco sem TLS não recebe a senha.

No SQL Server, a conexão exige TLS (pelo FreeTDS do pymssql, com a autoridade do sistema e o nome conferidos quando o
cadastro pede), e a troca é o ALTER LOGIN com a senha antiga (OLD_PASSWORD), que não precisa de administrador. No
Oracle, a troca vai dentro do próprio login (a senha nova segue cifrada com a chave da sessão, como a atual), sem
comando SQL com senha e sem privilégio; com a conferência pedida, a conexão é por TLS (TCPS).
"""

import hashlib
import os
import ssl
import tempfile
import threading

import oracledb
import psycopg
import pymssql
import pymysql
from psycopg import sql

TEMPO = 15
AUTORIDADES_DO_SISTEMA = "/etc/ssl/certs/ca-certificates.crt"
# O FreeTDS lê as opções de TLS de um arquivo de configuração: um só por processo, com uma seção por destino.
_FREETDS = os.path.join(tempfile.mkdtemp(prefix="den-freetds-"), "freetds.conf")
_SECOES = {}
_TRAVA = threading.Lock()
os.environ["FREETDSCONF"] = _FREETDS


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


def _sqlserver(host, porta, usuario, senha, banco, conferir=True):
    """TLS obrigatório, e conferindo o certificado (autoridade do sistema e nome) quando o cadastro pede."""
    nome = "den-" + hashlib.sha256(f"{host}:{porta}:{conferir}".encode()).hexdigest()[:16]
    with _TRAVA:
        if nome not in _SECOES:
            linhas = [f"[{nome}]", f"\thost = {host}", f"\tport = {porta}", "\ttds version = 7.4", "\tencryption = require"]
            if conferir:
                linhas += [f"\tca file = {AUTORIDADES_DO_SISTEMA}", "\tcheck certificate hostname = yes"]
            _SECOES[nome] = "\n".join(linhas) + "\n"
            with open(_FREETDS, "w") as arquivo:
                arquivo.write("\n".join(_SECOES.values()))
    return pymssql.connect(server=nome, port=str(porta), user=usuario, password=senha, database=banco or "master", login_timeout=TEMPO, timeout=TEMPO,
                           autocommit=True)


def _oracle(host, porta, usuario, senha, banco, conferir=True, nova=None):
    # Com a conferência pedida, só por TLS (TCPS), com a autoridade do sistema e o nome do servidor conferidos.
    tls = {"protocol": "tcps", "ssl_server_dn_match": True} if conferir else {}
    return oracledb.connect(user=usuario, password=senha, newpassword=nova, host=host, port=porta, service_name=banco,
                            tcp_connect_timeout=TEMPO, **tls)


CONECTAR = {"postgres": _postgres, "mysql": _mysql, "sqlserver": _sqlserver, "oracle": _oracle}


def entrar(protocolo, host, porta, usuario, senha, banco=None, conferir=True):
    """Abre e fecha uma conexão: levanta erro se a senha não abre o banco."""
    conexao = CONECTAR[protocolo](host, porta, usuario, senha, banco, conferir)
    conexao.close()


def trocar(protocolo, host, porta, usuario, atual, nova, banco=None, conferir=True):
    if protocolo == "postgres":
        with _postgres(host, porta, usuario, atual, banco, conferir) as con:
            cifrada = con.pgconn.encrypt_password(nova.encode(), usuario.encode(), b"scram-sha-256").decode()
            con.execute(sql.SQL("ALTER ROLE {} PASSWORD {}").format(sql.Identifier(usuario), sql.Literal(cifrada)))
    elif protocolo == "sqlserver":
        con = _sqlserver(host, porta, usuario, atual, banco, conferir)
        try:
            with con.cursor() as cursor:
                # O login e as senhas entram no comando pelo próprio servidor (QUOTENAME), nunca montados aqui.
                cursor.execute("DECLARE @c nvarchar(max) = N'ALTER LOGIN ' + QUOTENAME(SUSER_SNAME()) + N' WITH PASSWORD = ' "
                               "+ QUOTENAME(%s, CHAR(39)) + N' OLD_PASSWORD = ' + QUOTENAME(%s, CHAR(39)); EXEC (@c)", (nova, atual))
        finally:
            con.close()
    elif protocolo == "oracle":
        # A troca no próprio login: a senha nova vai cifrada com a chave da sessão.
        _oracle(host, porta, usuario, atual, banco, conferir, nova=nova).close()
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
    if isinstance(erro, pymssql.OperationalError):
        # O FreeTDS repete o último código do servidor numa falha de TLS: vale a mensagem de login recusado.
        detalhe = erro.args[0] if erro.args and isinstance(erro.args[0], tuple) else erro.args
        return len(detalhe) > 1 and detalhe[0] == 18456 and b"Login failed" in (detalhe[1] or b"")
    if isinstance(erro, oracledb.DatabaseError):
        return "ORA-01017" in str(erro)
    return isinstance(erro, pymysql.err.OperationalError) and erro.args and erro.args[0] == 1045


def erro_de_rede(erro):
    """O banco não respondeu ou o TLS não fechou (e não a senha errada)."""
    if isinstance(erro, pymssql.OperationalError):
        return not senha_recusada(erro)
    return isinstance(erro, oracledb.DatabaseError) and any(c in str(erro) for c in ("DPY-6005", "DPY-6000", "DPY-4011", "ORA-12541", "ORA-12514"))
