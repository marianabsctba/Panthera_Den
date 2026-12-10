"""Contas do Active Directory: entrar, trocar a senha e listar as contas privilegiadas do domínio, por LDAPS.

A conta troca a própria senha com a atual (a operação de "trocar senha" do AD: apaga a antiga e põe a nova no
unicodePwd, numa mudança só), sem conta de administrador do domínio. Sempre por TLS, conferindo o certificado do
controlador quando o cadastro pede: o AD só aceita troca de senha em conexão cifrada, e a senha não pode passar a um
falso controlador. A conta pode vir como "usuario", "usuario@dominio" ou "DOMINIO\\usuario"; só "usuario", o Den
completa com o domínio que o próprio controlador anuncia.

Para a troca valer de imediato e várias vezes ao dia, a conta precisa estar numa política de senha sem idade mínima (no
AD, uma política refinada para o grupo das contas que o Den gerencia).
"""

import ssl

from ldap3 import ALL, BASE, SUBTREE, Connection, Server, Tls
from ldap3.core.exceptions import LDAPBindError, LDAPException, LDAPInvalidCredentialsResult

TEMPO = 15
# Grupos que dão poder sobre o domínio: os do próprio domínio (pelo RID) e os embutidos (pelo SID).
GRUPOS_DO_DOMINIO = {"512": "Domain Admins", "518": "Schema Admins", "519": "Enterprise Admins", "520": "Group Policy Creator Owners"}
GRUPOS_EMBUTIDOS = {"S-1-5-32-544": "Administrators", "S-1-5-32-548": "Account Operators", "S-1-5-32-549": "Server Operators",
                    "S-1-5-32-550": "Print Operators", "S-1-5-32-551": "Backup Operators"}
CONTA_DESATIVADA = 0x2
SENHA_NAO_EXPIRA = 0x10000
CONFIA_PARA_DELEGACAO = 0x80000


def _servidor(host, porta, conferir):
    tls = Tls(validate=ssl.CERT_REQUIRED if conferir else ssl.CERT_NONE, version=ssl.PROTOCOL_TLS_CLIENT if conferir else None,
              valid_names=[host] if conferir else None)
    return Server(host, port=porta, use_ssl=True, tls=tls, get_info=ALL, connect_timeout=TEMPO)


def _dominio(base):
    return ".".join(p.split("=", 1)[1] for p in base.split(",") if p.upper().startswith("DC="))


def _nome_para_entrar(usuario, base):
    return usuario if ("@" in usuario or "\\" in usuario) else f"{usuario}@{_dominio(base)}"


def _so_a_conta(usuario):
    return usuario.split("\\")[-1].split("@")[0]


def entrar(host, porta, usuario, senha, conferir=True):
    """Uma conexão já autenticada, ou erro. Devolve (conexão, base do domínio)."""
    servidor = _servidor(host, porta, conferir)
    # A primeira conexão, sem conta, só lê qual é o domínio (o RootDSE é público no AD).
    anonima = Connection(servidor, receive_timeout=TEMPO)
    anonima.open()
    base = servidor.info.other["defaultNamingContext"][0]
    anonima.unbind()
    con = Connection(servidor, user=_nome_para_entrar(usuario, base), password=senha, receive_timeout=TEMPO, raise_exceptions=True)
    con.bind()
    return con, base


def trocar(host, porta, usuario, atual, nova, conferir=True):
    con, base = entrar(host, porta, usuario, atual, conferir)
    try:
        con.search(base, f"(&(objectClass=user)(sAMAccountName={_escapar(_so_a_conta(usuario))}))", SUBTREE, attributes=["distinguishedName"])
        if not con.entries:
            raise LookupError("a conta não foi achada no domínio")
        if not con.extend.microsoft.modify_password(con.entries[0].entry_dn, nova, atual):
            raise RuntimeError(f"o controlador recusou a troca: {con.result.get('message') or con.result.get('description')}")
    finally:
        con.unbind()
    # Só vale se a nova abre o domínio.
    entrar(host, porta, usuario, nova, conferir)[0].unbind()


def senha_recusada(erro):
    return isinstance(erro, (LDAPInvalidCredentialsResult, LDAPBindError)) or "invalidCredentials" in str(erro)


def erro_de_rede(erro):
    return isinstance(erro, LDAPException) and not senha_recusada(erro)


def _escapar(valor):
    return "".join(f"\\{ord(c):02x}" if c in "*()\\\0" else c for c in valor)


def contas_privilegiadas(host, porta, usuario, senha, conferir=True):
    """As contas de pessoa e de serviço do domínio, cada uma com o motivo de ser privilegiada (se for): grupo de
    administração (também por grupo dentro de grupo), adminCount, SPN (serve de alvo para kerberoasting), senha que não
    expira e delegação sem restrição."""
    con, base = entrar(host, porta, usuario, senha, conferir)
    try:
        con.search(base, "(objectClass=domain)", BASE, attributes=["objectSid"])
        sid_do_dominio = con.entries[0].objectSid.value
        grupos = {f"{sid_do_dominio}-{rid}": nome for rid, nome in GRUPOS_DO_DOMINIO.items()} | GRUPOS_EMBUTIDOS
        motivos_por_conta = {}
        for sid, nome in grupos.items():
            con.search(base, f"(objectSid={sid})", SUBTREE, attributes=["cn"])
            if not con.entries:
                continue
            grupo = con.entries[0].entry_dn
            # Membros diretos e por tabela (grupo dentro de grupo): a regra de correspondência em cadeia do AD.
            con.search(base, f"(&(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:={_escapar(grupo)}))", SUBTREE, attributes=["sAMAccountName"])
            for e in con.entries:
                motivos_por_conta.setdefault(e.sAMAccountName.value, []).append(nome)
        con.search(base, "(&(objectCategory=person)(objectClass=user))", SUBTREE,
                   attributes=["sAMAccountName", "displayName", "adminCount", "servicePrincipalName", "userAccountControl", "pwdLastSet",
                               "lastLogonTimestamp"])
        contas = []
        for e in con.entries:
            login = e.sAMAccountName.value
            uac = int(e.userAccountControl.value or 0)
            motivos = list(motivos_por_conta.get(login, []))
            if e.adminCount.value and int(e.adminCount.value) == 1 and not motivos:
                motivos.append("marcada como administradora (adminCount)")
            spns = list(e.servicePrincipalName.values) if e.servicePrincipalName else []
            if spns and login.lower() != "krbtgt":
                motivos.append("conta de serviço com SPN (alvo de kerberoasting)")
            if uac & CONFIA_PARA_DELEGACAO:
                motivos.append("delegação sem restrição")
            desativada = bool(uac & CONTA_DESATIVADA)
            if desativada and not motivos:
                continue
            contas.append({"nome": login, "login": login, "tipo": "conta_de_servico" if spns else "usuario", "privilegiada": bool(motivos), "motivos": motivos,
                           "detalhes": {"nome": e.displayName.value, "desativada": desativada, "senha_nao_expira": bool(uac & SENHA_NAO_EXPIRA),
                                        "spns": spns[:5]}})
        return contas
    finally:
        con.unbind()
