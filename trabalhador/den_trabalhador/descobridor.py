"""Descobre as contas dos servidores, bancos e clusters que o Den conhece, e quais delas têm privilégio.

    DEN_ENV=/opt/panthera-den/.env python -m den_trabalhador.descobridor

O descobridor entra com a mesma credencial do cofre que o bastion usa, só para ler, e não muda nada no destino:
- Linux, por SSH: as contas de /etc/passwd, quem tem uid 0, quem está nos grupos de administração, e quantas
  chaves autorizadas dá para ler.
- PostgreSQL: os papéis, com superusuário, criação de papéis, replicação e quem passa por cima do RLS.
- MySQL: as contas de mysql.user com privilégio de administração (a conta do Den precisa poder ler essa tabela).
- Kubernetes: quem está ligado a cluster-admin, admin ou edit.
Cada recurso é varrido uma vez por dia, e na hora quando alguém pede. Conta privilegiada que ninguém gerencia
aparece na console para trazer ao cofre ou ignorar com um motivo. Conta que some do destino fica marcada.
"""

import logging
import os
import signal
import time

import httpx
from psycopg.types.json import Jsonb

from den_trabalhador import bastion, cofre, comum, troca, troca_ad, troca_aws, troca_banco, troca_rede, troca_windows
from den_trabalhador.rotacionador import _explicar as explicar

INTERVALO = 15
HORAS_ENTRE_VARREDURAS = 24
GRUPOS_DE_ADMINISTRACAO = ("root", "sudo", "wheel", "admin")
SHELLS_SEM_LOGIN = ("nologin", "false", "sync", "halt", "shutdown")
log = logging.getLogger("den_descobridor")
parar = False


def destino(recurso):
    if recurso["alvo_protocolo"] == "aws":
        # Na AWS, o destino é a conta: vários recursos da mesma conta veem a mesma lista.
        conta = recurso["alvo_nuvem_conta"]
        return f"aws://{conta}" if recurso["alvo_host"] == troca_aws.AWS else f"aws://{conta}@{recurso['alvo_host']}:{recurso['alvo_porta']}"
    return f"{recurso['alvo_protocolo']}://{recurso['alvo_host']}:{recurso['alvo_porta']}"


# ------------------------------------------------------------------ cada tipo de destino

def _rodar(cliente, comando):
    _, saida, _ = cliente.exec_command(comando, timeout=30)
    return saida.read().decode("utf-8", "replace")


def contas_linux(recurso, senha, portao):
    conhecidas = troca.chaves_conhecidas(portao._pedir("GET", "/ssh/known-hosts").json(), recurso["alvo_host"], recurso["alvo_porta"])
    if not conhecidas:
        raise RuntimeError("o bastion ainda não conhece a chave deste servidor: entre uma vez pelo bastion para ela ficar registrada")
    with troca.entrar(recurso["alvo_host"], recurso["alvo_porta"], recurso["alvo_usuario"], senha, conhecidas) as cliente:
        passwd = _rodar(cliente, "cat /etc/passwd")
        grupos = _rodar(cliente, "cat /etc/group")
        # Só o que a conta do Den consegue ler: o próprio arquivo de chaves, e o dos outros se estiver aberto (ou pelo
        # sudo sem senha, quando a conta tem). Chave pública não é segredo.
        chaves = _rodar(cliente, "s=; sudo -n true 2>/dev/null && s=1; "
                                 "while IFS=: read u x i g n h r; do for f in \"$h/.ssh/authorized_keys\" \"$h/.ssh/authorized_keys2\"; do "
                                 "if [ -r \"$f\" ]; then c=\"$(cat \"$f\")\"; "
                                 "elif [ -n \"$s\" ]; then c=\"$(sudo -n cat \"$f\" 2>/dev/null)\" || continue; else continue; fi; "
                                 "printf '%s\\n' \"$c\" | sed \"s|^|$u\t|\"; done; done < /etc/passwd; true")
    membros = {}
    for linha in grupos.splitlines():
        partes = linha.split(":")
        if len(partes) >= 4:
            membros[partes[0]] = {m for m in partes[3].split(",") if m}
    gid_por_nome = {l.split(":")[0]: l.split(":")[2] for l in grupos.splitlines() if l.count(":") >= 3}
    chaves_por_conta = {}
    for linha in chaves.splitlines():
        conta, _, chave = linha.partition("\t")
        lida = _chave_autorizada(chave)
        if lida:
            chaves_por_conta.setdefault(conta, []).append(lida)
    do_den = recurso.get("chaves_do_den", {})
    contas = []
    for linha in passwd.splitlines():
        partes = linha.split(":")
        if len(partes) < 7:
            continue
        nome, uid, gid, shell = partes[0], int(partes[2]) if partes[2].isdigit() else -1, partes[3], partes[6]
        entra = shell.rsplit("/", 1)[-1] not in SHELLS_SEM_LOGIN
        # Conta que não entra (halt, sync, daemons) não serve para ninguém usar, mesmo com grupo de administração.
        # A de uid 0 entra sempre na lista: é o root, ou alguém com o poder dele.
        if not entra and uid != 0:
            continue
        motivos = []
        if uid == 0:
            motivos.append("uid 0 (root)")
        for grupo in GRUPOS_DE_ADMINISTRACAO:
            if nome in membros.get(grupo, set()) or gid_por_nome.get(grupo) == gid:
                motivos.append(f"grupo {grupo}")
        if not motivos and uid < 1000:
            continue
        detalhes = {"uid": uid, "shell": shell, "entra": entra}
        if nome in chaves_por_conta:
            lista = [{**c, "conhecida": do_den.get(c["corpo"])} for c in chaves_por_conta[nome]]
            desconhecidas = sum(1 for c in lista if not c["conhecida"])
            detalhes["chaves_autorizadas"] = len(lista)
            detalhes["chaves"] = [{k: v for k, v in c.items() if k != "corpo"} for c in lista]
            detalhes["chaves_desconhecidas"] = desconhecidas
            if desconhecidas and motivos:
                motivos.append(f"{desconhecidas} chave{'s' if desconhecidas > 1 else ''} SSH que o Den não conhece")
        contas.append({"nome": nome, "login": nome, "tipo": "usuario", "privilegiada": bool(motivos), "motivos": motivos, "detalhes": detalhes})
    return contas


def _chave_autorizada(linha):
    """Uma linha do authorized_keys: tipo, corpo, impressão e comentário. Opções no começo (from=, command=) ficam de fora."""
    partes = linha.strip().split()
    if not partes or partes[0].startswith("#"):
        return None
    for i, parte in enumerate(partes[:-1]):
        if parte.startswith(("ssh-", "ecdsa-", "sk-")):
            try:
                impressao = troca.impressao(f"{parte} {partes[i + 1]}")
            except ValueError:
                return None
            return {"tipo": parte, "corpo": partes[i + 1], "impressao": impressao, "comentario": " ".join(partes[i + 2:])[:200],
                    "com_opcoes": i > 0}
    return None


def chaves_do_den(con, organizacao_id, portao):
    """As chaves que o Den conhece: as do bastion e as das contas no cofre da organização. Corpo da chave pública -> de onde."""
    conhecidas = {}
    for k in portao._pedir("GET", "/ssh/own-keys").json():
        if not k["label"].startswith("den-"):
            conhecidas[k["public_key"].split()[1]] = "bastion"
    for r in con.execute("SELECT nome, alvo_chave_publica FROM recursos WHERE organizacao_id = %s AND alvo_chave_publica IS NOT NULL",
                         (organizacao_id,)).fetchall():
        conhecidas[r["alvo_chave_publica"].split()[1]] = f"cofre: {r['nome']}"
    return conhecidas


def contas_postgres(recurso, senha):
    with troca_banco._postgres(recurso["alvo_host"], recurso["alvo_porta"], recurso["alvo_usuario"], senha, recurso["alvo_banco"],
                               recurso["alvo_conferir_certificado"]) as con:
        papeis = con.execute("""SELECT rolname, rolsuper, rolcreaterole, rolcreatedb, rolreplication, rolbypassrls, rolcanlogin, rolvaliduntil
                                  FROM pg_roles WHERE rolname !~ '^pg_' ORDER BY rolname""").fetchall()
    contas = []
    for nome, superusuario, cria_papeis, cria_bancos, replicacao, sem_rls, entra, vale_ate in papeis:
        motivos = [m for m, sim in (("superusuário", superusuario), ("cria papéis", cria_papeis), ("replicação", replicacao),
                                    ("passa por cima do RLS", sem_rls)) if sim]
        if not entra and not motivos:
            continue
        contas.append({"nome": nome, "login": nome, "tipo": "usuario" if entra else "papel", "privilegiada": bool(motivos), "motivos": motivos,
                       "detalhes": {"entra": entra, "cria_bancos": cria_bancos, "vale_ate": vale_ate.isoformat() if vale_ate else None}})
    return contas


PRIVILEGIOS_MYSQL = {"Super_priv": "SUPER", "Grant_priv": "repassa privilégios", "Create_user_priv": "cria contas", "Shutdown_priv": "desliga o servidor",
                     "File_priv": "lê e grava arquivos", "Process_priv": "vê processos de todos", "Reload_priv": "recarrega o servidor"}


def contas_mysql(recurso, senha):
    con = troca_banco._mysql(recurso["alvo_host"], recurso["alvo_porta"], recurso["alvo_usuario"], senha, recurso["alvo_banco"],
                             recurso["alvo_conferir_certificado"])
    try:
        with con.cursor() as cursor:
            try:
                cursor.execute(f"SELECT user, host, account_locked, {', '.join(PRIVILEGIOS_MYSQL)} FROM mysql.user")
            except troca_banco.pymysql.err.OperationalError as erro:
                if erro.args and erro.args[0] in (1142, 1044):
                    raise RuntimeError("a conta do Den não pode ler mysql.user: dê a ela SELECT em mysql.user para a descoberta") from None
                raise
            linhas = cursor.fetchall()
    finally:
        con.close()
    contas = []
    for usuario, host, travada, *privilegios in linhas:
        # As contas internas do próprio MySQL não entram.
        if usuario.startswith("mysql."):
            continue
        motivos = [rotulo for (coluna, rotulo), valor in zip(PRIVILEGIOS_MYSQL.items(), privilegios) if valor == "Y"]
        contas.append({"nome": f"{usuario}@{host}", "login": usuario, "tipo": "usuario", "privilegiada": bool(motivos), "motivos": motivos,
                       "detalhes": {"host": host, "travada": travada == "Y"}})
    return contas


PAPEIS_SQLSERVER = ("sysadmin", "securityadmin", "serveradmin", "setupadmin", "processadmin", "diskadmin", "dbcreator", "bulkadmin")


def contas_sqlserver(recurso, senha):
    """Os logins do servidor, com os papéis fixos de servidor e o CONTROL SERVER (a conta do Den precisa de VIEW ANY DEFINITION)."""
    con = troca_banco._sqlserver(recurso["alvo_host"], recurso["alvo_porta"], recurso["alvo_usuario"], senha, recurso["alvo_banco"],
                                 recurso["alvo_conferir_certificado"])
    try:
        with con.cursor() as cursor:
            cursor.execute("""SELECT p.name, p.type_desc, p.is_disabled,
                                     (SELECT STRING_AGG(r.name, ',') FROM sys.server_role_members m
                                        JOIN sys.server_principals r ON r.principal_id = m.role_principal_id
                                       WHERE m.member_principal_id = p.principal_id),
                                     (SELECT COUNT(*) FROM sys.server_permissions sp WHERE sp.grantee_principal_id = p.principal_id
                                         AND sp.permission_name = 'CONTROL SERVER' AND sp.state IN ('G', 'W'))
                                FROM sys.server_principals p
                               WHERE p.type IN ('S', 'U', 'G', 'E', 'X') AND p.name NOT LIKE '##%%' AND p.name NOT LIKE 'NT %%'""")
            linhas = cursor.fetchall()
    finally:
        con.close()
    if len(linhas) <= 1:
        raise RuntimeError("a conta do Den só enxerga a si mesma: dê a ela VIEW ANY DEFINITION para a descoberta")
    contas = []
    for nome, tipo, desligado, papeis, controle in linhas:
        papeis = [p for p in (papeis or "").split(",") if p]
        motivos = [p for p in PAPEIS_SQLSERVER if p in papeis] + (["CONTROL SERVER"] if controle else [])
        contas.append({"nome": nome, "login": nome, "tipo": "grupo" if tipo.endswith("GROUP") else "usuario", "privilegiada": bool(motivos),
                       "motivos": motivos, "detalhes": {"tipo": tipo, "desligado": bool(desligado), "papeis": papeis}})
    return contas


PRIVILEGIOS_ORACLE = ("DBA", "SYSDBA", "SYSOPER", "IMP_FULL_DATABASE", "EXP_FULL_DATABASE", "DATAPUMP_IMP_FULL_DATABASE")


def contas_oracle(recurso, senha):
    """As contas do banco que não são do próprio Oracle, com os papéis de administração e os privilégios ANY
    (a conta do Den precisa de SELECT_CATALOG_ROLE)."""
    con = troca_banco._oracle(recurso["alvo_host"], recurso["alvo_porta"], recurso["alvo_usuario"], senha, recurso["alvo_banco"],
                              recurso["alvo_conferir_certificado"])
    try:
        with con.cursor() as cursor:
            try:
                cursor.execute("""SELECT u.username, u.account_status,
                                         (SELECT LISTAGG(r.granted_role, ',') FROM dba_role_privs r WHERE r.grantee = u.username),
                                         (SELECT LISTAGG(p.privilege, ',') FROM dba_sys_privs p WHERE p.grantee = u.username
                                             AND (p.privilege LIKE '%ANY%' OR p.privilege IN ('ALTER USER', 'CREATE USER', 'DROP USER',
                                                  'ALTER SYSTEM', 'ALTER DATABASE', 'BECOME USER', 'AUDIT SYSTEM'))),
                                         (SELECT MAX(DECODE(a.sysdba, 'TRUE', 'SYSDBA,') || DECODE(a.sysoper, 'TRUE', 'SYSOPER'))
                                            FROM v$pwfile_users a WHERE a.username = u.username)
                                    FROM dba_users u WHERE u.oracle_maintained = 'N' ORDER BY u.username""")
            except troca_banco.oracledb.DatabaseError as erro:
                if "ORA-00942" in str(erro):
                    raise RuntimeError("a conta do Den não pode ler o dicionário: dê a ela SELECT_CATALOG_ROLE para a descoberta") from None
                raise
            linhas = cursor.fetchall()
    finally:
        con.close()
    contas = []
    for nome, estado, papeis, privilegios, administracao in linhas:
        papeis = [p for p in (papeis or "").split(",") if p]
        privilegios = [p for p in (privilegios or "").split(",") if p]
        administracao = [p for p in (administracao or "").split(",") if p]
        motivos = [p for p in PRIVILEGIOS_ORACLE if p in papeis or p in administracao] + privilegios
        contas.append({"nome": nome, "login": nome, "tipo": "usuario", "privilegiada": bool(motivos), "motivos": motivos,
                       "detalhes": {"estado": estado, "papeis": papeis}})
    return contas


PAPEIS_DO_CLUSTER = {"cluster-admin": "cluster-admin", "admin": "admin", "edit": "edit"}


def contas_kubernetes(recurso, token):
    base = f"https://{recurso['alvo_host']}:{recurso['alvo_porta']}"
    with httpx.Client(base_url=base, headers={"Authorization": f"Bearer {token}"}, verify=recurso["alvo_conferir_certificado"], timeout=20) as http:
        ligacoes = []
        for rota in ("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", "/apis/rbac.authorization.k8s.io/v1/rolebindings"):
            r = http.get(rota)
            if r.status_code == 403:
                raise RuntimeError("a conta de serviço do Den não pode listar as ligações de papéis (rolebindings)")
            r.raise_for_status()
            ligacoes += r.json().get("items", [])
    contas = {}
    for ligacao in ligacoes:
        papel = ligacao.get("roleRef", {}).get("name")
        if papel not in PAPEIS_DO_CLUSTER:
            continue
        onde = ligacao["metadata"].get("namespace")
        motivo = f"{papel} " + (f"no namespace {onde}" if onde else "em todo o cluster")
        for sujeito in ligacao.get("subjects") or []:
            nome_sujeito = sujeito.get("name", "")
            # Os componentes do próprio cluster não são contas de gente nem de sistema da organização.
            if nome_sujeito.startswith("system:") and nome_sujeito != "system:masters":
                continue
            if sujeito.get("kind") == "ServiceAccount":
                nome, login, tipo = f"{sujeito.get('namespace')}/{nome_sujeito}", nome_sujeito, "conta_de_servico"
            else:
                nome, login, tipo = f"{sujeito.get('kind')} {nome_sujeito}", nome_sujeito, "grupo" if sujeito.get("kind") == "Group" else "usuario"
            conta = contas.setdefault(nome, {"nome": nome, "login": login, "tipo": tipo, "privilegiada": True, "motivos": [], "detalhes": {}})
            if motivo not in conta["motivos"]:
                conta["motivos"].append(motivo)
    return list(contas.values())


def contas_do_destino(recurso, cofre_, portao):
    guardado = cofre_.ler(str(recurso["organizacao_id"]), str(recurso["id"]))
    if not guardado or not guardado.get("senha"):
        raise RuntimeError("não há credencial gravada no cofre para este recurso")
    senha = guardado["senha"]
    protocolo = recurso["alvo_protocolo"]
    if protocolo == "ssh":
        return contas_linux(recurso, senha, portao)
    if protocolo == "postgres":
        return contas_postgres(recurso, senha)
    if protocolo == "mysql":
        return contas_mysql(recurso, senha)
    if protocolo == "sqlserver":
        return contas_sqlserver(recurso, senha)
    if protocolo == "oracle":
        return contas_oracle(recurso, senha)
    if protocolo == "kubernetes":
        return contas_kubernetes(recurso, senha)
    if protocolo == "ios":
        conhecidas = troca.chaves_conhecidas(portao._pedir("GET", "/ssh/known-hosts").json(), recurso["alvo_host"], recurso["alvo_porta"])
        if not conhecidas:
            raise RuntimeError("o bastion ainda não conhece a chave deste equipamento: entre uma vez pelo bastion")
        return troca_rede.contas(recurso["alvo_host"], recurso["alvo_porta"], recurso["alvo_usuario"], senha, conhecidas)
    if protocolo == "ad":
        return troca_ad.contas_privilegiadas(recurso["alvo_host"], recurso["alvo_porta"], recurso["alvo_usuario"], senha,
                                             recurso["alvo_conferir_certificado"])
    if protocolo == "aws":
        if not guardado.get("chave_de_acesso"):
            raise RuntimeError("falta a chave de acesso (AKIA...) no cofre")
        return troca_aws.contas_privilegiadas(recurso["alvo_host"], recurso["alvo_porta"], guardado["chave_de_acesso"], senha,
                                              recurso["alvo_conferir_certificado"])
    if protocolo == "rdp" and recurso["alvo_porta_winrm"]:
        return troca_windows.contas_privilegiadas(recurso["alvo_host"], recurso["alvo_porta_winrm"], recurso["alvo_usuario"], senha,
                                                  recurso["alvo_conferir_certificado"])
    raise RuntimeError("o Den ainda não descobre contas neste tipo de destino")


# ------------------------------------------------------------------ gravar o que achou

def registrar(con, recurso, contas):
    """Grava as contas achadas. Devolve as privilegiadas que apareceram agora e ninguém gerencia."""
    alvo = destino(recurso)
    # Gerenciada é a conta de algum recurso da organização no mesmo destino: o Den guarda a credencial dela.
    gerenciadas = {r["alvo_usuario"]: r["id"] for r in con.execute(
        """SELECT id, alvo_usuario FROM recursos WHERE organizacao_id = %s AND alvo_protocolo = %s AND alvo_host = %s AND alvo_porta = %s
             AND alvo_autenticacao = 'senha' AND alvo_nuvem_conta IS NOT DISTINCT FROM %s""",
        (recurso["organizacao_id"], recurso["alvo_protocolo"], recurso["alvo_host"], recurso["alvo_porta"], recurso.get("alvo_nuvem_conta"))).fetchall()}
    novas_privilegiadas = []
    for conta in contas:
        gerenciado_por = gerenciadas.get(conta["login"])
        linha = con.execute(
            """INSERT INTO contas_descobertas (organizacao_id, destino, recurso_id, nome, login, tipo, privilegiada, motivos, detalhes,
                                               situacao, recurso_gerenciado_id)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
               ON CONFLICT (organizacao_id, destino, nome) DO UPDATE SET
                 recurso_id = excluded.recurso_id, login = excluded.login, tipo = excluded.tipo, privilegiada = excluded.privilegiada,
                 motivos = excluded.motivos, detalhes = excluded.detalhes, ultima_vez = now(), sumiu_em = NULL,
                 -- Quem decidiu ignorar continua ignorando; o resto acompanha o que o Den gerencia hoje.
                 situacao = CASE WHEN contas_descobertas.situacao = 'ignorada' THEN 'ignorada' ELSE excluded.situacao END,
                 recurso_gerenciado_id = CASE WHEN contas_descobertas.situacao = 'ignorada' THEN contas_descobertas.recurso_gerenciado_id
                                              ELSE excluded.recurso_gerenciado_id END
               RETURNING (xmax = 0) AS nova, situacao""",
            (recurso["organizacao_id"], alvo, recurso["id"], conta["nome"], conta["login"], conta["tipo"], conta["privilegiada"],
             conta["motivos"], Jsonb(conta["detalhes"]), "gerenciada" if gerenciado_por else "nova", gerenciado_por)).fetchone()
        if linha["nova"] and conta["privilegiada"] and linha["situacao"] == "nova":
            novas_privilegiadas.append(conta["nome"])
    vistas = [c["nome"] for c in contas]
    sumiram = con.execute("""UPDATE contas_descobertas SET sumiu_em = now()
                              WHERE organizacao_id = %s AND destino = %s AND sumiu_em IS NULL AND NOT (nome = ANY(%s)) RETURNING nome""",
                          (recurso["organizacao_id"], alvo, vistas)).fetchall()
    return novas_privilegiadas, [s["nome"] for s in sumiram]


def agendar(con):
    """Uma varredura por dia em cada recurso que dá para varrer: tem destino, credencial no cofre e protocolo conhecido."""
    return len(con.execute(
        """INSERT INTO varreduras (organizacao_id, recurso_id, motivo, pedida_por)
           SELECT r.organizacao_id, r.id, 'agenda', 'Den: descoberta'
             FROM recursos r
            WHERE r.alvo_autenticacao = 'senha' AND r.credencial_gravada_em IS NOT NULL
              AND (r.alvo_protocolo IN ('ssh', 'postgres', 'mysql', 'kubernetes', 'ad', 'aws', 'sqlserver', 'oracle', 'ios') OR r.alvo_porta_winrm IS NOT NULL)
              AND NOT EXISTS (SELECT 1 FROM varreduras v WHERE v.recurso_id = r.id
                               AND (v.estado = 'pendente' OR v.pedida_em > now() - make_interval(hours => %s)))
           ON CONFLICT DO NOTHING RETURNING id""", (HORAS_ENTRE_VARREDURAS,)).fetchall())


def uma_volta(banco, cofre_, portao):
    with banco.connection() as con, con.transaction():
        agendadas = agendar(con)
    feitas = 0
    while True:
        with banco.connection() as con, con.transaction():
            item = con.execute("""SELECT v.id, v.motivo, r.id AS recurso_id, r.organizacao_id, r.nome, r.alvo_protocolo, r.alvo_host, r.alvo_porta,
                                         r.alvo_usuario, r.alvo_banco, r.alvo_conferir_certificado, r.alvo_porta_winrm, r.alvo_nuvem_conta
                                    FROM varreduras v JOIN recursos r ON r.id = v.recurso_id
                                   WHERE v.estado = 'pendente' ORDER BY v.pedida_em LIMIT 1 FOR UPDATE OF v SKIP LOCKED""").fetchone()
            if not item:
                return agendadas, feitas
            recurso = {**item, "id": item["recurso_id"]}
            try:
                if item["alvo_protocolo"] == "ssh":
                    recurso["chaves_do_den"] = chaves_do_den(con, item["organizacao_id"], portao)
                contas = contas_do_destino(recurso, cofre_, portao)
            except Exception as erro:
                motivo = explicar(erro)
                con.execute("UPDATE varreduras SET estado = 'falhou', feita_em = now(), erro = %s WHERE id = %s", (motivo, item["id"]))
                con.execute("""INSERT INTO auditoria (organizacao_id, ator, acao, alvo_tipo, alvo_id, dados)
                               VALUES (%s, 'Den: descoberta', 'descoberta.falhou', 'recurso', %s, %s)""",
                            (item["organizacao_id"], str(item["recurso_id"]), Jsonb({"recurso": item["nome"], "erro": motivo})))
                log.error("varredura de %s falhou: %s", item["nome"], motivo)
                continue
            novas, sumiram = registrar(con, recurso, contas)
            con.execute("UPDATE varreduras SET estado = 'feita', feita_em = now(), encontradas = %s WHERE id = %s", (len(contas), item["id"]))
            con.execute("""INSERT INTO auditoria (organizacao_id, ator, acao, alvo_tipo, alvo_id, dados)
                           VALUES (%s, 'Den: descoberta', 'descoberta.feita', 'recurso', %s, %s)""",
                        (item["organizacao_id"], str(item["recurso_id"]),
                         Jsonb({"recurso": item["nome"], "contas": len(contas), "privilegiadas": sum(c["privilegiada"] for c in contas),
                                "novas_privilegiadas_fora_do_cofre": novas, "sumiram": sumiram})))
            feitas += 1


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    valores = comum.ler_env()
    banco = comum.banco(valores, "den_trabalhador", "DEN_TRABALHADOR_SENHA")
    cofre_ = cofre.Cofre.da_descoberta(valores)
    portao = bastion.Bastion.do_env(valores)

    def encerrar(*_):
        global parar
        parar = True
    signal.signal(signal.SIGTERM, encerrar)
    signal.signal(signal.SIGINT, encerrar)
    log.info("descobridor ligado (pid %d)", os.getpid())
    while not parar:
        try:
            agendadas, feitas = uma_volta(banco, cofre_, portao)
            if agendadas or feitas:
                log.info("%d varreduras agendadas, %d feitas", agendadas, feitas)
        except Exception:
            log.exception("volta do descobridor falhou")
        time.sleep(INTERVALO)
    banco.close()


if __name__ == "__main__":
    main()
