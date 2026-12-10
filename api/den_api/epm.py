"""EPM: privilégio mínimo nas máquinas.

O agente do Den roda em cada máquina: den_api/agente/den_agente.py no Linux e no macOS (pelo sudo), e
den_api/agente/den-agente.ps1 no Windows (por tarefas agendadas que só a conta liberada dispara). Ele se registra com uma chave de instalação,
fica com uma credencial só dele e, a cada volta:
- busca a política: o modo (observar ou aplicar), as contas de exceção, as regras de elevação que valem naquela máquina
  e as elevações aprovadas que ainda estão no prazo;
- escreve o sudo a partir dela (conferido pelo visudo antes de entrar) e, no modo aplicar, tira o sudo permanente de
  quem não é exceção, guardando de quem tirou para devolver depois;
- conta ao Den quem tem sudo permanente e cada uso do sudo, permitido ou negado, com a regra ou o pedido que valeu.
O que a regra não cobre, a pessoa pede pela própria máquina (den-elevar), alguém aprova aqui, e vale só aquele comando,
pelo tempo aprovado. Cada uso e cada decisão entram na auditoria, e dela vão para o SIEM.
"""

import fnmatch
import hashlib
import logging
import re
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import PlainTextResponse
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field

from den_api import permissoes
from den_api.nucleo import auditar, da_organizacao, exige, sessao_atual

rotas = APIRouter()
log = logging.getLogger("den_api")

AGENTE = Path(__file__).parent / "agente" / "den_agente.py"
AGENTE_DO_WINDOWS = Path(__file__).parent / "agente" / "den-agente.ps1"
PREFIXO_DA_CHAVE = "den_inst_"
PREFIXO_DA_ESTACAO = "den_est_"
SEGUNDOS_ENTRE_VOLTAS = 10
# Máquina sem dar notícia por mais que isto aparece como sem contato.
SEGUNDOS_SEM_CONTATO = 90

USUARIO = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")
CAMINHO = re.compile(r"^/[A-Za-z0-9._+/-]{1,200}$")
# Nos argumentos, nada que o sudo trate como sintaxe (vírgula, dois-pontos, igual, barra invertida, aspas, !, #).
ARGUMENTO = re.compile(r"^[A-Za-z0-9._/@%+*?-]{1,200}$")
NOME_DE_ESTACAO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
# Windows: a conta local (joao) ou do domínio (EMPRESA\joao). O programa é um .exe com o caminho completo, que pode ter
# espaços (C:\Program Files\...); os argumentos vão sem aspas, sem espaço dentro e sem o que o Windows trataria como
# sintaxe (& | < > ^ % " ').
USUARIO_WINDOWS = re.compile(r"^([A-Za-z0-9-]{1,15}\\)?[A-Za-z0-9_][A-Za-z0-9_.-]{0,19}$")
PROGRAMA_WINDOWS = re.compile(r"^([A-Za-z]:\\(?:[A-Za-z0-9 ._()+-]+\\)*[A-Za-z0-9 ._()+-]+?\.(?:exe|com))(?:\s+(.*))?$", re.I)
ARGUMENTO_WINDOWS = re.compile(r"^[A-Za-z0-9._/@+:=\\,*?-]{1,200}$")
# Só de pastas que uma conta comum não grava (C:\Windows\Temp, por exemplo, ela grava).
PASTAS_DO_WINDOWS = ("c:\\windows\\system32\\", "c:\\windows\\syswow64\\", "c:\\program files\\", "c:\\program files (x86)\\")
SHELLS_DO_WINDOWS = {"cmd", "powershell", "pwsh", "powershell_ise", "wsl", "bash", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "runas",
                     "psexec", "psexec64", "explorer", "conhost", "wt", "windowsterminal", "forfiles", "pcalua", "msbuild", "installutil", "regasm",
                     "regsvcs", "cmstp", "msxsl", "odbcconf", "control", "mmc", "taskmgr", "msiexec", "wmic", "schtasks", "at", "sc"}
# Estes não abrem shell, mas gravam ou mudam o sistema como administrador: quem os tem elevados manda na máquina.
MUDAM_O_WINDOWS = {"reg", "regedit", "regini", "xcopy", "robocopy", "copy", "icacls", "cacls", "takeown", "net", "net1", "netsh", "certutil",
                   "bitsadmin", "diskpart", "bcdedit", "vssadmin", "wevtutil", "auditpol", "secedit", "dism", "pnputil", "fsutil", "attrib",
                   "curl", "tar", "expand", "extrac32", "makecab", "esentutl", "ntdsutil", "dsacls", "setx"}
# Comandos que abrem um shell ou rodam qualquer programa: elevar um deles é dar root inteiro. Pedido não aceita; regra
# aceita, com aviso.
ABREM_SHELL = {
    "sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish", "su", "sudo", "doas", "env", "python", "python2", "python3", "perl",
    "ruby", "php", "node", "lua", "irb", "vi", "vim", "nvim", "view", "vimdiff", "nano", "emacs", "ed", "less", "more", "man",
    "awk", "gawk", "mawk", "find", "xargs", "nohup", "nice", "timeout", "script", "busybox", "chroot", "nsenter", "systemd-run",
    "crontab", "docker", "podman", "ssh", "git", "tclsh", "expect", "gdb", "strace",
}
# Programas que gravam arquivos como root: elevar um deles também dá root na prática (gravar no /etc/sudoers.d, no
# /etc/passwd). Pedido e regra aceitam, com aviso para quem aprova.
GRAVAM_COMO_ROOT = {"tee", "cp", "mv", "dd", "install", "rsync", "chmod", "chown", "chgrp", "ln", "truncate", "sed", "visudo", "passwd",
                    "useradd", "usermod", "groupadd", "gpasswd", "mount", "tar", "unzip", "zip", "curl", "wget", "scp", "systemctl", "journalctl",
                    # macOS
                    "dscl", "dseditgroup", "sysadminctl", "launchctl", "defaults", "installer", "ditto", "cpio", "pkgutil", "open",
                    "plutil", "security", "csrutil", "nvram", "pmset", "softwareupdate", "profiles", "spctl", "tmutil"}
# Pastas do sistema, de onde um pedido pode vir. Programa em pasta da pessoa, ela troca depois de aprovado.
PASTAS_DO_SISTEMA = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/local/bin/", "/usr/local/sbin/", "/usr/libexec/")
# Estes nem regra aceita: é o shell em si.
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish", "su", "sudo", "doas", "busybox", "osascript"}


def _resumo(segredo):
    return hashlib.sha256(segredo.encode()).hexdigest()


def exige_uma(*lista):
    """Para telas que servem a mais de um perfil (o auditor vê, o aprovador decide)."""
    def verificar(sessao=Depends(sessao_atual)):
        if not any(permissoes.pode(sessao["perfil"], p) for p in lista):
            raise HTTPException(status_code=403, detail="Seu perfil não permite esta ação.")
        return sessao
    verificar.permissao = lista[0]
    return verificar


def normalizar_comando(comando, curingas):
    """O comando como o sudo vai ler, ou ValueError com o motivo. Caminho completo; argumentos sem a sintaxe do sudo."""
    partes = comando.split()
    if not partes:
        raise ValueError("Escreva o comando.")
    if not CAMINHO.match(partes[0]) or "/../" in partes[0] + "/" or "//" in partes[0]:
        raise ValueError("O comando começa pelo caminho completo do programa, como /usr/bin/systemctl.")
    if len(partes) > 31:
        raise ValueError("Comando com argumentos demais.")
    for n, argumento in enumerate(partes[1:], 1):
        # Curinga só como o último argumento, sozinho: no sudo o * casa também espaço e barra, e no meio de um argumento
        # (/var/log/*) ele aceita /var/log/../../etc/shadow.
        if curingas and ("*" in argumento or "?" in argumento) and (argumento != "*" or n != len(partes) - 1):
            raise ValueError("Use * só como o último argumento, sozinho (ele aceita qualquer coisa, até mais de um argumento).")
        if not ARGUMENTO.match(argumento):
            raise ValueError(f"O argumento {argumento[:40]!r} tem um caractere que o sudo trataria como regra. "
                             "Use letras, números e . _ / @ % + -" + (", e * ou ? onde qualquer valor serve." if curingas else "."))
        if not curingas and ("*" in argumento or "?" in argumento):
            raise ValueError("O pedido é de um comando exato, sem * nem ?.")
    return " ".join(partes)


def e_do_windows(comando):
    return bool(re.match(r"^[A-Za-z]:\\", comando or ""))


def normalizar_comando_windows(comando, curingas):
    """O comando como o agente do Windows vai comparar, ou ValueError com o motivo."""
    achado = PROGRAMA_WINDOWS.match(comando.strip())
    if not achado:
        raise ValueError("O comando começa pelo caminho completo do programa (.exe), como C:\\Windows\\System32\\sc.exe.")
    programa, resto = achado.group(1), (achado.group(2) or "").split()
    if "\\..\\" in programa + "\\" or "  " in programa:
        raise ValueError("Caminho do programa inválido.")
    if len(resto) > 30:
        raise ValueError("Comando com argumentos demais.")
    for n, argumento in enumerate(resto, 1):
        if curingas and ("*" in argumento or "?" in argumento) and (argumento != "*" or n != len(resto)):
            raise ValueError("Use * só como o último argumento, sozinho (ele aceita qualquer coisa, até mais de um argumento).")
        if not curingas and ("*" in argumento or "?" in argumento):
            raise ValueError("O pedido é de um comando exato, sem * nem ?.")
        if not ARGUMENTO_WINDOWS.match(argumento):
            raise ValueError(f"O argumento {argumento[:40]!r} tem um caractere que não vale aqui. Use letras, números e . _ / @ + : = , \\ -"
                             + (", e * onde qualquer valor serve." if curingas else "."))
    return " ".join([programa, *resto])


def _programa_do_windows(comando):
    caminho = PROGRAMA_WINDOWS.match(comando).group(1) if PROGRAMA_WINDOWS.match(comando) else comando
    return caminho.rsplit("\\", 1)[-1].lower().rsplit(".", 1)[0]


def _programa(comando):
    """O nome do programa sem versão nem variante: python3.12, perl5.36 e vim.basic contam como python, perl e vim."""
    nome = comando.split()[0].rsplit("/", 1)[-1].lower()
    return re.sub(r"(\.[a-z]+|[0-9.]+)$", "", re.sub(r"[0-9.]+$", "", nome)) or nome


def abre_shell(comando):
    if e_do_windows(comando):
        return _programa_do_windows(comando) in SHELLS_DO_WINDOWS
    nome = comando.split()[0].rsplit("/", 1)[-1].lower()
    return nome in ABREM_SHELL or _programa(comando) in ABREM_SHELL


def da_root_na_pratica(comando):
    if e_do_windows(comando):
        return abre_shell(comando) or _programa_do_windows(comando) in MUDAM_O_WINDOWS
    return abre_shell(comando) or _programa(comando) in GRAVAM_COMO_ROOT


def _bate_comando(padrao, comando):
    # Como o sudo: sem argumentos no padrão, só o comando sem argumentos. No Windows, sem diferença de maiúsculas.
    if e_do_windows(padrao):
        return e_do_windows(comando) and fnmatch.fnmatchcase(comando.lower(), padrao.lower())
    return fnmatch.fnmatchcase(comando, padrao)


def conta_valida(nome):
    return bool(USUARIO.match(nome) or USUARIO_WINDOWS.match(nome))


def _bate_usuario(usuarios, usuario, grupos):
    return any(u == "*" or u == usuario or (u.startswith("%") and u[1:] in grupos) for u in usuarios)


def _regra_que_vale(con, estacao_nome, usuario, grupos, comando, acao):
    for regra in con.execute("SELECT id, nome, comando, usuarios, estacoes FROM regras_de_elevacao WHERE ativa AND acao = %s ORDER BY nome",
                             (acao,)).fetchall():
        if (fnmatch.fnmatchcase(estacao_nome, regra["estacoes"]) and _bate_usuario(regra["usuarios"], usuario, grupos)
                and _bate_comando(regra["comando"], comando)):
            return regra
    return None


def _politica(con, organizacao_id):
    return con.execute("SELECT modo, excecoes, minutos_padrao, mudada_por, mudada_em FROM politicas_de_elevacao WHERE organizacao_id = %s",
                       (organizacao_id,)).fetchone() or {"modo": "observar", "excecoes": [], "minutos_padrao": 30, "mudada_por": None, "mudada_em": None}


# ------------------------------------------------------------------ console

@rotas.get("/api/epm")
def ver(request: Request, sessao=Depends(exige_uma(permissoes.VER_SESSOES, permissoes.DECIDIR_PEDIDOS))):
    with da_organizacao(request, sessao) as con:
        politica = _politica(con, sessao["organizacao_id"])
        estacoes = con.execute(
            f"""SELECT e.id, e.nome, e.plataforma, e.sistema, e.versao_do_agente, e.modo, coalesce(e.modo, %s) AS modo_efetivo, e.registrada_em, e.contato_em,
                       e.contato_em > now() - interval '{SEGUNDOS_SEM_CONTATO} seconds' AS em_contato, e.administradores, e.removidos, e.erro,
                       (SELECT count(*) FROM eventos_de_elevacao v WHERE v.estacao_id = e.id AND v.resultado = 'negado'
                         AND v.ocorrido_em > now() - interval '24 hours') AS negados_24h
                  FROM estacoes e WHERE e.desligada_em IS NULL ORDER BY e.nome""", (politica["modo"],)).fetchall()
        regras = con.execute("""SELECT id, nome, comando, usuarios, estacoes, acao, subprocessos, ativa, criada_por, criada_em
                                  FROM regras_de_elevacao ORDER BY acao, nome""").fetchall()
        pedidos = con.execute(
            """SELECT p.id, p.estacao_id, e.nome AS estacao, p.usuario, p.comando,
                      (SELECT i.nome FROM identidades i WHERE p.usuario = ANY(i.contas_linux) AND i.tipo = 'pessoa' LIMIT 1) AS pessoa, p.motivo, p.estado, p.pedido_em, p.decidido_por, p.decidido_em,
                      p.motivo_da_decisao, p.minutos, p.valido_ate, p.encerrado_por,
                      (SELECT count(*) FROM eventos_de_elevacao v WHERE v.origem = 'pedido' AND v.origem_id = p.id) AS usos
                 FROM pedidos_de_elevacao p JOIN estacoes e ON e.id = p.estacao_id
                ORDER BY p.estado = 'pendente' DESC, p.estado = 'aprovado' DESC, p.pedido_em DESC LIMIT 300""").fetchall()
        eventos = con.execute(
            """SELECT v.id, v.ocorrido_em, e.nome AS estacao, v.usuario, v.comando, v.resultado, v.origem, v.motivo,
                      coalesce(r.nome, CASE WHEN v.origem = 'pedido' THEN 'pedido aprovado' END) AS por
                 FROM eventos_de_elevacao v JOIN estacoes e ON e.id = v.estacao_id LEFT JOIN regras_de_elevacao r ON r.id = v.origem_id
                ORDER BY v.ocorrido_em DESC, v.id DESC LIMIT 200""").fetchall()
        chaves = con.execute("""SELECT c.id, c.nome, c.inicio, c.usos, c.criada_em, c.expira_em, i.nome AS criada_por FROM chaves_de_instalacao c
                                  JOIN identidades i ON i.id = c.criada_por
                                 WHERE c.revogada_em IS NULL AND c.expira_em > now() ORDER BY c.criada_em DESC""").fetchall()
    return {"politica": politica, "estacoes": estacoes, "regras": [{**r, "abre_shell": da_root_na_pratica(r["comando"])} for r in regras],
            "pedidos": [{**p, "da_root": da_root_na_pratica(p["comando"])} for p in pedidos], "eventos": eventos, "chaves": chaves, "eu": sessao["identidade_id"]}


class Politica(BaseModel):
    modo: str = Field(pattern=r"^(observar|aplicar)$")
    excecoes: list[str] = Field(default_factory=list, max_length=20)
    minutos_padrao: int = Field(default=30, ge=5, le=480)


@rotas.put("/api/epm/politica")
def mudar_politica(dados: Politica, request: Request, sessao=Depends(exige(permissoes.GERIR_CATALOGO))):
    excecoes = sorted({e.strip() for e in dados.excecoes if e.strip()})
    errada = next((e for e in excecoes if not conta_valida(e)), None)
    if errada:
        raise HTTPException(status_code=422, detail=f"{errada!r} não é um nome de conta (Linux, macOS ou Windows).")
    with da_organizacao(request, sessao) as con:
        antes = _politica(con, sessao["organizacao_id"])
        con.execute("""INSERT INTO politicas_de_elevacao (organizacao_id, modo, excecoes, minutos_padrao, mudada_por) VALUES (%s, %s, %s, %s, %s)
                       ON CONFLICT (organizacao_id) DO UPDATE SET modo = excluded.modo, excecoes = excluded.excecoes,
                         minutos_padrao = excluded.minutos_padrao, mudada_por = excluded.mudada_por, mudada_em = now()""",
                    (sessao["organizacao_id"], dados.modo, excecoes, dados.minutos_padrao, sessao["nome"]))
        auditar(con, request, sessao, "elevacao.politica", "organizacao", sessao["organizacao_id"],
                {"modo": dados.modo, "modo_anterior": antes["modo"], "excecoes": excecoes, "minutos_padrao": dados.minutos_padrao})
    return {"modo": dados.modo, "excecoes": excecoes, "minutos_padrao": dados.minutos_padrao}


class NovaRegra(BaseModel):
    nome: str = Field(min_length=1, max_length=120)
    comando: str = Field(min_length=2, max_length=400)
    usuarios: list[str] = Field(min_length=1, max_length=50)
    estacoes: str = Field(default="*", min_length=1, max_length=200)
    acao: str = Field(pattern=r"^(elevar|negar)$")
    subprocessos: bool = False


@rotas.post("/api/epm/regras", status_code=201)
def criar_regra(dados: NovaRegra, request: Request, sessao=Depends(exige(permissoes.GERIR_CATALOGO))):
    windows = e_do_windows(dados.comando.strip())
    try:
        comando = normalizar_comando_windows(dados.comando, curingas=True) if windows else normalizar_comando(dados.comando, curingas=True)
    except ValueError as erro:
        raise HTTPException(status_code=422, detail=str(erro)) from None
    usuarios = sorted({u.strip() for u in dados.usuarios if u.strip()})
    errado = next((u for u in usuarios if u != "*" and not (USUARIO_WINDOWS if windows else USUARIO).match(u.removeprefix("%"))), None)
    if errado or not usuarios:
        raise HTTPException(status_code=422, detail=f"{errado!r} não é conta, %grupo ou *." if errado else "Diga para quem vale.")
    estacoes = dados.estacoes.strip()
    if not re.match(r"^[A-Za-z0-9*?._-]+$", estacoes):
        raise HTTPException(status_code=422, detail="Máquinas: o nome, ou parte dele com * e ? (web-*, por exemplo).")
    if dados.acao == "elevar" and windows and _programa_do_windows(comando) in SHELLS_DO_WINDOWS:
        raise HTTPException(status_code=422, detail="Este programa roda qualquer outro como administrador: daria a máquina inteira a quem a regra vale. "
                                                    "Para isso, use o bastion, com a sessão gravada.")
    if dados.acao == "elevar" and not windows and comando.split()[0].rsplit("/", 1)[-1] in SHELLS:
        raise HTTPException(status_code=422, detail="Isto daria root inteiro a quem a regra vale. Para shell como root, use o bastion, com a sessão gravada.")
    with da_organizacao(request, sessao) as con:
        try:
            with con.transaction():
                linha = con.execute(
                    """INSERT INTO regras_de_elevacao (organizacao_id, nome, comando, usuarios, estacoes, acao, subprocessos, criada_por)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING id""",
                    (sessao["organizacao_id"], dados.nome.strip(), comando, usuarios, estacoes, dados.acao, dados.subprocessos, sessao["nome"])).fetchone()
        except psycopg.errors.UniqueViolation:
            raise HTTPException(status_code=409, detail="Já existe uma regra com este nome.") from None
        auditar(con, request, sessao, "elevacao.regra_criada", "regra_de_elevacao", linha["id"],
                {"nome": dados.nome, "comando": comando, "usuarios": usuarios, "estacoes": estacoes, "acao": dados.acao, "subprocessos": dados.subprocessos})
    aviso = ("Este programa consegue abrir um shell ou mudar o sistema como administrador: quem a regra vale vira administrador na prática."
             if dados.acao == "elevar" and da_root_na_pratica(comando) else None)
    return {"id": linha["id"], "comando": comando, "aviso": aviso}


class Ligar(BaseModel):
    ativa: bool


@rotas.post("/api/epm/regras/{regra_id}/ligar")
def ligar_regra(regra_id: UUID, dados: Ligar, request: Request, sessao=Depends(exige(permissoes.GERIR_CATALOGO))):
    with da_organizacao(request, sessao) as con:
        linha = con.execute("UPDATE regras_de_elevacao SET ativa = %s WHERE id = %s RETURNING nome", (dados.ativa, regra_id)).fetchone()
        if not linha:
            raise HTTPException(status_code=404)
        auditar(con, request, sessao, "elevacao.regra_ligada" if dados.ativa else "elevacao.regra_desligada", "regra_de_elevacao", regra_id,
                {"nome": linha["nome"]})
    return {"ativa": dados.ativa}


@rotas.delete("/api/epm/regras/{regra_id}")
def apagar_regra(regra_id: UUID, request: Request, sessao=Depends(exige(permissoes.GERIR_CATALOGO))):
    with da_organizacao(request, sessao) as con:
        if con.execute("SELECT 1 FROM eventos_de_elevacao WHERE origem_id = %s LIMIT 1", (regra_id,)).fetchone():
            raise HTTPException(status_code=409, detail="Esta regra já foi usada e fica no histórico. Desligue em vez de apagar.")
        linha = con.execute("DELETE FROM regras_de_elevacao WHERE id = %s RETURNING nome, comando", (regra_id,)).fetchone()
        if not linha:
            raise HTTPException(status_code=404)
        auditar(con, request, sessao, "elevacao.regra_apagada", "regra_de_elevacao", regra_id, dict(linha))
    return {"apagada": True}


class NovaChave(BaseModel):
    nome: str = Field(min_length=1, max_length=120)
    dias: int = Field(default=7, ge=1, le=90)


@rotas.post("/api/epm/chaves", status_code=201)
def criar_chave(dados: NovaChave, request: Request, sessao=Depends(exige(permissoes.GERIR_CATALOGO))):
    chave = PREFIXO_DA_CHAVE + secrets.token_urlsafe(24)
    with da_organizacao(request, sessao) as con:
        linha = con.execute("""INSERT INTO chaves_de_instalacao (organizacao_id, nome, inicio, resumo, criada_por, expira_em)
                               VALUES (%s, %s, %s, %s, %s, now() + %s) RETURNING id, expira_em""",
                            (sessao["organizacao_id"], dados.nome.strip(), chave[:15], _resumo(chave), sessao["identidade_id"],
                             timedelta(days=dados.dias))).fetchone()
        auditar(con, request, sessao, "elevacao.chave_criada", "chave_de_instalacao", linha["id"], {"nome": dados.nome, "dias": dados.dias})
    return {"id": linha["id"], "chave": chave, "expira_em": linha["expira_em"]}


@rotas.post("/api/epm/chaves/{chave_id}/revogar")
def revogar_chave(chave_id: UUID, request: Request, sessao=Depends(exige(permissoes.GERIR_CATALOGO))):
    with da_organizacao(request, sessao) as con:
        linha = con.execute("UPDATE chaves_de_instalacao SET revogada_em = now() WHERE id = %s AND revogada_em IS NULL RETURNING nome",
                            (chave_id,)).fetchone()
        if not linha:
            raise HTTPException(status_code=409, detail="Esta chave não está ativa.")
        auditar(con, request, sessao, "elevacao.chave_revogada", "chave_de_instalacao", chave_id, {"nome": linha["nome"]})
    return {"revogada": True}


class ModoDaEstacao(BaseModel):
    modo: str | None = Field(default=None, pattern=r"^(observar|aplicar)$")


@rotas.put("/api/epm/estacoes/{estacao_id}")
def mudar_estacao(estacao_id: UUID, dados: ModoDaEstacao, request: Request, sessao=Depends(exige(permissoes.GERIR_CATALOGO))):
    with da_organizacao(request, sessao) as con:
        linha = con.execute("UPDATE estacoes SET modo = %s WHERE id = %s AND desligada_em IS NULL RETURNING nome", (dados.modo, estacao_id)).fetchone()
        if not linha:
            raise HTTPException(status_code=404)
        auditar(con, request, sessao, "elevacao.estacao_modo", "estacao", estacao_id, {"estacao": linha["nome"], "modo": dados.modo or "o da organização"})
    return {"modo": dados.modo}


@rotas.post("/api/epm/estacoes/{estacao_id}/desligar")
def desligar_estacao(estacao_id: UUID, request: Request, sessao=Depends(exige(permissoes.GERIR_CATALOGO))):
    """O agente fica sabendo na próxima volta, devolve o sudo de quem ele tirou, apaga a regra do Den e para."""
    with da_organizacao(request, sessao) as con:
        linha = con.execute("""UPDATE estacoes SET desligada_em = now(), desligada_por = %s WHERE id = %s AND desligada_em IS NULL
                               RETURNING nome, removidos""", (sessao["nome"], estacao_id)).fetchone()
        if not linha:
            raise HTTPException(status_code=409, detail="Esta máquina já está desligada.")
        con.execute("""UPDATE pedidos_de_elevacao SET estado = CASE WHEN estado = 'pendente' THEN 'cancelado' ELSE 'encerrado' END,
                              encerrado_em = now(), encerrado_por = %s
                        WHERE estacao_id = %s AND estado IN ('pendente', 'aprovado')""", (sessao["nome"], estacao_id))
        auditar(con, request, sessao, "elevacao.estacao_desligada", "estacao", estacao_id, {"estacao": linha["nome"], "a_devolver": linha["removidos"]})
    return {"desligada": True}


class Decisao(BaseModel):
    aprovar: bool
    motivo: str = Field(default="", max_length=1000)
    minutos: int | None = Field(default=None, ge=5, le=480)


def _pedido(con, pedido_id):
    linha = con.execute("""SELECT p.*, e.nome AS estacao FROM pedidos_de_elevacao p JOIN estacoes e ON e.id = p.estacao_id
                            WHERE p.id = %s FOR UPDATE OF p""", (pedido_id,)).fetchone()
    if not linha:
        raise HTTPException(status_code=404)
    return linha


@rotas.post("/api/epm/pedidos/{pedido_id}/decidir")
def decidir(pedido_id: UUID, dados: Decisao, request: Request, sessao=Depends(exige(permissoes.DECIDIR_PEDIDOS))):
    with da_organizacao(request, sessao) as con:
        pedido = _pedido(con, pedido_id)
        if pedido["estado"] != "pendente":
            raise HTTPException(status_code=409, detail="Este pedido já foi decidido.")
        if con.execute("SELECT 1 FROM identidades WHERE id = %s AND %s = ANY(contas_linux)", (sessao["identidade_id"], pedido["usuario"])).fetchone():
            raise HTTPException(status_code=403, detail="Controle duplo: este pedido veio de uma conta Linux sua. Outra pessoa precisa decidir.")
        if not dados.aprovar and len(dados.motivo.strip()) < 3:
            raise HTTPException(status_code=422, detail="Diga por que negou.")
        minutos = dados.minutos or _politica(con, sessao["organizacao_id"])["minutos_padrao"]
        con.execute("""UPDATE pedidos_de_elevacao SET estado = %s, decidido_por_id = %s, decidido_por = %s, decidido_em = now(),
                              motivo_da_decisao = %s, minutos = %s, valido_ate = CASE WHEN %s THEN now() + make_interval(mins => %s) END
                        WHERE id = %s""",
                    ("aprovado" if dados.aprovar else "negado", sessao["identidade_id"], sessao["nome"], dados.motivo.strip() or None,
                     minutos if dados.aprovar else None, dados.aprovar, minutos, pedido_id))
        auditar(con, request, sessao, "elevacao.aprovada" if dados.aprovar else "elevacao.negada_na_console", "pedido_de_elevacao", pedido_id,
                {"estacao": pedido["estacao"], "usuario": pedido["usuario"], "comando": pedido["comando"], "motivo": dados.motivo,
                 "minutos": minutos if dados.aprovar else None})
    return {"estado": "aprovado" if dados.aprovar else "negado", "minutos": minutos if dados.aprovar else None}


@rotas.post("/api/epm/pedidos/{pedido_id}/encerrar")
def encerrar(pedido_id: UUID, request: Request, sessao=Depends(exige(permissoes.REVOGAR_ACESSOS))):
    with da_organizacao(request, sessao) as con:
        pedido = _pedido(con, pedido_id)
        if pedido["estado"] != "aprovado":
            raise HTTPException(status_code=409, detail="Esta elevação não está valendo.")
        con.execute("UPDATE pedidos_de_elevacao SET estado = 'encerrado', encerrado_em = now(), encerrado_por = %s WHERE id = %s",
                    (sessao["nome"], pedido_id))
        auditar(con, request, sessao, "elevacao.encerrada", "pedido_de_elevacao", pedido_id,
                {"estacao": pedido["estacao"], "usuario": pedido["usuario"], "comando": pedido["comando"]})
    return {"estado": "encerrado"}


# ------------------------------------------------------------------ o agente

@rotas.get("/api/v1/epm/agente", response_class=PlainTextResponse)
def baixar_agente():
    """O próprio agente, para instalar com um curl. É código, não segredo: o segredo é a chave de instalação."""
    return PlainTextResponse(AGENTE.read_text(encoding="utf-8"), media_type="text/x-python; charset=utf-8")


@rotas.get("/api/v1/epm/agente.ps1", response_class=PlainTextResponse)
def baixar_agente_do_windows():
    """O agente do Windows, um script do PowerShell 5.1 (que vem no Windows), para baixar com o Invoke-WebRequest."""
    # Com a marca de UTF-8 no começo: sem ela, o PowerShell 5.1 lê o arquivo como ANSI e estraga os acentos.
    return PlainTextResponse("\ufeff" + AGENTE_DO_WINDOWS.read_text(encoding="utf-8"), media_type="text/plain; charset=utf-8")


def _da_estacao(request, estacao):
    return da_organizacao(request, {"organizacao_id": estacao["organizacao_id"], "plataforma": False})


def estacao_atual(request: Request):
    cabecalho = request.headers.get("authorization", "")
    token = cabecalho[7:].strip() if cabecalho[:7].lower() == "bearer " else ""
    if not token.startswith(PREFIXO_DA_ESTACAO) or len(token) > 200:
        raise HTTPException(status_code=401, headers={"WWW-Authenticate": "Bearer"})
    with request.app.state.banco.connection() as con:
        linha = con.execute("SELECT * FROM den_estacao(%s)", (_resumo(token),)).fetchone()
    if not linha:
        raise HTTPException(status_code=401, headers={"WWW-Authenticate": "Bearer"})
    if linha["desligada"]:
        # O agente devolve o que mudou na máquina e para.
        raise HTTPException(status_code=410, detail="Esta máquina foi desligada no Den.")
    return {"organizacao_id": linha["organizacao_id"], "estacao_id": linha["estacao_id"], "estacao": linha["nome"], "plataforma": linha["plataforma"],
            "identidade_id": None, "nome": f"agente em {linha['nome']}"}


class Registro(BaseModel):
    chave: str = Field(min_length=10, max_length=200)
    nome: str = Field(min_length=1, max_length=100)
    sistema: str = Field(default="", max_length=200)
    versao: str = Field(default="", max_length=40)
    credencial_atual: str | None = Field(default=None, max_length=200)
    plataforma: str = Field(default="linux", pattern=r"^(linux|macos|windows)$")


@rotas.post("/api/v1/epm/registrar", status_code=201)
def registrar(dados: Registro, request: Request):
    if not dados.chave.startswith(PREFIXO_DA_CHAVE):
        raise HTTPException(status_code=401, detail="Chave de instalação inválida.")
    if not NOME_DE_ESTACAO.match(dados.nome):
        raise HTTPException(status_code=422, detail="Nome de máquina inválido.")
    with request.app.state.banco.connection() as con:
        chave = con.execute("SELECT * FROM den_chave_de_instalacao(%s)", (_resumo(dados.chave),)).fetchone()
    if not chave:
        raise HTTPException(status_code=401, detail="Chave de instalação inválida, vencida ou revogada.")
    credencial = PREFIXO_DA_ESTACAO + secrets.token_urlsafe(32)
    with _da_estacao(request, chave) as con:
        # Reinstalar na mesma máquina substitui o registro antigo, mas só com a credencial dele: com só a chave de
        # instalação, alguém tomaria o nome de outra máquina e faria o agente dela se desligar.
        existente = con.execute("SELECT id, resumo FROM estacoes WHERE nome = %s AND desligada_em IS NULL FOR UPDATE", (dados.nome,)).fetchone()
        if existente and not (dados.credencial_atual and secrets.compare_digest(_resumo(dados.credencial_atual), existente["resumo"])):
            raise HTTPException(status_code=409, detail="Já existe uma máquina com este nome no Den. Para reinstalar nela, rode o instalar na própria "
                                                        "máquina (o agente prova quem é), ou desligue a antiga na console antes.")
        antiga = con.execute("""UPDATE estacoes SET desligada_em = now(), desligada_por = 'Den: reinstalação'
                                 WHERE id = %s RETURNING id""", (existente["id"],)).fetchone() if existente else None
        linha = con.execute("""INSERT INTO estacoes (organizacao_id, nome, sistema, versao_do_agente, resumo, chave_id, contato_em, plataforma)
                               VALUES (%s, %s, %s, %s, %s, %s, now(), %s) RETURNING id""",
                            (chave["organizacao_id"], dados.nome, dados.sistema or None, dados.versao or None, _resumo(credencial),
                             chave["chave_id"], dados.plataforma)).fetchone()
        con.execute("UPDATE chaves_de_instalacao SET usos = usos + 1 WHERE id = %s", (chave["chave_id"],))
        auditar(con, request, {"organizacao_id": chave["organizacao_id"], "identidade_id": None, "nome": f"agente em {dados.nome}"},
                "elevacao.estacao_registrada", "estacao", linha["id"],
                {"estacao": dados.nome, "plataforma": dados.plataforma, "sistema": dados.sistema, "versao": dados.versao, "substitui": str(antiga["id"]) if antiga else None})
    return {"estacao_id": linha["id"], "credencial": credencial}


@rotas.get("/api/v1/epm/politica")
def politica_da_estacao(request: Request, estacao=Depends(estacao_atual)):
    """O que o agente escreve no sudo desta máquina. Ele confere de novo cada comando antes de escrever."""
    with _da_estacao(request, estacao) as con:
        politica = _politica(con, estacao["organizacao_id"])
        modo = con.execute("SELECT coalesce(modo, %s) AS modo FROM estacoes WHERE id = %s", (politica["modo"], estacao["estacao_id"])).fetchone()["modo"]
        regras = [{"id": str(r["id"]), "nome": r["nome"], "usuarios": r["usuarios"], "comando": r["comando"], "subprocessos": r["subprocessos"]}
                  for r in con.execute("SELECT id, nome, usuarios, comando, estacoes, subprocessos FROM regras_de_elevacao WHERE ativa AND acao = 'elevar' ORDER BY nome")
                  if fnmatch.fnmatchcase(estacao["estacao"], r["estacoes"]) and e_do_windows(r["comando"]) == (estacao["plataforma"] == "windows")]
        concessoes = [{"id": str(p["id"]), "usuario": p["usuario"], "comando": p["comando"], "ate": p["valido_ate"].astimezone(UTC).strftime("%Y%m%d%H%M%SZ"),
                       "ate_iso": p["valido_ate"].astimezone(UTC).isoformat()}
                      for p in con.execute("""SELECT id, usuario, comando, valido_ate FROM pedidos_de_elevacao
                                               WHERE estacao_id = %s AND estado = 'aprovado' AND valido_ate > now() ORDER BY pedido_em""",
                                           (estacao["estacao_id"],))]
    return {"estacao": estacao["estacao"], "plataforma": estacao["plataforma"], "modo": modo, "excecoes": politica["excecoes"], "regras": regras, "concessoes": concessoes,
            "intervalo": SEGUNDOS_ENTRE_VOLTAS}


class Evento(BaseModel):
    chave: str = Field(min_length=8, max_length=80)
    momento: datetime
    usuario: str = Field(min_length=1, max_length=64)
    comando: str = Field(min_length=1, max_length=2000)
    resultado: str = Field(pattern=r"^(permitido|negado)$")
    origem: str | None = Field(default=None, pattern=r"^(regra|pedido|excecao|fora)$")
    origem_id: UUID | None = None
    motivo: str | None = Field(default=None, max_length=300)


class Relato(BaseModel):
    sistema: str = Field(default="", max_length=200)
    versao: str = Field(default="", max_length=40)
    aplicada: str | None = Field(default=None, max_length=80)
    erro: str | None = Field(default=None, max_length=1000)
    administradores: list[str] = Field(default_factory=list, max_length=500)
    removidos: list[str] = Field(default_factory=list, max_length=500)
    eventos: list[Evento] = Field(default_factory=list, max_length=500)


@rotas.post("/api/v1/epm/relato")
def relato(dados: Relato, request: Request, estacao=Depends(estacao_atual)):
    """A volta do agente: quem tem sudo, de quem ele tirou, se a regra entrou, e os usos do sudo desde a última vez."""
    novos = 0
    with _da_estacao(request, estacao) as con:
        anterior = con.execute("SELECT administradores, removidos, erro FROM estacoes WHERE id = %s", (estacao["estacao_id"],)).fetchone()
        con.execute("""UPDATE estacoes SET sistema = coalesce(nullif(%s, ''), sistema), versao_do_agente = coalesce(nullif(%s, ''), versao_do_agente),
                              aplicada = %s, erro = %s, administradores = %s, removidos = %s, contato_em = now() WHERE id = %s""",
                    (dados.sistema, dados.versao, dados.aplicada, dados.erro, Jsonb(sorted(set(dados.administradores))),
                     Jsonb(sorted(set(dados.removidos))), estacao["estacao_id"]))
        tirados = sorted(set(dados.removidos) - set(anterior["removidos"]))
        devolvidos = sorted(set(anterior["removidos"]) - set(dados.removidos))
        if tirados or devolvidos:
            auditar(con, request, estacao, "elevacao.sudo_permanente", "estacao", estacao["estacao_id"],
                    {"estacao": estacao["estacao"], "tirado_de": tirados, "devolvido_a": devolvidos})
        if dados.erro and dados.erro != anterior["erro"]:
            auditar(con, request, estacao, "elevacao.erro_no_agente", "estacao", estacao["estacao_id"], {"estacao": estacao["estacao"], "erro": dados.erro})
        for e in dados.eventos:
            # O agente diz qual pedido valeu; o Den só aceita pedido desta máquina.
            origem_id = e.origem_id
            if e.origem == "pedido" and origem_id and not con.execute(
                    "SELECT 1 FROM pedidos_de_elevacao WHERE id = %s AND estacao_id = %s", (origem_id, estacao["estacao_id"])).fetchone():
                origem_id = None
            if e.origem == "regra" and origem_id and not con.execute("SELECT 1 FROM regras_de_elevacao WHERE id = %s", (origem_id,)).fetchone():
                origem_id = None
            linha = con.execute(
                """INSERT INTO eventos_de_elevacao (organizacao_id, estacao_id, chave, ocorrido_em, usuario, comando, resultado, origem, origem_id, motivo)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) ON CONFLICT (estacao_id, chave) DO NOTHING RETURNING id""",
                (estacao["organizacao_id"], estacao["estacao_id"], e.chave, e.momento, e.usuario, e.comando, e.resultado,
                 e.origem if e.resultado == "permitido" else None, origem_id, e.motivo)).fetchone()
            if linha:
                novos += 1
                auditar(con, request, {**estacao, "nome": f"{e.usuario} em {estacao['estacao']}"},
                        "elevacao.usada" if e.resultado == "permitido" else "elevacao.recusada", "estacao", estacao["estacao_id"],
                        {"estacao": estacao["estacao"], "usuario": e.usuario, "comando": e.comando, "origem": e.origem, "motivo": e.motivo,
                         "ocorrido_em": e.momento.isoformat()})
    return {"recebidos": novos}


class PedidoDaMaquina(BaseModel):
    usuario: str = Field(min_length=1, max_length=40)
    grupos: list[str] = Field(default_factory=list, max_length=100)
    comando: str = Field(min_length=2, max_length=400)
    motivo: str = Field(min_length=3, max_length=1000)


@rotas.post("/api/v1/epm/pedidos")
def pedir(dados: PedidoDaMaquina, request: Request, estacao=Depends(estacao_atual)):
    """A pessoa pede pela máquina (den-elevar). O agente diz quem é ela pela conta que abriu a conexão, não pelo que ela digita."""
    windows = estacao["plataforma"] == "windows"
    if not (USUARIO_WINDOWS if windows else USUARIO).match(dados.usuario):
        raise HTTPException(status_code=422, detail="Conta inválida.")
    if dados.usuario == "root" or dados.usuario.lower() in ("system", "administrator", "administrador"):
        raise HTTPException(status_code=422, detail="Quem já é administrador da máquina não precisa pedir.")
    try:
        comando = normalizar_comando_windows(dados.comando, curingas=False) if windows else normalizar_comando(dados.comando, curingas=False)
    except ValueError as erro:
        raise HTTPException(status_code=422, detail=str(erro)) from None
    if windows != e_do_windows(comando):
        raise HTTPException(status_code=422, detail="Este comando não é desta máquina.")
    if abre_shell(comando):
        raise HTTPException(status_code=422, detail="Este programa abre um shell (ou roda qualquer outro) como administrador. Para isso, use o bastion "
                                                    "do Den, com a sessão gravada.")
    if windows and not comando.lower().startswith(PASTAS_DO_WINDOWS):
        raise HTTPException(status_code=422, detail="O programa precisa estar numa pasta do sistema (C:\\Windows\\System32, C:\\Program Files...): "
                                                    "um programa numa pasta sua você poderia trocar depois de aprovado.")
    if not windows and not comando.startswith(PASTAS_DO_SISTEMA):
        raise HTTPException(status_code=422, detail="O programa precisa estar numa pasta do sistema (/usr/bin, /usr/sbin, /usr/local/bin...): "
                                                    "um programa na sua pasta você poderia trocar depois de aprovado.")
    with _da_estacao(request, estacao) as con:
        negada = _regra_que_vale(con, estacao["estacao"], dados.usuario, dados.grupos, comando, "negar")
        if negada:
            raise HTTPException(status_code=403, detail=f"A política proíbe este comando (regra {negada['nome']}).")
        liberada = _regra_que_vale(con, estacao["estacao"], dados.usuario, dados.grupos, comando, "elevar")
        if liberada:
            raise HTTPException(status_code=409, detail=f"Este comando já é liberado pela regra {liberada['nome']}: rode com "
                                                        + ("den-elevar." if windows else "sudo."))
        aberto = con.execute("""SELECT id, estado, valido_ate FROM pedidos_de_elevacao
                                 WHERE estacao_id = %s AND usuario = %s AND comando = %s AND estado IN ('pendente', 'aprovado')""",
                             (estacao["estacao_id"], dados.usuario, comando)).fetchone()
        if aberto:
            return aberto
        linha = con.execute("""INSERT INTO pedidos_de_elevacao (organizacao_id, estacao_id, usuario, comando, motivo)
                               VALUES (%s, %s, %s, %s, %s) RETURNING id, estado, valido_ate""",
                            (estacao["organizacao_id"], estacao["estacao_id"], dados.usuario, comando, dados.motivo.strip())).fetchone()
        auditar(con, request, {**estacao, "nome": f"{dados.usuario} em {estacao['estacao']}"}, "elevacao.pedida", "pedido_de_elevacao", linha["id"],
                {"estacao": estacao["estacao"], "usuario": dados.usuario, "comando": comando, "motivo": dados.motivo})
    return linha


@rotas.get("/api/v1/epm/pedidos/{pedido_id}")
def ver_pedido(pedido_id: UUID, request: Request, estacao=Depends(estacao_atual)):
    with _da_estacao(request, estacao) as con:
        linha = con.execute("""SELECT id, usuario, comando, estado, valido_ate, decidido_por, motivo_da_decisao FROM pedidos_de_elevacao
                                WHERE id = %s AND estacao_id = %s""", (pedido_id, estacao["estacao_id"])).fetchone()
    if not linha:
        raise HTTPException(status_code=404)
    return linha
