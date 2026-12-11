"""O que toda rota usa: configuração, sessão, permissão, transação da organização e auditoria."""

import hashlib
import os
from contextlib import contextmanager

from fastapi import Depends, HTTPException, Request
from psycopg.types.json import Jsonb

from den_api import permissoes

COOKIE = "den_sessao"
HORAS_DE_SESSAO = 10
TAMANHO_DA_PAGINA = 100


def ler_env():
    valores = {}
    with open(os.getenv("DEN_ENV", "/opt/panthera-den/.env"), encoding="utf-8") as f:
        for linha in f:
            if "=" in linha and not linha.startswith("#"):
                k, v = linha.strip().split("=", 1)
                valores[k] = v
    return valores


def resumo_do_token(token):
    return hashlib.sha256(token.encode()).hexdigest()


ALFABETO_DO_VINCULO = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
DIAS_DO_VINCULO = 7


def codigo_de_vinculo():
    """Para ligar uma conta do provedor que já existia a esta organização (migração 020). Quatro grupos de quatro, sem
    letras que se confundem: 80 bits, cinco tentativas."""
    import secrets
    bruto = "".join(secrets.choice(ALFABETO_DO_VINCULO) for _ in range(16))
    return "-".join(bruto[i:i + 4] for i in range(0, 16, 4))


def resumo_do_vinculo(codigo):
    return hashlib.sha256(codigo.strip().upper().replace(" ", "").encode()).hexdigest()


def origem(request: Request):
    # Atrás da borda, o endereço de quem chamou vem no cabeçalho que só a borda escreve.
    if request.client and request.client.host in ("127.0.0.1", "::1"):
        encaminhado = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
        if encaminhado:
            return encaminhado
    return request.client.host if request.client else None


def sessao_atual(request: Request):
    token = request.cookies.get(COOKIE)
    if not token or len(token) > 100:
        raise HTTPException(status_code=401)
    with request.app.state.banco.connection() as con:
        # Sem uso por DEN_SESSAO_OCIOSA_MINUTOS (padrão 15, o do PCI DSS 8.2.8), a sessão cai e a pessoa entra de novo.
        linha = con.execute("SELECT * FROM den_sessao(%s, %s)", (resumo_do_token(token), getattr(request.app.state, "ociosa", 15))).fetchone()
    if not linha:
        raise HTTPException(status_code=401)
    return linha


def exige(permissao):
    """Toda rota com dado declara o que pede. O teste de perfis confere cada uma."""
    def verificar(sessao=Depends(sessao_atual)):
        if not permissoes.pode(sessao["perfil"], permissao):
            raise HTTPException(status_code=403, detail="Seu perfil não permite esta ação.")
        return sessao
    verificar.permissao = permissao
    return verificar


def exige_plataforma(sessao=Depends(sessao_atual)):
    if not sessao["plataforma"]:
        raise HTTPException(status_code=403, detail="Só quem administra a instalação pode fazer isto.")
    return sessao


@contextmanager
def da_organizacao(request: Request, sessao):
    """Transação sob o RLS da organização da sessão. A definição morre com a transação."""
    with request.app.state.banco.connection() as con:
        with con.transaction():
            con.execute("SELECT set_config('den.organizacao', %s, true), set_config('den.plataforma', %s, true)",
                        (str(sessao["organizacao_id"]), "1" if sessao["plataforma"] else ""))
            yield con


def auditar(con, request: Request, sessao, acao, alvo_tipo=None, alvo_id=None, dados=None):
    """Na mesma transação da mudança: se a mudança não grava, o registro também não."""
    con.execute(
        """INSERT INTO auditoria (organizacao_id, ator_id, ator, acao, alvo_tipo, alvo_id, dados, origem)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
        (sessao["organizacao_id"], sessao["identidade_id"], sessao["nome"], acao, alvo_tipo,
         None if alvo_id is None else str(alvo_id), Jsonb(dados or {}), origem(request)))


def avisar_saida(con, organizacao_id, tipo, chave, dados):
    """Registra o que outro sistema precisa saber. O propagador entrega depois, em ordem por chave."""
    con.execute("INSERT INTO saida (organizacao_id, tipo, chave, dados) VALUES (%s, %s, %s, %s)",
                (organizacao_id, tipo, chave, Jsonb(dados)))


def chave_da_autorizacao(identidade_id, direito_id):
    return f"{identidade_id}:{direito_id}"
