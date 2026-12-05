"""Entrega a trilha de auditoria às integrações da organização: SIEM, webhook e o ITSM.

    DEN_ENV=/opt/panthera-den/.env python -m den_trabalhador.integrador

Cada integração guarda até onde da trilha já recebeu (a posição, que a trilha encadeada numera sem buraco). Entrega na
ordem, pelo menos uma vez: se o destino cai, a integração espera um pouco mais a cada falha e continua de onde parou,
sem perder nada. Cada evento leva o resumo dele e o do anterior, para o SIEM conferir a cadeia.
- siem_syslog: CEF dentro de syslog (RFC 5424), por TCP, com TLS quando pedido; o tamanho vai antes de cada mensagem.
- siem_http: JSON (uma lista por entrega, com token Bearer) ou o coletor HTTP do Splunk (HEC).
- webhook: JSON assinado com HMAC-SHA256 no cabeçalho X-Den-Assinatura.
- jira e servicenow: escreve no chamado do pedido o que aconteceu com aquele acesso.
"""

import hashlib
import hmac
import json
import logging
import os
import signal
import socket
import ssl
import time
from datetime import UTC, datetime

import httpx

from den_trabalhador import cofre, comum, destinos, itsm

INTERVALO = 2
LOTE = 200
log = logging.getLogger("den_integrador")
parar = False

GRAVIDADE_CEF = {"sessao.derrubada": 9, "sessao.alerta": 7, "senha.revelada": 6, "acesso.revogado": 5, "credencial.troca_falhou": 6,
                 "descoberta.falhou": 4, "identidade.estado": 5}
# O que vai para o chamado, e como se lê.
NO_CHAMADO = {
    "pedido.criado": "Pedido de acesso aberto no Panthera Den",
    "pedido.aprovado": "Pedido de acesso aprovado",
    "pedido.negado": "Pedido de acesso negado",
    "acesso.concedido": "Acesso concedido",
    "acesso.revogado": "Acesso revogado",
    "acesso.vencido": "Acesso encerrado pelo prazo",
    "sessao.alerta": "Alerta na sessão",
    "sessao.derrubada": "Sessão derrubada pela análise",
}


def evento(linha):
    return {
        "organizacao": str(linha["organizacao_id"]), "posicao": linha["posicao"], "ocorrido_em": linha["ocorrido_em"].astimezone(UTC).isoformat(),
        "ator": linha["ator"], "ator_id": str(linha["ator_id"]) if linha["ator_id"] else None, "acao": linha["acao"],
        "alvo_tipo": linha["alvo_tipo"], "alvo_id": linha["alvo_id"], "dados": linha["dados"], "origem": str(linha["origem"]) if linha["origem"] else None,
        "hash": linha["hash"].hex(), "hash_anterior": linha["hash_anterior"].hex(),
    }


# ------------------------------------------------------------------ SIEM e webhook

def _cef(texto, cabecalho=False):
    texto = str(texto).replace("\\", "\\\\")
    return texto.replace("|", "\\|") if cabecalho else texto.replace("=", "\\=").replace("\n", "\\n").replace("\r", "")


def em_syslog(e):
    """Uma linha de syslog (RFC 5424) com o evento em CEF, que os SIEM leem sem configurar nada."""
    extensao = " ".join(f"{k}={_cef(v)}" for k, v in (
        ("rt", e["ocorrido_em"]), ("suser", e["ator"]), ("act", e["acao"]), ("cs1Label", "posicao"), ("cs1", e["posicao"]),
        ("cs2Label", "hash"), ("cs2", e["hash"]), ("cs3Label", "organizacao"), ("cs3", e["organizacao"]),
        ("src", e["origem"] or ""), ("msg", json.dumps({"alvo_tipo": e["alvo_tipo"], "alvo_id": e["alvo_id"], "dados": e["dados"]}, ensure_ascii=False))))
    cef = f"CEF:0|Panthera|Den|1.0|{_cef(e['acao'], True)}|{_cef(e['acao'], True)}|{GRAVIDADE_CEF.get(e['acao'], 3)}|{extensao}"
    # PRI 110 = facility 13 (log audit) e severidade 6 (informativo).
    return f"<110>1 {e['ocorrido_em']} {socket.gethostname()} panthera-den - {e['acao']} - {cef}"


def _conferir(motivo):
    # Conferido de novo a cada entrega: o nome pode passar a resolver para dentro depois de aceito.
    if motivo:
        raise PermissionError(motivo)


def entregar_syslog(config, eventos):
    _conferir(destinos.conferir_host(config["host"], int(config["porta"])))
    with socket.create_connection((config["host"], int(config["porta"])), timeout=10) as conexao:
        if config.get("tls"):
            contexto = ssl.create_default_context()
            conexao = contexto.wrap_socket(conexao, server_hostname=config["host"])
        for e in eventos:
            mensagem = em_syslog(e).encode()
            conexao.sendall(f"{len(mensagem)} ".encode() + mensagem)


def entregar_http(config, segredo, eventos):
    _conferir(destinos.conferir_url(config["endereco"]))
    if config.get("formato") == "splunk_hec":
        corpo = "".join(json.dumps({"time": datetime.fromisoformat(e["ocorrido_em"]).timestamp(), "source": "panthera-den",
                                    "sourcetype": "panthera:den:auditoria", "event": e}, ensure_ascii=False) for e in eventos)
        cabecalhos = {"Authorization": f"Splunk {segredo}", "Content-Type": "application/json"}
    else:
        corpo = json.dumps(eventos, ensure_ascii=False)
        cabecalhos = {"Content-Type": "application/json", **({"Authorization": f"Bearer {segredo}"} if segredo else {})}
    httpx.post(config["endereco"], content=corpo.encode(), headers=cabecalhos, timeout=15).raise_for_status()


def entregar_webhook(config, segredo, eventos):
    _conferir(destinos.conferir_url(config["endereco"]))
    corpo = json.dumps(eventos, ensure_ascii=False).encode()
    assinatura = hmac.new(segredo.encode(), corpo, hashlib.sha256).hexdigest()
    httpx.post(config["endereco"], content=corpo, timeout=15, headers={
        "Content-Type": "application/json", "X-Den-Assinatura": f"sha256={assinatura}", "X-Den-Posicao": str(eventos[-1]["posicao"])}).raise_for_status()


# ------------------------------------------------------------------ chamados

def chamado_do_evento(con, linha):
    """O chamado do pedido que deu origem ao que aconteceu, se houver."""
    dados = linha["dados"] or {}
    if linha["alvo_tipo"] == "pedido":
        achado = con.execute("SELECT chamado FROM pedidos WHERE id = %s::uuid", (linha["alvo_id"],)).fetchone()
    elif linha["alvo_tipo"] == "concessao":
        achado = con.execute("""SELECT p.chamado FROM concessoes c JOIN pedidos p ON p.id = c.pedido_id WHERE c.id = %s::uuid""",
                             (linha["alvo_id"],)).fetchone()
    elif linha["acao"] in ("sessao.alerta", "sessao.derrubada") and dados.get("recurso_id"):
        achado = con.execute(
            """SELECT p.chamado FROM concessoes c JOIN pedidos p ON p.id = c.pedido_id JOIN direitos d ON d.id = c.direito_id
                 JOIN identidades i ON i.id = c.identidade_id
                WHERE i.organizacao_id = %s AND lower(i.email) = lower(%s) AND d.recurso_id = %s::uuid AND p.chamado IS NOT NULL
                ORDER BY c.inicio DESC LIMIT 1""", (linha["organizacao_id"], dados.get("pessoa") or "", dados["recurso_id"])).fetchone()
    else:
        return None
    return achado["chamado"] if achado else None


def texto_do_chamado(linha):
    dados = linha["dados"] or {}
    partes = [f"{NO_CHAMADO[linha['acao']]} por {linha['ator']} em {linha['ocorrido_em'].astimezone(UTC):%d/%m/%Y %H:%M} UTC."]
    for chave, rotulo in (("motivo", "Motivo"), ("horas", "Horas pedidas"), ("expira_em", "Vale até"), ("regra", "Regra"),
                          ("trecho", "O que aconteceu"), ("gravidade", "Gravidade"), ("acao", "Ação")):
        if dados.get(chave) not in (None, ""):
            partes.append(f"{rotulo}: {dados[chave]}")
    partes.append(f"Trilha de auditoria do Panthera Den, posição {linha['posicao']}.")
    return "\n".join(partes)


class EntregaParcial(Exception):
    """Parte do lote foi entregue: a próxima tentativa continua depois dela, sem escrever duas vezes no chamado."""

    def __init__(self, posicao, erro):
        super().__init__(str(erro))
        self.posicao = posicao


def entregar_chamados(con, cliente, linhas):
    """Escreve nos chamados, na ordem. Devolve a posição do último evento resolvido; se um chamado falha, para ali."""
    feita = None
    for linha in linhas:
        if linha["acao"] in NO_CHAMADO and not (linha["acao"] == "sessao.alerta" and (linha["dados"] or {}).get("gravidade") not in ("alta", "critica")):
            chamado = chamado_do_evento(con, linha)
            if chamado:
                try:
                    cliente.comentar(chamado, texto_do_chamado(linha))
                except Exception as erro:
                    raise EntregaParcial(feita, erro) from erro
        feita = linha["posicao"]
    return feita


def explicar(erro):
    """O motivo da falha como quem administra entende."""
    if isinstance(erro, EntregaParcial) and erro.__cause__:
        erro = erro.__cause__
    if isinstance(erro, httpx.HTTPStatusError):
        return f"o destino respondeu {erro.response.status_code} em {erro.request.url.path}"
    if isinstance(erro, ssl.SSLError):
        return f"o certificado do destino não confere: {erro.reason or erro}"
    if isinstance(erro, PermissionError):
        return str(erro)
    if isinstance(erro, (httpx.ConnectError, httpx.TimeoutException, OSError)):
        return "não foi possível falar com o destino"
    return str(erro)[:400]


# ------------------------------------------------------------------ a volta

def uma_volta(banco, cofre_):
    entregues = 0
    while True:
        with banco.connection() as con, con.transaction():
            integracao = con.execute("""SELECT * FROM integracoes WHERE ativa AND proxima_em <= now() ORDER BY proxima_em
                                         LIMIT 1 FOR UPDATE SKIP LOCKED""").fetchone()
            if not integracao:
                return entregues
            linhas = con.execute("""SELECT * FROM auditoria WHERE organizacao_id = %s AND posicao > %s ORDER BY posicao LIMIT %s""",
                                 (integracao["organizacao_id"], integracao["posicao"], LOTE)).fetchall()
            if not linhas:
                con.execute("UPDATE integracoes SET proxima_em = now() + interval '2 seconds' WHERE id = %s", (integracao["id"],))
                continue
            ultima = integracao["posicao"]
            try:
                guardado = cofre_.ler(str(integracao["organizacao_id"]), str(integracao["id"]), pasta=cofre.PASTA_DE_INTEGRACOES) or {}
                segredo = guardado.get("senha", "")
                eventos = [evento(l) for l in linhas]
                tipo, config = integracao["tipo"], integracao["config"]
                if tipo == "siem_syslog":
                    entregar_syslog(config, eventos)
                elif tipo == "siem_http":
                    entregar_http(config, segredo, eventos)
                elif tipo == "webhook":
                    entregar_webhook(config, segredo, eventos)
                else:
                    ultima = entregar_chamados(con, itsm.cliente(integracao, segredo), linhas) or ultima
                if tipo != "jira" and tipo != "servicenow":
                    ultima = linhas[-1]["posicao"]
                con.execute("""UPDATE integracoes SET posicao = %s, falhas = 0, ultimo_erro = NULL, ultimo_envio_em = now(), proxima_em = now()
                                WHERE id = %s""", (ultima, integracao["id"]))
                entregues += len(linhas)
            except Exception as erro:
                falhas = integracao["falhas"] + 1
                parcial = erro.posicao if isinstance(erro, EntregaParcial) and erro.posicao else integracao["posicao"]
                con.execute("""UPDATE integracoes SET posicao = %s, falhas = %s, ultimo_erro = %s, proxima_em = now() + make_interval(secs => %s)
                                WHERE id = %s""", (parcial, falhas, explicar(erro), min(5 * 2 ** min(falhas, 7), 600), integracao["id"]))
                log.warning("integração %s falhou (%d): %s", integracao["nome"], falhas, erro)


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    valores = comum.ler_env()
    destinos.liberar(valores)
    banco = comum.banco(valores, "den_trabalhador", "DEN_TRABALHADOR_SENHA")
    cofre_ = cofre.Cofre.das_integracoes(valores)

    def encerrar(*_):
        global parar
        parar = True
    signal.signal(signal.SIGTERM, encerrar)
    signal.signal(signal.SIGINT, encerrar)
    log.info("integrador ligado (pid %d)", os.getpid())
    while not parar:
        try:
            uma_volta(banco, cofre_)
        except Exception:
            log.exception("volta do integrador falhou")
        time.sleep(INTERVALO)
    banco.close()


if __name__ == "__main__":
    main()
