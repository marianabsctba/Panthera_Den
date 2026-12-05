"""Análise de sessão em tempo real: acompanha as sessões do bastion e aplica as regras de risco.

    DEN_ENV=/opt/panthera-den/.env python -m den_trabalhador.analista

A cada poucos segundos lê o que é novo em cada sessão aberta (e nas que acabaram de fechar):
- terminal (SSH): o que apareceu na tela, linha a linha. O que a pessoa digita e não aparece (senha de sudo) fica de
  fora, como na gravação;
- banco: cada consulta;
- cluster: cada chamada à API, como "MÉTODO caminho".
Cada linha passa pelas regras da organização (as de fábrica que ela não desligou e as dela). A regra que bate vira
um evento da sessão, com o trecho e o momento na gravação, e a ação dela: alertar, derrubar a sessão na hora, ou
derrubar e revogar o acesso. O analista lê depois que a coisa aconteceu: derruba em segundos, mas não impede o comando.
"""

import base64
import json
import logging
import os
import re
import signal
import time
from datetime import UTC, datetime, timedelta

from psycopg.types.json import Jsonb

from den_trabalhador import bastion, comum
from den_trabalhador.expirador import _avisar_retirada

INTERVALO = 3
# Sessão que fechou há mais que isto e nunca foi vista não é analisada: é de antes do analista existir.
MINUTOS_DE_FOLGA = 10
TAMANHO_DA_LINHA = 2000
# O terminal mostra o mesmo comando mais de uma vez (o que se digitou, a linha com o prompt, a saída): a mesma regra
# na mesma sessão a menos disto de distância é um alerta só.
SEGUNDOS_DO_MESMO_ALERTA = 2
log = logging.getLogger("den_analista")
parar = False

ESCAPES = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)|\x1b[@-Z\\-_]")
PESO = {"alertar": 0, "encerrar": 1, "encerrar_e_revogar": 2}
FEITO = {"alertar": "alertou", "encerrar": "encerrou", "encerrar_e_revogar": "encerrou_e_revogou"}


def limpar(texto):
    """O texto do terminal como a pessoa leu: sem cores nem comandos de tela, com o apagar aplicado."""
    texto = ESCAPES.sub("", texto).replace("\r", "")
    saida = []
    for c in texto:
        if c == "\b":
            if saida:
                saida.pop()
        elif c == "\n" or c == "\t" or c >= " ":
            saida.append(c)
    return "".join(saida)


# ------------------------------------------------------------------ o que é novo em cada sessão

def novas_linhas_do_terminal(portao, gravacao_id, posicao, resto):
    """(linhas completas novas com o momento, nova posição, resto incompleto). A posição conta eventos da gravação."""
    r = portao._pedir("GET", f"/recordings/{gravacao_id}/data")
    eventos = [l for l in r.text.splitlines() if l.strip()]
    linhas, momento = [], 0.0
    for bruto in eventos[posicao:]:
        item = json.loads(bruto)
        if "data" not in item or str(item.get("stream", "Output")).lower() not in ("output", "error", "1", "2"):
            continue
        momento = float(item.get("time", momento))
        resto += base64.b64decode(item["data"]).decode("utf-8", "replace")
        if "\n" in resto:
            partes = resto.split("\n")
            resto = partes.pop()
            linhas += [(momento, limpar(p)) for p in partes]
    # Linha sem fim que cresceu demais (uma saída enorme sem quebra) é analisada assim mesmo.
    if len(resto) > TAMANHO_DA_LINHA:
        linhas.append((momento, limpar(resto)))
        resto = ""
    return linhas, len(eventos), resto[-TAMANHO_DA_LINHA:]


def novas_linhas_em_ndjson(texto, posicao, campo):
    itens = [json.loads(l) for l in texto.splitlines() if l.strip()]
    return [(i["t"], campo(i)) for i in itens[posicao:]], len(itens)


# ------------------------------------------------------------------ regras e ações

def regras_da_organizacao(con, organizacao_id):
    linhas = con.execute(
        """SELECT r.id, r.nome, r.onde, r.padrao, r.gravidade, r.acao FROM regras_de_sessao r
            WHERE r.ativa AND (r.organizacao_id = %s
                  OR (r.organizacao_id IS NULL AND NOT EXISTS (SELECT 1 FROM regras_desligadas d WHERE d.organizacao_id = %s AND d.regra_id = r.id)))""",
        (organizacao_id, organizacao_id)).fetchall()
    regras = []
    for r in linhas:
        try:
            regras.append({**r, "expressao": re.compile(r["padrao"], re.IGNORECASE | re.DOTALL | re.MULTILINE)})
        except re.error:
            log.error("regra %s com padrão inválido", r["nome"])
    return regras


def revogar(con, recurso, email, regra):
    """Revoga os acessos vigentes da pessoa àquele recurso, e avisa o motor e o bastion, como a revogação da console."""
    concessoes = con.execute(
        """UPDATE concessoes c SET revogada_em = now(), motivo_da_revogacao = %s
             FROM direitos d, identidades i
            WHERE d.id = c.direito_id AND i.id = c.identidade_id AND d.recurso_id = %s AND i.organizacao_id = %s
              AND lower(i.email) = lower(%s) AND c.revogada_em IS NULL
           RETURNING c.id, c.organizacao_id, c.identidade_id, c.direito_id""",
        (f"análise de sessão: {regra}", recurso["id"], recurso["organizacao_id"], email or "")).fetchall()
    for c in concessoes:
        _avisar_retirada(con, c, "Den: análise de sessão", "acesso.revogado", {"motivo": f"análise de sessão: {regra}"})
    return len(concessoes)


def avaliar(con, portao, sessao, recurso, onde, linhas, regras):
    """Passa as linhas pelas regras, grava os eventos e toma a ação mais forte. Devolve se derrubou a sessão."""
    vistos = [(e["regra_id"], float(e["momento"])) for e in con.execute(
        "SELECT regra_id, momento FROM eventos_de_sessao WHERE sessao_id = %s", (sessao["id"],)).fetchall()]
    achados = []
    for momento, linha in linhas:
        linha = linha.strip()[:TAMANHO_DA_LINHA]
        if not linha:
            continue
        for regra in regras:
            # Linha gigante (um cat de arquivo binário) não precisa ser lida inteira para achar um comando.
            if regra["onde"] != onde or not regra["expressao"].search(linha[:4000]):
                continue
            if any(r == regra["id"] and abs(m - momento) <= SEGUNDOS_DO_MESMO_ALERTA for r, m in vistos):
                continue
            vistos.append((regra["id"], momento))
            achados.append((momento, linha, regra))
    if not achados:
        return False
    acao = max((r["acao"] for _, _, r in achados), key=PESO.get)
    revogados = 0
    if acao != "alertar":
        portao.encerrar(sessao["id"])
        if acao == "encerrar_e_revogar":
            revogados = revogar(con, recurso, sessao.get("username"), next(r["nome"] for _, _, r in achados if r["acao"] == acao))
    for momento, linha, regra in achados:
        con.execute(
            """INSERT INTO eventos_de_sessao (organizacao_id, sessao_id, recurso_id, pessoa, protocolo, regra_id, regra, gravidade, trecho, momento, acao)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
            (recurso["organizacao_id"], sessao["id"], recurso["id"], sessao.get("username"), sessao.get("protocol"), regra["id"], regra["nome"],
             regra["gravidade"], linha[:300], round(momento, 3), FEITO[acao]))
        con.execute("""INSERT INTO auditoria (organizacao_id, ator, acao, alvo_tipo, alvo_id, dados)
                       VALUES (%s, 'Den: análise de sessão', 'sessao.alerta', 'sessao_do_bastion', %s, %s)""",
                    (recurso["organizacao_id"], sessao["id"],
                     Jsonb({"pessoa": sessao.get("username"), "recurso_id": str(recurso["id"]), "regra": regra["nome"], "gravidade": regra["gravidade"],
                            "trecho": linha[:300], "momento": round(momento, 3)})))
    if acao != "alertar":
        con.execute("""INSERT INTO auditoria (organizacao_id, ator, acao, alvo_tipo, alvo_id, dados)
                       VALUES (%s, 'Den: análise de sessão', 'sessao.derrubada', 'sessao_do_bastion', %s, %s)""",
                    (recurso["organizacao_id"], sessao["id"],
                     Jsonb({"pessoa": sessao.get("username"), "recurso_id": str(recurso["id"]), "acao": acao, "acessos_revogados": revogados,
                            "regras": sorted({r["nome"] for _, _, r in achados if r["acao"] != "alertar"})})))
        log.warning("sessão %s de %s derrubada pela análise (%s)", sessao["id"], sessao.get("username"), acao)
    return acao != "alertar"


# ------------------------------------------------------------------ a volta

def _fontes(portao, sessao):
    """As partes da sessão que o analista lê, cada uma com a chave de onde ele parou."""
    protocolo = sessao.get("protocol")
    if protocolo in ("PostgreSQL", "MySQL"):
        return [("banco", f"consultas:{sessao['id']}", None)]
    gravacoes = portao.gravacoes(sessao["id"])
    if protocolo == "Kubernetes":
        return [("cluster", f"cluster:{sessao['id']}", gravacoes)]
    return [("terminal", f"terminal:{g['id']}", g["id"]) for g in gravacoes if g["kind"] == "Terminal"]


def analisar_sessao(banco, portao, sessao, recurso, regras):
    fechada = bool(sessao.get("ended"))
    derrubada = False
    for onde, chave, origem in _fontes(portao, sessao):
        with banco.connection() as con, con.transaction():
            con.execute("INSERT INTO analises (chave, sessao_id) VALUES (%s, %s) ON CONFLICT DO NOTHING", (chave, sessao["id"]))
            estado = con.execute("SELECT posicao, resto, concluida FROM analises WHERE chave = %s FOR UPDATE SKIP LOCKED", (chave,)).fetchone()
            if not estado or estado["concluida"]:
                continue
            resto = estado["resto"]
            if onde == "terminal":
                linhas, posicao, resto = novas_linhas_do_terminal(portao, origem, estado["posicao"], resto)
                if fechada and resto:
                    linhas.append((0.0 if not linhas else linhas[-1][0], limpar(resto)))
                    resto = ""
            elif onde == "banco":
                linhas, posicao = novas_linhas_em_ndjson(portao.consultas_da_sessao(sessao["id"], sessao["started"]), estado["posicao"],
                                                         lambda i: i["consulta"])
            else:
                linhas, posicao = novas_linhas_em_ndjson(portao.chamadas_ao_cluster(origem, sessao["started"]), estado["posicao"],
                                                         lambda i: f"{i['metodo']} {i['caminho']}")
            if not derrubada and linhas:
                derrubada = avaliar(con, portao, sessao, recurso, onde, linhas, regras)
            con.execute("UPDATE analises SET posicao = %s, resto = %s, concluida = %s, atualizada_em = now() WHERE chave = %s",
                        (posicao, resto, fechada, chave))


def uma_volta(banco, portao):
    with banco.connection() as con:
        recursos = {f"den-{r['id']}": r for r in con.execute("SELECT id, organizacao_id FROM recursos WHERE alvo_host IS NOT NULL").fetchall()}
    limite = datetime.now(UTC) - timedelta(minutes=MINUTOS_DE_FOLGA)
    regras_por_organizacao = {}
    vistas = 0
    for sessao in portao.sessoes(limite=200):
        if sessao.get("ended") and datetime.fromisoformat(sessao["ended"]) < limite:
            continue
        nomes = [(t.get("target") or {}).get("name") for t in sessao.get("target_sessions", [])]
        recurso = next((recursos[n] for n in nomes if n in recursos), None)
        if not recurso:
            continue
        if recurso["organizacao_id"] not in regras_por_organizacao:
            with banco.connection() as con:
                regras_por_organizacao[recurso["organizacao_id"]] = regras_da_organizacao(con, recurso["organizacao_id"])
        try:
            analisar_sessao(banco, portao, sessao, recurso, regras_por_organizacao[recurso["organizacao_id"]])
            vistas += 1
        except Exception:
            log.exception("análise da sessão %s falhou", sessao["id"])
    return vistas


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    valores = comum.ler_env()
    banco = comum.banco(valores, "den_trabalhador", "DEN_TRABALHADOR_SENHA")
    portao = bastion.Bastion.do_env(valores)

    def encerrar(*_):
        global parar
        parar = True
    signal.signal(signal.SIGTERM, encerrar)
    signal.signal(signal.SIGINT, encerrar)
    log.info("analista ligado (pid %d)", os.getpid())
    while not parar:
        try:
            uma_volta(banco, portao)
        except Exception:
            log.exception("volta do analista falhou")
        time.sleep(INTERVALO)
    banco.close()


if __name__ == "__main__":
    main()
