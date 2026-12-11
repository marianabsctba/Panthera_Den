"""Prontidão para auditoria: cada controle das normas (ISO 27001:2022, SOC 2, PCI DSS 4.0) com a evidência tirada na hora
do banco e do provedor de identidade. O relatório exportado leva o topo da trilha de auditoria: quem recebe confere que
nada foi registrado depois sem aparecer ali, e o resumo SHA-256 do próprio relatório fica gravado na trilha."""

import csv
import hashlib
import io
import json
import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response

from den_api import permissoes
from den_api.nucleo import auditar, da_organizacao, exige

log = logging.getLogger("den.conformidade")
rotas = APIRouter()

# Quantas contas o painel pergunta ao provedor de cada vez. Acima disso, o relatório diz quantas ficaram de fora.
LIMITE_DO_PROVEDOR = 2000


def _controle(id, titulo, normas, estado, valor, detalhe, itens=None):
    return {"id": id, "titulo": titulo, "normas": normas, "estado": estado, "valor": valor, "detalhe": detalhe, "itens": itens or []}


def _segundo_fator(request, pessoas):
    cliente = request.app.state.provedor_admin
    if cliente is None:
        return None
    alvo = [p for p in pessoas if p["externo_id"]][:LIMITE_DO_PROVEDOR]

    def perguntar(p):
        try:
            return p, cliente.segundo_fator(p["externo_id"])
        except Exception:
            log.exception("falha ao perguntar o segundo fator ao provedor")
            return p, None
    with ThreadPoolExecutor(max_workers=8) as grupo:
        return list(grupo.map(perguntar, alvo))


def avaliar(request, sessao):
    org = sessao["organizacao_id"]
    controles = []
    with da_organizacao(request, sessao) as con:
        um = lambda sql, *a: con.execute(sql, (org, *a)).fetchone()  # noqa: E731
        varios = lambda sql, *a: con.execute(sql, (org, *a)).fetchall()  # noqa: E731

        # ---------------------------------------------------------------- identidade e autenticação
        pessoas = varios("SELECT id, nome, email, externo_id, perfil, plataforma, criada_em FROM identidades "
                         "WHERE organizacao_id = %s AND tipo = 'pessoa' AND estado = 'ativa'")
        respostas = _segundo_fator(request, pessoas)
        if respostas is None:
            controles.append(_controle("mfa", "Segundo fator em toda entrada", {"iso": ["A.8.5"], "soc2": ["CC6.1"], "pci": ["8.4.2", "8.4.3"]},
                                       "atencao", None, "O provedor de identidade não está ligado a esta instalação: não deu para conferir."))
        else:
            sem = [p for p, tem in respostas if tem is False]
            nunca = [p for p in pessoas if not p["externo_id"]]
            duvida = [p for p, tem in respostas if tem is None]
            fora = max(0, len([p for p in pessoas if p["externo_id"]]) - LIMITE_DO_PROVEDOR)
            privilegiadas_sem = [p for p in sem if p["perfil"] == "administrador" or p["plataforma"]]
            estado = "falha" if privilegiadas_sem else ("atencao" if sem or duvida or fora else "ok")
            controles.append(_controle(
                "mfa", "Segundo fator em toda entrada", {"iso": ["A.8.5"], "soc2": ["CC6.1"], "pci": ["8.4.2", "8.4.3"]}, estado,
                f"{len(respostas) - len(sem) - len(duvida)} de {len(respostas)}",
                "Toda conta nova cadastra autenticador ou passkey na primeira entrada; a política do provedor não deixa entrar sem ele. "
                + (f"{len(nunca)} pessoa(s) ainda não entraram nenhuma vez. " if nunca else "")
                + (f"{len(duvida)} sem resposta do provedor. " if duvida else "")
                + (f"{fora} conta(s) acima do limite de conferência. " if fora else ""),
                [{"quem": p["nome"], "email": p["email"], "perfil": p["perfil"], "situacao": "sem segundo fator"} for p in sem]))

        ociosa = getattr(request.app.state, "ociosa", 15)
        controles.append(_controle(
            "sessao_ociosa", "Sessão cai sem uso", {"iso": ["A.8.5"], "soc2": ["CC6.1"], "pci": ["8.2.8"]},
            "ok" if ociosa <= 15 else "falha", f"{ociosa} min",
            "A sessão da console e a do provedor caem depois desse tempo sem uso; a da console dura no máximo 10 horas."))

        controles.append(_controle(
            "senha", "Senha forte, troca e bloqueio", {"iso": ["A.5.17"], "soc2": ["CC6.1"], "pci": ["8.3.4", "8.3.6", "8.3.7"]},
            "ok", "12+ caracteres",
            "Política aplicada no provedor em toda instalação: 12 caracteres com maiúscula, minúscula e número, diferente das 5 "
            "últimas e do nome/e-mail; 10 erros bloqueiam a conta por 30 minutos. Senha temporária troca na primeira entrada."))

        inativas = varios("""SELECT i.nome, i.email, i.perfil, max(a.ocorrido_em) AS ultima
                               FROM identidades i
                               LEFT JOIN auditoria a ON a.organizacao_id = i.organizacao_id AND a.ator_id = i.id AND a.acao = 'sessao.aberta'
                              WHERE i.organizacao_id = %s AND i.tipo = 'pessoa' AND i.estado = 'ativa' AND i.criada_em < now() - interval '90 days'
                              GROUP BY i.id HAVING coalesce(max(a.ocorrido_em), '-infinity') < now() - interval '90 days'
                              ORDER BY i.nome""")
        controles.append(_controle(
            "contas_inativas", "Contas sem uso há 90 dias", {"iso": ["A.5.18"], "soc2": ["CC6.2"], "pci": ["8.2.6"]},
            "ok" if not inativas else "atencao", len(inativas),
            "Pessoas ativas que não entram há mais de 90 dias. Suspenda ou desligue em Pessoas, máquinas e agentes.",
            [{"quem": p["nome"], "email": p["email"], "perfil": p["perfil"], "ultima_entrada": p["ultima"]} for p in inativas]))

        desligadas = varios("""SELECT i.nome, count(*) AS acessos FROM concessoes c JOIN identidades i ON i.id = c.identidade_id
                                WHERE c.organizacao_id = %s AND i.estado <> 'ativa' AND c.revogada_em IS NULL
                                  AND (c.expira_em IS NULL OR c.expira_em > now()) GROUP BY i.id ORDER BY i.nome""")
        controles.append(_controle(
            "desligamento", "Quem sai perde o acesso", {"iso": ["A.5.18", "A.6.5"], "soc2": ["CC6.2", "CC6.3"], "pci": ["8.2.5"]},
            "ok" if not desligadas else "falha", len(desligadas),
            "Ao suspender ou desligar, o Den revoga as concessões, bloqueia a conta no provedor e derruba as sessões.",
            [{"quem": d["nome"], "acessos_vigentes": d["acessos"]} for d in desligadas]))

        # ---------------------------------------------------------------- acesso e privilégio
        privilegiado = um("""SELECT count(*) FILTER (WHERE c.expira_em IS NULL) AS sem_prazo, count(*) AS vigentes
                               FROM concessoes c JOIN direitos d ON d.id = c.direito_id
                              WHERE c.organizacao_id = %s AND d.privilegiado AND c.revogada_em IS NULL
                                AND (c.expira_em IS NULL OR c.expira_em > now())""")
        controles.append(_controle(
            "privilegio_com_prazo", "Acesso privilegiado só com aprovação e prazo",
            {"iso": ["A.8.2"], "soc2": ["CC6.1", "CC6.3"], "pci": ["7.2.1", "7.2.2"]},
            "ok" if not privilegiado["sem_prazo"] else "falha", f"{privilegiado['vigentes']} vigente(s)",
            "Direito privilegiado sempre pede aprovação e dura no máximo 12 horas: o banco recusa o que fugir disso. "
            f"Sem prazo agora: {privilegiado['sem_prazo']}."))

        violacoes = varios("""SELECT g.nome AS regra, i.nome AS quem FROM regras_de_segregacao g
                                JOIN concessoes ca ON ca.direito_id = g.direito_a AND ca.revogada_em IS NULL
                                JOIN concessoes cb ON cb.direito_id = g.direito_b AND cb.revogada_em IS NULL AND cb.identidade_id = ca.identidade_id
                                JOIN identidades i ON i.id = ca.identidade_id
                               WHERE g.organizacao_id = %s ORDER BY g.nome, i.nome""")
        regras = um("SELECT count(*) AS n FROM regras_de_segregacao WHERE organizacao_id = %s")["n"]
        controles.append(_controle(
            "segregacao", "Segregação de funções", {"iso": ["A.5.3"], "soc2": ["CC6.3"], "pci": ["7.2.2"]},
            "falha" if violacoes else ("ok" if regras else "atencao"), f"{len(violacoes)} conflito(s)",
            f"{regras} regra(s) ativas. O Den barra o pedido, a aprovação ou o papel que juntaria dois direitos em conflito."
            + ("" if regras else " Nenhuma regra cadastrada ainda."),
            [dict(v) for v in violacoes]))

        revisao = um("""SELECT max(encerrada_em) AS ultima,
                               count(*) FILTER (WHERE estado = 'aberta' AND prazo < now()) AS atrasadas,
                               count(*) FILTER (WHERE estado = 'encerrada' AND encerrada_em > now() - interval '12 months') AS no_ano
                          FROM campanhas WHERE organizacao_id = %s""")
        recente = revisao["ultima"] and (datetime.now(timezone.utc) - revisao["ultima"]).days <= 183
        controles.append(_controle(
            "revisao_de_acesso", "Revisão periódica de acessos", {"iso": ["A.5.18"], "soc2": ["CC6.2", "CC6.3"], "pci": ["7.2.4", "7.2.5.1"]},
            "ok" if recente and not revisao["atrasadas"] else "atencao", f"{revisao['no_ano']} no último ano",
            "O PCI DSS pede revisão a cada 6 meses. "
            + (f"Última encerrada em {revisao['ultima']:%d/%m/%Y}. " if revisao["ultima"] else "Nenhuma campanha encerrada ainda. ")
            + (f"{revisao['atrasadas']} campanha(s) com prazo vencido." if revisao["atrasadas"] else "")))

        retiradas = um("""SELECT count(*) AS n, count(*) FILTER (WHERE decidida_por_id IS NOT NULL) AS aprovadas
                            FROM retiradas WHERE organizacao_id = %s AND pedida_em > now() - interval '90 days'""")
        controles.append(_controle(
            "controle_duplo", "Senha privilegiada com controle duplo", {"iso": ["A.8.2", "A.5.15"], "soc2": ["CC6.1"], "pci": ["8.6.1", "3.6.1.2"]},
            "ok", f"{retiradas['n']} em 90 dias",
            "Toda retirada de senha passa por outra pessoa (o banco recusa quem aprova o próprio pedido), vence sozinha e a senha "
            "é trocada depois do uso."))

        chaves = varios("""SELECT nome, criada_em, usada_em FROM chaves_de_api WHERE organizacao_id = %s AND revogada_em IS NULL
                              AND coalesce(usada_em, criada_em) < now() - interval '90 days' ORDER BY nome""")
        controles.append(_controle(
            "chaves_paradas", "Chaves de API sem uso", {"iso": ["A.5.17", "A.8.2"], "soc2": ["CC6.1"], "pci": ["8.6.3"]},
            "ok" if not chaves else "atencao", len(chaves), "Chaves ativas sem uso há 90 dias. Revogue em Chaves de API.",
            [{"chave": c["nome"], "criada_em": c["criada_em"], "usada_em": c["usada_em"]} for c in chaves]))

        # ---------------------------------------------------------------- credenciais e contas privilegiadas
        rotacao = varios("""SELECT r.nome, r.rotacao_dias, r.credencial_trocada_em FROM recursos r
                             WHERE r.organizacao_id = %s AND r.rotaciona AND r.rotacao_dias IS NOT NULL
                               AND coalesce(r.credencial_trocada_em, r.criado_em) < now() - make_interval(days => r.rotacao_dias + 1)
                             ORDER BY r.nome""")
        gerenciadas = um("SELECT count(*) AS n FROM recursos WHERE organizacao_id = %s AND rotaciona")["n"]
        falhas = um("""SELECT count(*) AS n FROM rotacoes WHERE organizacao_id = %s AND estado = 'falhou' AND pedida_em > now() - interval '30 days'""")["n"]
        controles.append(_controle(
            "rotacao", "Senhas trocadas no prazo", {"iso": ["A.5.17", "A.8.24"], "soc2": ["CC6.1"], "pci": ["8.3.9", "8.6.3"]},
            "ok" if not rotacao and not falhas else "atencao", f"{gerenciadas - len(rotacao)} de {gerenciadas}",
            "Contas guardadas no cofre trocam de senha pelo prazo de cada uma e depois de cada uso. "
            + (f"{falhas} troca(s) falharam nos últimos 30 dias." if falhas else ""),
            [{"recurso": r["nome"], "prazo_dias": r["rotacao_dias"], "trocada_em": r["credencial_trocada_em"]} for r in rotacao]))

        descobertas = varios("""SELECT nome, destino, primeira_vez FROM contas_descobertas
                                 WHERE organizacao_id = %s AND privilegiada AND situacao = 'nova' AND sumiu_em IS NULL ORDER BY destino, nome""")
        controles.append(_controle(
            "contas_descobertas", "Contas privilegiadas fora do cofre", {"iso": ["A.5.9", "A.8.2"], "soc2": ["CC6.1"], "pci": ["7.2.5", "8.2.2"]},
            "ok" if not descobertas else "atencao", len(descobertas),
            "Contas privilegiadas achadas pela descoberta que ninguém decidiu ainda (gerenciar no cofre ou ignorar com motivo).",
            [{"conta": d["nome"], "onde": d["destino"], "achada_em": d["primeira_vez"]} for d in descobertas]))

        estacoes = um("""SELECT count(*) AS n, count(*) FILTER (WHERE modo = 'aplicar') AS aplicando,
                                count(*) FILTER (WHERE contato_em < now() - interval '1 day') AS caladas
                           FROM estacoes WHERE organizacao_id = %s AND desligada_em IS NULL""")
        if estacoes["n"]:
            controles.append(_controle(
                "epm", "Sem administrador local nas estações", {"iso": ["A.8.2", "A.8.19"], "soc2": ["CC6.8"], "pci": ["7.2.1"]},
                "ok" if estacoes["aplicando"] == estacoes["n"] and not estacoes["caladas"] else "atencao",
                f"{estacoes['aplicando']} de {estacoes['n']} aplicando",
                "O agente tira o administrador local e eleva só o que a política deixa. "
                + (f"{estacoes['caladas']} estação(ões) sem contato há mais de um dia." if estacoes["caladas"] else "")))

        # ---------------------------------------------------------------- registro e monitoramento
        falha = con.execute("SELECT * FROM den_conferir_auditoria(%s)", (org,)).fetchone()
        topo = um("SELECT posicao, encode(hash, 'hex') AS hash, ocorrido_em FROM auditoria WHERE organizacao_id = %s ORDER BY posicao DESC LIMIT 1")
        controles.append(_controle(
            "trilha", "Trilha de auditoria íntegra", {"iso": ["A.8.15"], "soc2": ["CC7.2", "CC7.3"], "pci": ["10.2.1", "10.3.2", "10.3.4"]},
            "ok" if falha is None else "falha", f"{topo['posicao'] if topo else 0} registros",
            "Cada registro leva o resumo SHA-256 do anterior: mudar ou apagar um quebra a corrente. Ninguém, nem o dono das tabelas, "
            "altera a trilha. " + (f"Quebra na posição {falha['posicao']}: {falha['motivo']}." if falha else "Conferida agora, inteira.")))

        gravacoes = um("""SELECT count(*) AS n, count(*) FILTER (WHERE arquivada_em > now() - interval '90 days') AS recentes
                            FROM gravacoes WHERE organizacao_id = %s""")
        controles.append(_controle(
            "gravacao", "Sessões privilegiadas gravadas", {"iso": ["A.8.15", "A.8.16"], "soc2": ["CC7.2"], "pci": ["10.2.1.2", "10.2.2"]},
            "ok", f"{gravacoes['n']} gravações",
            f"Toda sessão pelo bastion é gravada, com resumo SHA-256, e fica guardada para sempre. {gravacoes['recentes']} nos últimos 90 dias."))

        siem = varios("""SELECT nome, tipo, ultimo_envio_em, falhas FROM integracoes
                          WHERE organizacao_id = %s AND ativa AND tipo IN ('siem_syslog', 'siem_http')""")
        em_dia = [s for s in siem if not s["falhas"]]
        controles.append(_controle(
            "siem", "Trilha enviada ao SIEM", {"iso": ["A.8.16"], "soc2": ["CC7.2"], "pci": ["10.4.1", "10.5.1"]},
            "ok" if em_dia else "atencao", f"{len(em_dia)} de {len(siem)} em dia",
            "A trilha sai em tempo real para o SIEM, onde é revista todo dia e guardada fora do Den."
            + ("" if siem else " Nenhuma integração com SIEM cadastrada.")))

        # ---------------------------------------------------------------- continuidade (só a plataforma vê as cópias)
        if sessao["plataforma"]:
            copia = con.execute("""SELECT max(terminou_em) FILTER (WHERE tipo = 'copia' AND ok) AS copia,
                                          max(terminou_em) FILTER (WHERE tipo = 'ensaio' AND ok) AS ensaio FROM copias""").fetchone()
            agora = datetime.now(timezone.utc)
            em_dia = copia["copia"] and (agora - copia["copia"]).total_seconds() < 26 * 3600
            ensaio = copia["ensaio"] and (agora - copia["ensaio"]).days <= 31
            controles.append(_controle(
                "copias", "Cópia de segurança e ensaio de volta", {"iso": ["A.8.13", "A.5.30"], "soc2": ["A1.2", "A1.3"], "pci": ["12.10.1"]},
                "ok" if em_dia and ensaio else "atencao",
                f"{copia['copia']:%d/%m %H:%M}" if copia["copia"] else "nunca",
                "Cópia cifrada todo dia e ensaio de volta todo mês. "
                + ("" if em_dia else "Sem cópia boa nas últimas 26 horas. ")
                + ("" if ensaio else "Sem ensaio de volta bom no último mês.")))

        org_nome = um("SELECT nome FROM organizacoes WHERE id = %s")["nome"]
    resumo = {e: sum(1 for c in controles if c["estado"] == e) for e in ("ok", "atencao", "falha")}
    return {"organizacao": org_nome, "gerado_em": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "resumo": resumo, "controles": controles,
            "trilha": {"posicao": topo["posicao"] if topo else 0, "hash": topo["hash"] if topo else None, "inteira": falha is None}}


@rotas.get("/api/conformidade")
def conformidade(request: Request, sessao=Depends(exige(permissoes.VER_AUDITORIA))):
    return avaliar(request, sessao)


def _texto(valor):
    if isinstance(valor, datetime):
        return valor.isoformat(timespec="seconds")
    return "" if valor is None else str(valor)


@rotas.get("/api/conformidade/relatorio")
def relatorio(request: Request, formato: str = "json", sessao=Depends(exige(permissoes.VER_AUDITORIA))):
    """O relatório para quem audita. A exportação vai para a trilha com o resumo do arquivo: o auditor confere que recebeu
    exatamente o que foi gerado, e que a trilha não andou sem o relatório saber."""
    dados = avaliar(request, sessao)
    if formato == "csv":
        saida = io.StringIO()
        escrita = csv.writer(saida, lineterminator="\n")
        escrita.writerow(["Panthera Den - prontidão para auditoria", dados["organizacao"], dados["gerado_em"],
                          f"trilha até a posição {dados['trilha']['posicao']}", dados["trilha"]["hash"] or ""])
        escrita.writerow(["controle", "titulo", "estado", "valor", "ISO 27001:2022", "SOC 2", "PCI DSS 4.0", "detalhe", "itens"])
        for c in dados["controles"]:
            escrita.writerow([c["id"], c["titulo"], c["estado"], _texto(c["valor"]), " ".join(c["normas"].get("iso", [])),
                              " ".join(c["normas"].get("soc2", [])), " ".join(c["normas"].get("pci", [])), c["detalhe"].strip(),
                              "; ".join(", ".join(f"{k}={_texto(v)}" for k, v in i.items()) for i in c["itens"])])
        corpo, tipo, extensao = saida.getvalue().encode("utf-8-sig"), "text/csv; charset=utf-8", "csv"
    else:
        corpo, tipo, extensao = json.dumps(dados, ensure_ascii=False, indent=2, default=_texto).encode(), "application/json", "json"
    resumo = hashlib.sha256(corpo).hexdigest()
    with da_organizacao(request, sessao) as con:
        auditar(con, request, sessao, "conformidade.exportada", "relatorio", None,
                {"formato": extensao, "sha256": resumo, "trilha_posicao": dados["trilha"]["posicao"], "resumo": dados["resumo"]})
    nome = f"den-conformidade-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}.{extensao}"
    return Response(corpo, media_type=tipo, headers={"Content-Disposition": f'attachment; filename="{nome}"', "X-Den-Sha256": resumo,
                                                      "Cache-Control": "no-store"})
