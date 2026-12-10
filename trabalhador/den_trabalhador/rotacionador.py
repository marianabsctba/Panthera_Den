"""Troca as senhas de servidor e de banco guardadas no cofre: por prazo, depois de cada uso e quando alguém pede.

    DEN_ENV=/opt/panthera-den/.env python -m den_trabalhador.rotacionador

Cada troca segue a mesma ordem, para ninguém ficar trancado do lado de fora:
1. guarda no cofre a senha nova como "em troca", ao lado da atual;
2. troca no servidor e confere entrando com a nova;
3. só então a nova vira a senha do cofre.
Se cair no meio, a próxima volta testa a "em troca" antes de tudo: se ela abre o servidor, é a que vale.

"Depois de cada uso" quer dizer: alguém teve o acesso e a janela fechou (revogada ou vencida), e ninguém tem o
acesso agora. Quem usou a senha (pelo bastion, sem vê-la) não sai com ela valendo.
"""

import logging
import os
import signal
import time

import paramiko
from psycopg.types.json import Jsonb

from den_trabalhador import bastion, cofre, comum, troca, troca_ad, troca_aws, troca_banco, troca_rede, troca_windows

INTERVALO = 10
TENTATIVAS = 5
log = logging.getLogger("den_rotacionador")
parar = False


def agendar(con):
    """Põe na fila as trocas que venceram o prazo e as de depois do uso. Uma pendente por servidor, no máximo."""
    novas = con.execute("""
        INSERT INTO rotacoes (organizacao_id, recurso_id, motivo, pedida_por)
        SELECT r.organizacao_id, r.id,
               CASE WHEN r.rotacao_dias IS NOT NULL
                         AND greatest(r.credencial_gravada_em, r.credencial_trocada_em) < now() - make_interval(days => r.rotacao_dias)
                    THEN 'prazo' ELSE 'apos_uso' END,
               'Den: rotação'
          FROM recursos r
         WHERE r.alvo_autenticacao = 'senha' AND r.credencial_gravada_em IS NOT NULL AND r.rotaciona
           AND NOT EXISTS (SELECT 1 FROM rotacoes x WHERE x.recurso_id = r.id AND x.estado = 'pendente')
           -- A senha que está com alguém, por retirada aprovada, não muda por baixo dela.
           AND NOT EXISTS (SELECT 1 FROM retiradas t WHERE t.recurso_id = r.id AND t.estado = 'em_uso')
           AND (
             (r.rotacao_dias IS NOT NULL
              AND greatest(r.credencial_gravada_em, r.credencial_trocada_em) < now() - make_interval(days => r.rotacao_dias))
             OR (r.rotacionar_apos_uso
                 AND EXISTS (SELECT 1 FROM concessoes c JOIN direitos d ON d.id = c.direito_id
                              WHERE d.recurso_id = r.id AND c.revogada_em > greatest(r.credencial_gravada_em, r.credencial_trocada_em))
                 AND NOT EXISTS (SELECT 1 FROM concessoes c JOIN direitos d ON d.id = c.direito_id
                                  WHERE d.recurso_id = r.id AND c.revogada_em IS NULL)))
        ON CONFLICT DO NOTHING
        RETURNING id""").fetchall()
    return len(novas)


def _auditar(con, item, acao, dados):
    con.execute("""INSERT INTO auditoria (organizacao_id, ator, acao, alvo_tipo, alvo_id, dados)
                   VALUES (%s, 'Den: rotação', %s, 'recurso', %s, %s)""",
                (item["organizacao_id"], acao, str(item["recurso_id"]), Jsonb(dados)))


def _explicar(erro):
    """O motivo da falha como a pessoa da console entende, com o que fazer."""
    if (isinstance(erro, paramiko.AuthenticationException) or troca_banco.senha_recusada(erro) or troca_ad.senha_recusada(erro)
            or troca_windows.senha_recusada(erro) or troca_aws.senha_recusada(erro)):
        return "a senha do cofre não abre o servidor: grave a senha certa no cofre"
    if isinstance(erro, troca.ServidorDesconhecido):
        return "a chave do servidor mudou ou não é a que o bastion conhece: confira o servidor antes de trocar"
    if (isinstance(erro, (TimeoutError, OSError, paramiko.SSHException, troca_banco.psycopg.OperationalError,
                         troca_banco.pymysql.err.OperationalError)) or troca_banco.erro_de_rede(erro) or troca_ad.erro_de_rede(erro) or troca_windows.erro_de_rede(erro)
            or troca_aws.erro_de_rede(erro)):
        return f"não foi possível falar com o servidor: {erro}"[:400]
    return str(erro)[:400]


def _trocar_na_aws(item, guardado, cofre_, org, recurso):
    """Na AWS a chave nova nasce lá, não aqui: o IAM cria, o Den guarda como "em troca", confere que entra e apaga a velha
    com a nova. Se cair no meio, a próxima volta adota a "em troca" que entra, e a sobra no IAM sai na troca seguinte."""
    host, porta, usuario, conferir = item["alvo_host"], item["alvo_porta"], item["alvo_usuario"], item["alvo_conferir_certificado"]
    chave, segredo = guardado.get("chave_de_acesso"), guardado["senha"]
    if not chave:
        return "falta a chave de acesso (AKIA...) no cofre: grave a credencial de novo, com a chave e o segredo"
    if guardado.get("chave_em_troca"):
        try:
            troca_aws.quem_sou(host, porta, guardado["chave_em_troca"], guardado["senha_em_troca"], conferir)
            chave, segredo = guardado["chave_em_troca"], guardado["senha_em_troca"]
        except Exception:
            pass
        cofre_.guardar(org, recurso, segredo, chave_de_acesso=chave)

    def ao_criar(nova_chave, novo_segredo):
        cofre_.guardar(org, recurso, segredo, chave_de_acesso=chave, senha_em_troca=novo_segredo, chave_em_troca=nova_chave)
    try:
        nova_chave, novo_segredo = troca_aws.trocar_chave(host, porta, usuario, chave, segredo, conferir, ao_criar)
    except Exception as erro:
        return _explicar(erro)
    cofre_.guardar(org, recurso, novo_segredo, chave_de_acesso=nova_chave)
    return None


def executar(item, cofre_, portao):
    """Faz uma troca. Devolve None se trocou, ou o motivo da falha. A senha atual nunca se perde."""
    org, recurso = str(item["organizacao_id"]), str(item["recurso_id"])
    guardado = cofre_.ler(org, recurso)
    if not guardado or not guardado.get("senha"):
        return "não há senha gravada no cofre para este servidor"
    if item["alvo_protocolo"] == "aws":
        return _trocar_na_aws(item, guardado, cofre_, org, recurso)
    destino = (item["alvo_host"], item["alvo_porta"], item["alvo_usuario"])
    if item["alvo_protocolo"] == "ssh":
        conhecidas = troca.chaves_conhecidas(portao._pedir("GET", "/ssh/known-hosts").json(), item["alvo_host"], item["alvo_porta"])
        if not conhecidas:
            return "o bastion ainda não conhece a chave deste servidor: entre uma vez pelo bastion para ela ficar registrada"

        def abre(senha):
            with troca.entrar(*destino, senha, conhecidas):
                pass

        if troca.e_chave(guardado["senha"]):
            # Chave da própria conta: a nova entra no authorized_keys e a antiga sai.
            def trocar(atual, nova):
                troca.trocar_chave(*destino, atual, nova, conhecidas, f"panthera-den {item['nome']}"[:200].replace("'", ""))
        else:
            def trocar(atual, nova):
                troca.trocar(*destino, atual, nova, conhecidas)
    elif item["alvo_protocolo"] == "ios":
        conhecidas = troca.chaves_conhecidas(portao._pedir("GET", "/ssh/known-hosts").json(), item["alvo_host"], item["alvo_porta"])
        if not conhecidas:
            return "o bastion ainda não conhece a chave deste equipamento: entre uma vez pelo bastion para ela ficar registrada"

        def abre(senha):
            troca_rede.entrar(*destino, senha, conhecidas).fechar()

        def trocar(atual, nova):
            troca_rede.trocar(*destino, atual, nova, conhecidas)
    elif item["alvo_protocolo"] == "rdp":
        maquina = (item["alvo_host"], item["alvo_porta_winrm"], item["alvo_usuario"])

        def abre(senha):
            troca_windows.entrar(*maquina, senha, item["alvo_conferir_certificado"])

        def trocar(atual, nova):
            troca_windows.trocar(*maquina, atual, nova, item["alvo_conferir_certificado"])
    elif item["alvo_protocolo"] == "ad":
        def abre(senha):
            troca_ad.entrar(*destino, senha, item["alvo_conferir_certificado"])[0].unbind()

        def trocar(atual, nova):
            troca_ad.trocar(*destino, atual, nova, item["alvo_conferir_certificado"])
    else:
        def abre(senha):
            troca_banco.entrar(item["alvo_protocolo"], *destino, senha, item["alvo_banco"], item["alvo_conferir_certificado"])

        def trocar(atual, nova):
            troca_banco.trocar(item["alvo_protocolo"], *destino, atual, nova, item["alvo_banco"], item["alvo_conferir_certificado"])
    atual = guardado["senha"]
    # Sobrou uma troca pela metade? Se a senha "em troca" abre o servidor, ela já é a que vale.
    if guardado.get("senha_em_troca"):
        try:
            abre(guardado["senha_em_troca"])
            atual = guardado["senha_em_troca"]
            cofre_.guardar(org, recurso, atual)
        except Exception:
            cofre_.guardar(org, recurso, atual)
    # O IOS trata ? e espaço de outro jeito: no equipamento de rede a senha é só de letras e números.
    nova = troca.nova_chave() if troca.e_chave(atual) else troca_rede.nova_senha() if item["alvo_protocolo"] == "ios" else troca.nova_senha()
    cofre_.guardar(org, recurso, atual, senha_em_troca=nova)
    try:
        trocar(atual, nova)
    except Exception as erro:
        # Não se sabe se o destino trocou (a falha pode ter vindo depois da troca, na conferência): as duas ficam no cofre,
        # e a próxima volta descobre qual abre. Jogar a nova fora trancaria a conta se o destino já estivesse com ela.
        cofre_.guardar(org, recurso, atual, senha_em_troca=nova)
        return _explicar(erro)
    cofre_.guardar(org, recurso, nova)
    if troca.e_chave(nova):
        _chave_no_bastion(portao, org, recurso)
    return None


def _chave_no_bastion(portao, org, recurso):
    """O bastion guarda a parte pública da chave que leu do cofre: depois da troca, ele lê de novo."""
    try:
        portao.renovar_chave(org, recurso)
    except Exception:
        log.exception("o bastion não leu a chave nova de %s: vai ler na próxima entrega do acesso", recurso)


def uma_volta(banco, cofre_, portao):
    with banco.connection() as con, con.transaction():
        agendadas = agendar(con)
    feitas = 0
    while True:
        with banco.connection() as con, con.transaction():
            item = con.execute("""SELECT x.id, x.organizacao_id, x.recurso_id, x.motivo, x.tentativas, r.alvo_host, r.alvo_porta, r.alvo_usuario,
                                         r.alvo_protocolo, r.alvo_banco, r.alvo_conferir_certificado, r.alvo_porta_winrm, r.nome, r.alvo_credencial
                                    FROM rotacoes x JOIN recursos r ON r.id = x.recurso_id
                                   WHERE x.estado = 'pendente' AND x.proxima_em <= now()
                                     AND NOT EXISTS (SELECT 1 FROM retiradas t WHERE t.recurso_id = x.recurso_id AND t.estado = 'em_uso')
                                   ORDER BY x.proxima_em LIMIT 1 FOR UPDATE OF x SKIP LOCKED""").fetchone()
            if not item:
                return agendadas, feitas
            falha = executar(item, cofre_, portao)
            if falha is None:
                con.execute("UPDATE rotacoes SET estado = 'feita', feita_em = now(), tentativas = tentativas + 1, erro = NULL WHERE id = %s", (item["id"],))
                con.execute("UPDATE recursos SET credencial_trocada_em = now() WHERE id = %s", (item["recurso_id"],))
                if item["alvo_credencial"] == "chave_ssh":
                    guardada = cofre_.ler(str(item["organizacao_id"]), str(item["recurso_id"]))["senha"]
                    con.execute("UPDATE recursos SET alvo_chave_publica = %s WHERE id = %s", (troca.chave_publica(guardada), item["recurso_id"]))
                _auditar(con, item, "credencial.trocada", {"motivo": item["motivo"], "servidor": item["nome"]})
                feitas += 1
            else:
                tentativas = item["tentativas"] + 1
                desistiu = tentativas >= TENTATIVAS
                con.execute("""UPDATE rotacoes SET tentativas = %s, erro = %s, estado = %s,
                                      proxima_em = now() + make_interval(secs => %s) WHERE id = %s""",
                            (tentativas, falha, "falhou" if desistiu else "pendente", min(30 * 2 ** tentativas, 3600), item["id"]))
                _auditar(con, item, "credencial.troca_falhou", {"motivo": item["motivo"], "servidor": item["nome"], "erro": falha,
                                                                "tentativa": tentativas, "desistiu": desistiu})
                log.error("troca da senha de %s falhou (tentativa %d): %s", item["nome"], tentativas, falha)


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    valores = comum.ler_env()
    banco = comum.banco(valores, "den_trabalhador", "DEN_TRABALHADOR_SENHA")
    cofre_ = cofre.Cofre.da_rotacao(valores)
    portao = bastion.Bastion.do_env(valores)

    def encerrar(*_):
        global parar
        parar = True
    signal.signal(signal.SIGTERM, encerrar)
    signal.signal(signal.SIGINT, encerrar)
    log.info("rotacionador ligado (pid %d)", os.getpid())
    while not parar:
        try:
            agendadas, feitas = uma_volta(banco, cofre_, portao)
            if agendadas or feitas:
                log.info("%d trocas agendadas, %d feitas", agendadas, feitas)
        except Exception:
            log.exception("volta do rotacionador falhou")
        time.sleep(INTERVALO)
    banco.close()


if __name__ == "__main__":
    main()
