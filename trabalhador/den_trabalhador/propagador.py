"""Entrega a saída do Den aos outros sistemas: o motor de autorização, o bastion e o provedor de identidade.

    DEN_ENV=/opt/panthera-den/.env python -m den_trabalhador.propagador

Pode rodar em quantas cópias quiser: cada uma trava o que pegou (SKIP LOCKED) e ninguém entrega duas vezes
ao mesmo tempo. Mudanças da mesma chave saem em ordem: a mais nova espera a anterior ser entregue.
Falhou, tenta de novo com espera crescente até 5 minutos, sem segurar a fila das outras chaves.
O motor recebe em lote; o bastion e o provedor, um por um, porque cada chamada é uma mudança separada lá.
"""

import base64
import logging
import os
import signal
import time

import psycopg
from psycopg.rows import dict_row

from den_trabalhador import autorizacao, bastion, cofre, comum, provedor, redes, troca_aws

LOTE = 100
ESPERA_MAXIMA = 300
log = logging.getLogger("den_propagador")
parar = False


def _pegar(con):
    return con.execute(f"""
        SELECT id, organizacao_id, tipo, chave, dados, tentativas,
               (SELECT array_agg(rb.rede::text) FROM redes_do_bastion rb WHERE rb.organizacao_id = s.organizacao_id) AS redes
          FROM saida s
         WHERE concluida_em IS NULL AND proxima_em <= now()
           AND NOT EXISTS (SELECT 1 FROM saida a WHERE a.chave = s.chave AND a.concluida_em IS NULL AND a.id < s.id)
         ORDER BY id LIMIT {LOTE} FOR UPDATE SKIP LOCKED""").fetchall()


def _tupla(item):
    d = item["dados"]
    if item["tipo"] == "autorizacao.conceder":
        return autorizacao.tupla(d["identidade_id"], d["direito_id"], d.get("expira_em"))
    return autorizacao.tupla(d["identidade_id"], d["direito_id"])


class Destinos:
    def __init__(self, valores):
        self.motor = autorizacao.Motor.do_env(valores)
        # Sem bastion ou conta de serviço configurados, as entregas para eles esperam com erro na fila, sem travar o resto.
        self.bastion = bastion.Bastion.do_env(valores) if valores.get("DEN_BASTION_CHAVE") else None
        self.provedor = provedor.Provedor.do_env(valores) if valores.get("DEN_PROVEDOR_SEGREDO") else None
        # A revogação na nuvem usa a chave do recurso, lida no cofre pelo login só de leitura (o da descoberta).
        self.cofre = cofre.Cofre.da_descoberta(valores) if valores.get("DEN_COFRE_DESCOBERTA_SEGREDO") else None


def _entregar_ao_motor(motor, itens):
    motor.gravar(conceder=[_tupla(i) for i in itens if i["tipo"] == "autorizacao.conceder"],
                 retirar=[_tupla(i) for i in itens if i["tipo"] == "autorizacao.retirar"])


def _login_basic(destinos, organizacao_id, alvo):
    if not destinos.cofre:
        raise RuntimeError("cofre não configurado")
    guardado = destinos.cofre.ler(str(organizacao_id), alvo["id"])
    if not guardado or not guardado.get("senha"):
        raise RuntimeError("a senha da aplicação não está no cofre")
    return "Basic " + base64.b64encode(f"{alvo['usuario']}:{guardado['senha']}".encode()).decode()


def _entregar_um(destinos, item):
    d, tipo = item["dados"], item["tipo"]
    if tipo.startswith("autorizacao."):
        _entregar_ao_motor(destinos.motor, [item])
    elif tipo.startswith("bastion."):
        if not destinos.bastion:
            raise RuntimeError("bastion não configurado")
        if tipo == "bastion.conceder":
            # Servidor pela chave do bastion (uma só na célula): só nas redes que a plataforma liberou a esta organização.
            alvo = d["recurso"]
            if alvo.get("autenticacao") != "senha" and (alvo.get("protocolo") or "ssh") == "ssh" and not redes.liberado(alvo["host"], item.get("redes")):
                raise PermissionError(f"{alvo['host']} não está numa rede que a plataforma liberou para esta organização entrar pela chave do bastion")
            if alvo.get("protocolo") == "web":
                # O login da aplicação vem do cofre agora, e não fica guardado na saída.
                alvo = {**alvo, "cabecalho": _login_basic(destinos, item["organizacao_id"], alvo)}
            destinos.bastion.conceder(d["email"], alvo, d["direito"], d["expira_em"])
        else:
            destinos.bastion.retirar(d["email"], d["recurso"]["id"], d["direito"]["id"])
    elif tipo == "nuvem.retirar":
        # Acesso à conta da AWS caiu: as sessões temporárias que a pessoa já recebeu do papel deixam de valer.
        if not destinos.cofre:
            raise RuntimeError("cofre não configurado")
        alvo = d["recurso"]
        guardado = destinos.cofre.ler(str(item["organizacao_id"]), alvo["id"])
        if not guardado or not guardado.get("chave_de_acesso"):
            raise RuntimeError("a chave da conta da AWS não está no cofre")
        troca_aws.revogar(alvo["host"], alvo["porta"], guardado["chave_de_acesso"], guardado["senha"], alvo["papel"], d["email"],
                          alvo["conferir_certificado"])
    elif tipo.startswith("provedor."):
        if not destinos.provedor:
            raise RuntimeError("conta de serviço do provedor não configurada")
        if tipo == "provedor.bloquear":
            destinos.provedor.bloquear(d["sujeito"])
        else:
            destinos.provedor.liberar(d["sujeito"])
    else:
        raise RuntimeError(f"tipo de saída desconhecido: {tipo}")


def uma_volta(banco, destinos):
    """Devolve quantos itens foram entregues."""
    with banco.connection() as con, con.transaction():
        itens = _pegar(con)
        if not itens:
            return 0
        entregues, falhas = [], []
        do_motor = [i for i in itens if i["tipo"].startswith("autorizacao.")]
        outros = [i for i in itens if not i["tipo"].startswith("autorizacao.")]
        try:
            if do_motor:
                _entregar_ao_motor(destinos.motor, do_motor)
            entregues += do_motor
        except Exception as erro:
            # O lote é tudo ou nada: um item ruim não pode prender os outros. Separa e tenta um por um.
            log.warning("lote de %d recusado (%s); tentando um por um", len(do_motor), erro)
            outros = do_motor + outros
        for item in outros:
            try:
                _entregar_um(destinos, item)
                entregues.append(item)
            except Exception as erro_do_item:
                falhas.append((item, str(erro_do_item)[:500]))
        if entregues:
            con.execute("UPDATE saida SET concluida_em = now(), erro = NULL WHERE id = ANY(%s)", ([i["id"] for i in entregues],))
        for item, erro in falhas:
            espera = min(2 ** min(item["tentativas"], 9), ESPERA_MAXIMA)
            con.execute("UPDATE saida SET tentativas = tentativas + 1, proxima_em = now() + make_interval(secs => %s), erro = %s WHERE id = %s",
                        (espera, erro, item["id"]))
            log.error("entrega %s falhou (tentativa %d): %s", item["id"], item["tentativas"] + 1, erro)
        return len(entregues)


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    valores = comum.ler_env()
    banco = comum.banco(valores, "den_trabalhador", "DEN_TRABALHADOR_SENHA")
    destinos = Destinos(valores)
    escuta = psycopg.connect(comum.url(valores, "den_trabalhador", "DEN_TRABALHADOR_SENHA"), autocommit=True, row_factory=dict_row)
    escuta.execute("LISTEN den_saida")

    def encerrar(*_):
        global parar
        parar = True
    signal.signal(signal.SIGTERM, encerrar)
    signal.signal(signal.SIGINT, encerrar)
    log.info("propagador ligado (pid %d)", os.getpid())
    while not parar:
        try:
            if uma_volta(banco, destinos) == LOTE:
                continue
        except Exception:
            log.exception("volta do propagador falhou")
            time.sleep(2)
        # Espera um aviso de saída nova, ou 1 segundo para pegar as que estavam esperando nova tentativa.
        for _ in escuta.notifies(timeout=1.0, stop_after=1):
            pass
    banco.close()


if __name__ == "__main__":
    main()
