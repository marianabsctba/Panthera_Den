import { Alert, Button, Code, CopyButton, Group, Modal, NumberInput, Select, Stack, Text, Textarea } from "@mantine/core";
import { useEffect, useState } from "react";

import { detalhe, enviar, useDados, usePode } from "../api";
import { AcoesDaLinha, Cabecalho, Carregando, Data, Estado, Painel, Tabela } from "../componentes";
import { falta } from "../formato";

interface Retirada {
  id: string; recurso_id: string; recurso: string; protocolo: string; identidade_id: string; pessoa: string; motivo: string; minutos: number;
  estado: string; pedida_em: string; decidida_por: string | null; motivo_da_decisao: string | null; vence_em: string | null;
  vezes_revelada: number; fechada_em: string | null; fechada_por: string | null;
}
interface Opcao { id: string; nome: string; protocolo: string; alvo_usuario: string }
interface Revelada { senha: string; usuario: string; endereco: string; vence_em: string; chave_de_acesso?: string }

const ESTADOS: Record<string, [string, string]> = {
  pendente: ["pendente", "Esperando decisão"], em_uso: ["vigente", "Com a pessoa"], negada: ["negado", "Negada"], cancelada: ["cancelado", "Cancelada"],
  devolvida: ["vencida", "Devolvida"], vencida: ["vencida", "Venceu o prazo"], encerrada: ["revogada", "Encerrada"],
};
// A senha some da tela sozinha: ninguém a deixa aberta por esquecimento.
const SEGUNDOS_NA_TELA = 30;

/** A senha na tela por pouco tempo, com o prazo da retirada. Mostrar de novo é outra entrada na auditoria. */
function Senha({ revelada, aoFechar }: { revelada: Revelada | null; aoFechar: () => void }) {
  const [restam, setRestam] = useState(SEGUNDOS_NA_TELA);
  useEffect(() => {
    if (!revelada) return;
    setRestam(SEGUNDOS_NA_TELA);
    const relogio = setInterval(() => setRestam((s) => s - 1), 1000);
    return () => clearInterval(relogio);
  }, [revelada]);
  useEffect(() => {
    if (revelada && restam <= 0) aoFechar();
  }, [restam, revelada, aoFechar]);
  return (
    <Modal opened={!!revelada} onClose={aoFechar} title={revelada?.senha.startsWith("-----BEGIN ") ? "Chave retirada" : "Senha retirada"} closeOnClickOutside={false}>
      {revelada && (
        <Stack>
          <Text size="sm">Conta <b className="mono">{revelada.usuario}</b> em <span className="mono">{revelada.endereco}</span>. A retirada vale por mais {falta(revelada.vence_em)}; quando voltar, o Den troca a senha.</Text>
          {revelada.chave_de_acesso && (
            <Group gap="xs" wrap="nowrap">
              <Code className="mono" style={{ flex: 1, padding: "8px 10px", fontSize: 14 }}>{revelada.chave_de_acesso}</Code>
              <CopyButton value={revelada.chave_de_acesso}>{({ copied, copy }) => <Button variant={copied ? "default" : "filled"} onClick={copy}>{copied ? "Copiado" : "Copiar chave"}</Button>}</CopyButton>
            </Group>
          )}
          <Group gap="xs" wrap="nowrap">
            <Code className="mono" style={{ flex: 1, padding: "8px 10px", fontSize: 14, wordBreak: "break-all", whiteSpace: "pre-wrap" }}>{revelada.senha}</Code>
            <CopyButton value={revelada.senha}>{({ copied, copy }) => <Button variant={copied ? "default" : "filled"} onClick={copy}>{copied ? "Copiado" : "Copiar"}</Button>}</CopyButton>
          </Group>
          <Text size="xs" c="dimmed">Some da tela em {restam} s.</Text>
        </Stack>
      )}
    </Modal>
  );
}

export function Retiradas() {
  const pode = usePode();
  const { dados, erro, recarregar } = useDados<{ eu: string; retiradas: Retirada[]; recursos: Opcao[] }>("/api/retiradas");
  const [recurso, setRecurso] = useState<string | null>(null);
  const [motivo, setMotivo] = useState("");
  const [minutos, setMinutos] = useState<number | string>(60);
  const [negando, setNegando] = useState<Retirada | null>(null);
  const [motivoDaNegacao, setMotivoDaNegacao] = useState("");
  const [revelada, setRevelada] = useState<Revelada | null>(null);
  const [aviso, setAviso] = useState<{ cor: string; texto: string } | null>(null);

  const agir = async (rota: string, corpo: object = {}, sucesso?: string) => {
    const r = await enviar(rota, corpo);
    if (!r.ok) {
      setAviso({ cor: "red", texto: await detalhe(r) });
      return null;
    }
    if (sucesso) setAviso({ cor: "pink", texto: sucesso });
    recarregar();
    return r.json();
  };
  const pedir = async () => {
    if (await agir("/api/retiradas", { recurso_id: recurso, motivo, minutos: Number(minutos) }, "Pedido feito. Outra pessoa precisa aprovar antes de a senha aparecer.")) {
      setMotivo("");
      setRecurso(null);
    }
  };
  const revelar = async (x: Retirada) => setRevelada(await agir(`/api/retiradas/${x.id}/revelar`));
  const devolver = async (x: Retirada) => {
    const r = await agir(`/api/retiradas/${x.id}/devolver`);
    if (r) setAviso({ cor: "pink", texto: r.troca_na_fila ? "Senha devolvida. O Den já está trocando, e a que você viu deixa de valer em segundos."
      : x.vezes_revelada ? "Senha devolvida. O Den não troca esta senha sozinho: troque no destino e grave a nova no cofre." : "Senha devolvida sem ter sido vista." });
  };

  if (!dados) return <><Cabecalho titulo="Retirada de senha" ajuda="Senha retirada do cofre com controle duplo." /><Carregando erro={erro} /></>;
  const pendentesDeOutros = dados.retiradas.filter((x) => x.estado === "pendente" && x.identidade_id !== dados.eu);
  return (
    <>
      <Cabecalho titulo="Retirada de senha" ajuda="Para quando o bastion não serve: console física, ferramenta que não passa por ele, emergência. Outra pessoa aprova, a senha fica com uma pessoa por vez e pelo tempo aprovado, cada vez que ela aparece fica na auditoria, e o Den a troca quando volta." />
      <Stack>
        {aviso && <Alert color={aviso.cor} variant="light" p="xs" withCloseButton onClose={() => setAviso(null)}><Text size="sm">{aviso.texto}</Text></Alert>}
        {pode("pedir_acesso") && (
          <Painel titulo="Pedir uma senha">
            {dados.recursos.length === 0 ? <Text size="sm" c="dimmed">Você não tem acesso vigente a nenhum recurso com senha no cofre. Peça o acesso antes, em Pedidos e concessões.</Text> : (
              <Stack>
                <Group grow align="flex-start">
                  <Select label="Recurso" placeholder="Escolha" value={recurso} onChange={setRecurso}
                    data={dados.recursos.map((r) => ({ value: r.id, label: `${r.nome} (${r.alvo_usuario})` }))} />
                  <NumberInput label="Por quantos minutos" min={5} max={480} value={minutos} onChange={setMinutos} />
                </Group>
                <Textarea label="Motivo" placeholder="manutenção no console do servidor, chamado 4521" value={motivo} onChange={(e) => setMotivo(e.currentTarget.value)} autosize minRows={2} />
                <Group justify="flex-end"><Button variant="filled" disabled={!recurso || motivo.trim().length < 3} onClick={pedir}>Pedir</Button></Group>
              </Stack>
            )}
          </Painel>
        )}
        {pode("decidir_pedidos") && pendentesDeOutros.length > 0 && (
          <Painel titulo="Esperando a sua decisão">
            <Tabela linhas={pendentesDeOutros} chave={(x) => x.id} vazio="" colunas={[
              { titulo: "Quem", celula: (x) => <Text size="sm">{x.pessoa}</Text> },
              { titulo: "Senha de", celula: (x) => <Text size="sm">{x.recurso}</Text> },
              { titulo: "Motivo", celula: (x) => <Text size="sm">{x.motivo}</Text> },
              { titulo: "Tempo", celula: (x) => <Text size="sm">{x.minutos} min</Text> },
              { titulo: "", celula: (x) => (
                <Group gap="xs" wrap="nowrap">
                  <Button size="xs" variant="subtle" color="gray" onClick={() => setNegando(x)}>Negar</Button>
                  <Button size="xs" variant="filled" onClick={() => agir(`/api/retiradas/${x.id}/decidir`, { aprovar: true }, `Aprovado: a senha fica com ${x.pessoa} por ${x.minutos} minutos.`)}>Aprovar</Button>
                </Group>
              ) },
            ]} />
          </Painel>
        )}
        <Painel titulo="Retiradas">
          <Tabela linhas={dados.retiradas} chave={(x) => x.id} vazio="Nenhuma senha retirada ainda." colunas={[
            { titulo: "Senha de", celula: (x) => <Stack gap={2}><Text size="sm">{x.recurso}</Text><Text size="xs" c="dimmed">{x.motivo}</Text></Stack> },
            { titulo: "Quem", celula: (x) => <Stack gap={2}><Text size="sm">{x.pessoa}</Text>{x.decidida_por && <Text size="xs" c="dimmed">decidida por {x.decidida_por}</Text>}</Stack> },
            { titulo: "Situação", celula: (x) => (
              <Stack gap={2}>
                <Estado tipo={ESTADOS[x.estado][0]}>{ESTADOS[x.estado][1]}</Estado>
                {x.estado === "em_uso" && <Text size="xs" c="dimmed">volta em {falta(x.vence_em)}</Text>}
                {x.estado === "negada" && x.motivo_da_decisao && <Text size="xs" c="dimmed">{x.motivo_da_decisao}</Text>}
              </Stack>
            ) },
            { titulo: "Vista", celula: (x) => <Text size="sm">{x.vezes_revelada ? `${x.vezes_revelada}×` : "-"}</Text> },
            { titulo: "Pedida", celula: (x) => <Data valor={x.pedida_em} /> },
            { titulo: "", celula: (x) => {
              const minha = x.identidade_id === dados.eu;
              const itens = [
                ...(minha && x.estado === "em_uso" ? [{ texto: "Ver senha", aoClicar: () => revelar(x) }, { texto: "Devolver", aoClicar: () => devolver(x) }] : []),
                ...(minha && x.estado === "pendente" ? [{ texto: "Cancelar pedido", aoClicar: () => agir(`/api/retiradas/${x.id}/cancelar`) }] : []),
                ...(!minha && x.estado === "em_uso" && pode("revogar_acessos")
                  ? [{ texto: "Encerrar agora", perigo: true, aoClicar: () => agir(`/api/retiradas/${x.id}/encerrar`, {}, `A senha foi tirada de ${x.pessoa}.`) }] : []),
              ];
              return itens.length ? <AcoesDaLinha rotulo="Ações da retirada" itens={itens} /> : null;
            } },
          ]} />
        </Painel>
      </Stack>
      <Senha revelada={revelada} aoFechar={() => setRevelada(null)} />
      <Modal opened={!!negando} onClose={() => setNegando(null)} title="Negar a retirada">
        <Stack>
          <Textarea label="Motivo" value={motivoDaNegacao} onChange={(e) => setMotivoDaNegacao(e.currentTarget.value)} autosize minRows={2} />
          <Group justify="flex-end">
            <Button variant="subtle" color="gray" onClick={() => setNegando(null)}>Cancelar</Button>
            <Button variant="filled" color="red" disabled={motivoDaNegacao.trim().length < 3} onClick={async () => {
              await agir(`/api/retiradas/${negando!.id}/decidir`, { aprovar: false, motivo: motivoDaNegacao });
              setNegando(null);
              setMotivoDaNegacao("");
            }}>Negar</Button>
          </Group>
        </Stack>
      </Modal>
    </>
  );
}
