import "asciinema-player/dist/bundle/asciinema-player.css";

import { Box, Button, Code, Drawer, Group, Modal, ScrollArea, SegmentedControl, Stack, Table, Text } from "@mantine/core";
import { create } from "asciinema-player";
import { useEffect, useState } from "react";

import { enviar, useDados, usePode } from "../api";
import { AcoesDaLinha, Cabecalho, Carregando, Data, Estado, Painel, Tabela } from "../componentes";

interface Sessao { id: string; pessoa: string | null; protocolo: string; origem: string | null; inicio: string; fim: string | null; alvo: string; ativa: boolean; arquivada: boolean }

interface Consulta { t: number; consulta: string }

const segundos = (t: number) => `${String(Math.floor(t / 60)).padStart(2, "0")}:${(t % 60).toFixed(1).padStart(4, "0")}`;

/** A gravação toca aqui mesmo: a de terminal só com o que apareceu na tela, a de banco como a lista das consultas.
 * Abrir fica registrado na auditoria. */
function Gravacao({ sessao, aoFechar }: { sessao: Sessao | null; aoFechar: () => void }) {
  // A gaveta só monta o conteúdo depois de abrir: o player espera o lugar existir.
  const [lugar, setLugar] = useState<HTMLDivElement | null>(null);
  const [erro, setErro] = useState<string | null>(null);
  const [consultas, setConsultas] = useState<Consulta[] | null>(null);
  useEffect(() => {
    if (!sessao || !lugar) return;
    setErro(null);
    setConsultas(null);
    let player: { dispose: () => void } | null = null;
    fetch(`/api/sessoes/${sessao.id}/gravacao`, { credentials: "same-origin" })
      .then(async (r) => {
        if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail ?? "Não foi possível abrir a gravação.");
        return { texto: await r.text(), deBanco: (r.headers.get("Content-Type") ?? "").includes("ndjson") };
      })
      .then(({ texto, deBanco }) => {
        if (deBanco) setConsultas(texto.split("\n").filter(Boolean).map((l) => JSON.parse(l) as Consulta));
        else player = create({ data: texto }, lugar, { fit: "width", idleTimeLimit: 2, theme: "asciinema", autoPlay: true });
      })
      .catch((e: Error) => setErro(e.message));
    return () => player?.dispose();
  }, [sessao, lugar]);
  return (
    <Drawer opened={!!sessao} onClose={aoFechar} size="xl" title={sessao ? `${sessao.pessoa} em ${sessao.alvo}` : ""}>
      {erro ? <Text size="sm" c="red.4">{erro}</Text> : (
        <Box ref={setLugar}>
          {consultas && (consultas.length === 0 ? <Text size="sm" c="dimmed">Nenhuma consulta nesta sessão.</Text> : (
            <ScrollArea>
              <Table>
                <Table.Thead><Table.Tr><Table.Th w={80}>Tempo</Table.Th><Table.Th>Consulta</Table.Th></Table.Tr></Table.Thead>
                <Table.Tbody>
                  {consultas.map((c, i) => (
                    <Table.Tr key={i}>
                      <Table.Td className="numero"><Text size="xs">{segundos(c.t)}</Text></Table.Td>
                      <Table.Td><Code block className="mono" style={{ whiteSpace: "pre-wrap" }}>{c.consulta}</Code></Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            </ScrollArea>
          ))}
        </Box>
      )}
    </Drawer>
  );
}

export function Sessoes() {
  const pode = usePode();
  const [ativas, setAtivas] = useState("0");
  const [encerrando, setEncerrando] = useState<Sessao | null>(null);
  const [assistindo, setAssistindo] = useState<Sessao | null>(null);
  const { dados, erro, recarregar } = useDados<Sessao[]>(`/api/sessoes?ativas=${ativas === "1"}`);
  const encerrar = async () => {
    await enviar(`/api/sessoes/${encerrando!.id}/encerrar`);
    setEncerrando(null);
    recarregar();
  };
  return (
    <>
      <Cabecalho titulo="Sessões" ajuda="Quem está, ou esteve, dentro dos servidores e bancos pelo bastion. Toda sessão é gravada (nos bancos, cada consulta), e a gravação fica arquivada no Den para sempre, com prova de que não foi alterada.">
        <SegmentedControl size="xs" value={ativas} onChange={setAtivas} data={[{ value: "0", label: "Todas" }, { value: "1", label: "Só conectadas agora" }]} />
        <Button onClick={recarregar}>Atualizar</Button>
      </Cabecalho>
      <Painel>
        {!dados ? <Carregando erro={erro} /> : (
          <Tabela linhas={dados} chave={(s) => s.id} vazio={ativas === "1" ? "Ninguém conectado agora." : "Nenhuma sessão ainda."} colunas={[
            { titulo: "Pessoa", celula: (s) => <Text size="sm">{s.pessoa ?? "-"}</Text> },
            { titulo: "Onde", celula: (s) => <Text size="sm">{s.alvo}</Text> },
            { titulo: "Protocolo", celula: (s) => <Text size="sm" tt="uppercase">{s.protocolo}</Text> },
            { titulo: "De onde", celula: (s) => <Text size="xs" className="mono">{s.origem ?? "-"}</Text> },
            { titulo: "Início", celula: (s) => <Data valor={s.inicio} /> },
            { titulo: "Fim", celula: (s) => <Data valor={s.fim} /> },
            { titulo: "Estado", celula: (s) => (
              <Group gap={6} wrap="nowrap">
                <Estado tipo={s.ativa ? "vigente" : "vencida"}>{s.ativa ? "Conectada" : "Encerrada"}</Estado>
                {s.arquivada && <Estado tipo="ativa">Gravação arquivada</Estado>}
              </Group>
            ) },
            { titulo: "", celula: (s) => (
              <AcoesDaLinha rotulo="Ações da sessão" itens={[
                { texto: /postgres|mysql/i.test(s.protocolo) ? "Ver consultas" : "Assistir gravação", aoClicar: () => setAssistindo(s) },
                ...(s.ativa && pode("revogar_acessos") ? [{ texto: "Derrubar agora", perigo: true, aoClicar: () => setEncerrando(s) }] : []),
              ]} />
            ) },
          ]} />
        )}
      </Painel>
      <Gravacao sessao={assistindo} aoFechar={() => setAssistindo(null)} />
      <Modal opened={!!encerrando} onClose={() => setEncerrando(null)} title="Derrubar sessão">
        <Stack>
          <Text size="sm"><b>{encerrando?.pessoa}</b> sai de <b>{encerrando?.alvo}</b> agora. O acesso continua valendo: para tirar de vez, revogue em Acessos.</Text>
          <Group justify="flex-end">
            <Button variant="subtle" color="gray" onClick={() => setEncerrando(null)}>Cancelar</Button>
            <Button variant="filled" color="red" onClick={encerrar}>Derrubar</Button>
          </Group>
        </Stack>
      </Modal>
    </>
  );
}
