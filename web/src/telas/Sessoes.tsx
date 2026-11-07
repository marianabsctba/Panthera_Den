import "asciinema-player/dist/bundle/asciinema-player.css";

import { Box, Button, Drawer, Group, Modal, SegmentedControl, Stack, Text } from "@mantine/core";
import { create } from "asciinema-player";
import { useEffect, useState } from "react";

import { enviar, useDados, usePode } from "../api";
import { AcoesDaLinha, Cabecalho, Carregando, Data, Estado, Painel, Tabela } from "../componentes";

interface Sessao { id: string; pessoa: string | null; protocolo: string; origem: string | null; inicio: string; fim: string | null; alvo: string; ativa: boolean; arquivada: boolean }

/** A gravação toca aqui mesmo, só com o que apareceu na tela. Abrir fica registrado na auditoria. */
function Gravacao({ sessao, aoFechar }: { sessao: Sessao | null; aoFechar: () => void }) {
  // A gaveta só monta o conteúdo depois de abrir: o player espera o lugar existir.
  const [lugar, setLugar] = useState<HTMLDivElement | null>(null);
  const [erro, setErro] = useState<string | null>(null);
  useEffect(() => {
    if (!sessao || !lugar) return;
    setErro(null);
    let player: { dispose: () => void } | null = null;
    fetch(`/api/sessoes/${sessao.id}/gravacao`, { credentials: "same-origin" })
      .then(async (r) => {
        if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail ?? "Não foi possível abrir a gravação.");
        return r.text();
      })
      .then((texto) => {
        player = create({ data: texto }, lugar, { fit: "width", idleTimeLimit: 2, theme: "asciinema", autoPlay: true });
      })
      .catch((e: Error) => setErro(e.message));
    return () => player?.dispose();
  }, [sessao, lugar]);
  return (
    <Drawer opened={!!sessao} onClose={aoFechar} size="xl" title={sessao ? `${sessao.pessoa} em ${sessao.alvo}` : ""}>
      {erro ? <Text size="sm" c="red.4">{erro}</Text> : <Box ref={setLugar} />}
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
      <Cabecalho titulo="Sessões" ajuda="Quem está, ou esteve, dentro dos servidores pelo bastion. Toda sessão é gravada, e a gravação fica arquivada no Den para sempre, com prova de que não foi alterada.">
        <SegmentedControl size="xs" value={ativas} onChange={setAtivas} data={[{ value: "0", label: "Todas" }, { value: "1", label: "Só conectadas agora" }]} />
        <Button onClick={recarregar}>Atualizar</Button>
      </Cabecalho>
      <Painel>
        {!dados ? <Carregando erro={erro} /> : (
          <Tabela linhas={dados} chave={(s) => s.id} vazio={ativas === "1" ? "Ninguém conectado agora." : "Nenhuma sessão ainda."} colunas={[
            { titulo: "Pessoa", celula: (s) => <Text size="sm">{s.pessoa ?? "-"}</Text> },
            { titulo: "Servidor", celula: (s) => <Text size="sm">{s.alvo}</Text> },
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
                { texto: "Assistir gravação", aoClicar: () => setAssistindo(s) },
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
