import "asciinema-player/dist/bundle/asciinema-player.css";

import { Box, Button, Code, Drawer, Group, Modal, ScrollArea, SegmentedControl, Slider, Stack, Table, Text } from "@mantine/core";
import { create } from "asciinema-player";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import { enviar, useDados, usePode } from "../api";
import { AcoesDaLinha, Cabecalho, Carregando, Data, Estado, Painel, Tabela } from "../componentes";

interface Sessao { id: string; pessoa: string | null; protocolo: string; origem: string | null; inicio: string; fim: string | null; alvo: string; ativa: boolean; arquivada: boolean }

interface Consulta { t: number; consulta: string }
interface Chamada { t: number; metodo: string; caminho: string; status: number }
interface Quadro { type: string; time: number; width?: number; height?: number; rect?: { x: number; y: number; width: number; height: number }; keyframe?: boolean; data?: string }

const segundos = (t: number) => `${String(Math.floor(t / 60)).padStart(2, "0")}:${(t % 60).toFixed(1).padStart(4, "0")}`;

/** O terminal toca no player do asciinema, só com o que apareceu na tela. */
function Terminal({ texto }: { texto: string }) {
  const [lugar, setLugar] = useState<HTMLDivElement | null>(null);
  useEffect(() => {
    if (!lugar) return;
    const player = create({ data: texto }, lugar, { fit: "width", idleTimeLimit: 2, theme: "asciinema", autoPlay: true });
    return () => player.dispose();
  }, [texto, lugar]);
  return <Box ref={setLugar} />;
}

/** A área de trabalho toca num canvas: cada quadro é um pedaço da tela, em PNG, no ponto em que apareceu. Voltar no
 * tempo redesenha a partir do último quadro inteiro (keyframe) antes dali. */
function AreaDeTrabalho({ eventos }: { eventos: Quadro[] }) {
  const quadros = useMemo(() => eventos.filter((q) => q.type === "png_image" && q.rect && q.data), [eventos]);
  // O tamanho da tela vem do próprio registro; sem ele, do maior quadro.
  const tamanho = eventos.find((q) => q.type === "resize" && q.width && q.height);
  const [tela, setTela] = useState<HTMLCanvasElement | null>(null);
  const [agora, setAgora] = useState(0);
  const [tocando, setTocando] = useState(true);
  const imagens = useMemo(() => quadros.map((q) => Object.assign(new Image(), { src: `data:image/png;base64,${q.data}` })), [quadros]);
  const duracao = eventos.length ? eventos[eventos.length - 1].time : 0;
  const largura = tamanho?.width ?? Math.max(1, ...quadros.map((q) => q.rect!.x + q.rect!.width));
  const altura = tamanho?.height ?? Math.max(1, ...quadros.map((q) => q.rect!.y + q.rect!.height));
  const desenhado = useRef(-1);

  const desenhar = useCallback((ate: number) => {
    const ctx = tela?.getContext("2d");
    if (!ctx) return;
    let ultimo = -1;
    // No fim da barra vale tudo: o passo dela é de 0,1 s e o último quadro pode cair depois do último passo.
    const limite = ate >= duracao - 0.25 ? Infinity : ate;
    for (let i = 0; i < quadros.length && quadros[i].time <= limite; i++) ultimo = i;
    let inicio = desenhado.current + 1;
    if (ultimo < desenhado.current) {
      // Voltou: recomeça do quadro inteiro mais recente.
      inicio = 0;
      for (let i = ultimo; i >= 0; i--) if (quadros[i].keyframe) { inicio = i; break; }
      ctx.fillStyle = "#000";
      ctx.fillRect(0, 0, largura, altura);
    }
    for (let i = inicio; i <= ultimo; i++) {
      const r = quadros[i].rect!;
      if (imagens[i].complete) ctx.drawImage(imagens[i], r.x, r.y, r.width, r.height);
      else imagens[i].onload = () => ctx.drawImage(imagens[i], r.x, r.y, r.width, r.height);
    }
    desenhado.current = ultimo;
  }, [tela, quadros, imagens, largura, altura, duracao]);

  useEffect(() => {
    if (!tocando) return;
    let quadro = 0;
    let antes = performance.now();
    const passo = (instante: number) => {
      setAgora((t) => {
        const novo = Math.min(duracao, t + (instante - antes) / 1000);
        if (novo >= duracao) setTocando(false);
        return novo;
      });
      antes = instante;
      quadro = requestAnimationFrame(passo);
    };
    quadro = requestAnimationFrame(passo);
    return () => cancelAnimationFrame(quadro);
  }, [tocando, duracao]);

  useEffect(() => desenhar(agora), [agora, desenhar]);

  if (!quadros.length) return <Text size="sm" c="dimmed">Nenhuma imagem nesta sessão.</Text>;
  return (
    <Stack gap="xs">
      <canvas ref={setTela} width={largura} height={altura} style={{ width: "100%", background: "#000", borderRadius: 6 }} />
      <Group gap="sm" wrap="nowrap">
        <Button size="xs" variant="light" miw={84} onClick={() => { if (agora >= duracao) setAgora(0); setTocando((v) => !v); }}>{tocando ? "Pausar" : "Tocar"}</Button>
        <Slider style={{ flex: 1 }} min={0} max={duracao} step={0.1} value={agora} label={segundos} onChange={(v) => { setTocando(false); setAgora(v); }} />
        <Text size="xs" className="numero" miw={110} ta="right">{segundos(agora)} / {segundos(duracao)}</Text>
      </Group>
      <Text size="xs" c="dimmed">Só o que apareceu na tela. Teclas e cliques não são guardados.</Text>
    </Stack>
  );
}

function Lista<T>({ itens, vazio, colunas }: { itens: T[]; vazio: string; colunas: { titulo: string; celula: (i: T) => React.ReactNode; w?: number }[] }) {
  if (!itens.length) return <Text size="sm" c="dimmed">{vazio}</Text>;
  return (
    <ScrollArea>
      <Table>
        <Table.Thead><Table.Tr>{colunas.map((c) => <Table.Th key={c.titulo} w={c.w}>{c.titulo}</Table.Th>)}</Table.Tr></Table.Thead>
        <Table.Tbody>
          {itens.map((item, i) => <Table.Tr key={i}>{colunas.map((c) => <Table.Td key={c.titulo}>{c.celula(item)}</Table.Td>)}</Table.Tr>)}
        </Table.Tbody>
      </Table>
    </ScrollArea>
  );
}

const tempo = (t: number) => <Text size="xs" className="numero">{segundos(t)}</Text>;

/** A gravação toca aqui mesmo, de acordo com o que a sessão era: terminal, área de trabalho, banco ou cluster.
 * Abrir fica registrado na auditoria. */
function Gravacao({ sessao, aoFechar }: { sessao: Sessao | null; aoFechar: () => void }) {
  const [erro, setErro] = useState<string | null>(null);
  const [gravacao, setGravacao] = useState<{ formato: string; texto: string } | null>(null);
  useEffect(() => {
    if (!sessao) return;
    setErro(null);
    setGravacao(null);
    fetch(`/api/sessoes/${sessao.id}/gravacao`, { credentials: "same-origin" })
      .then(async (r) => {
        if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail ?? "Não foi possível abrir a gravação.");
        setGravacao({ formato: r.headers.get("X-Den-Formato") ?? "asciicast-v2", texto: await r.text() });
      })
      .catch((e: Error) => setErro(e.message));
  }, [sessao]);
  const linhas = <T,>() => gravacao!.texto.split("\n").filter(Boolean).map((l) => JSON.parse(l) as T);
  return (
    <Drawer opened={!!sessao} onClose={aoFechar} size="xl" title={sessao ? `${sessao.pessoa} em ${sessao.alvo}` : ""}>
      {erro ? <Text size="sm" c="red.4">{erro}</Text> : !gravacao ? <Carregando /> : (
        gravacao.formato === "consultas-v1" ? (
          <Lista itens={linhas<Consulta>()} vazio="Nenhuma consulta nesta sessão." colunas={[
            { titulo: "Tempo", w: 80, celula: (c) => tempo(c.t) },
            { titulo: "Consulta", celula: (c) => <Code block className="mono" style={{ whiteSpace: "pre-wrap" }}>{c.consulta}</Code> },
          ]} />
        ) : gravacao.formato === "kubernetes-v1" ? (
          <Lista itens={linhas<Chamada>()} vazio="Nenhuma chamada ao cluster nesta sessão." colunas={[
            { titulo: "Tempo", w: 80, celula: (c) => tempo(c.t) },
            { titulo: "Método", w: 80, celula: (c) => <Text size="xs" className="mono">{c.metodo}</Text> },
            { titulo: "Caminho", celula: (c) => <Text size="xs" className="mono" style={{ wordBreak: "break-all" }}>{c.caminho}</Text> },
            { titulo: "Resposta", w: 80, celula: (c) => <Text size="xs" className="numero" c={c.status >= 400 ? "red.4" : undefined}>{c.status}</Text> },
          ]} />
        ) : gravacao.formato === "tela-v1" ? (
          <AreaDeTrabalho eventos={linhas<Quadro>()} />
        ) : <Terminal texto={gravacao.texto} />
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
      <Cabecalho titulo="Sessões" ajuda="Quem está, ou esteve, dentro dos servidores, bancos e clusters pelo bastion. Toda sessão é gravada: a tela, cada consulta ao banco e cada chamada ao cluster, e a gravação fica arquivada no Den para sempre, com prova de que não foi alterada.">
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
                { texto: /postgres|mysql/i.test(s.protocolo) ? "Ver consultas" : /kubernetes/i.test(s.protocolo) ? "Ver chamadas ao cluster" : "Assistir gravação", aoClicar: () => setAssistindo(s) },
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
