import { Alert, Button, Drawer, Group, Modal, NumberInput, Progress, SegmentedControl, Select, Stack, Tabs, Text, Textarea, TextInput } from "@mantine/core";
import { useState } from "react";

import { detalhe, enviar, useDados, usePode } from "../api";
import { AcoesDaLinha, Cabecalho, Carregando, Data, Estado, Painel, Privilegiado, Tabela } from "../componentes";
import { TIPOS, falta } from "../formato";
import type { Recurso } from "./Catalogo";

interface Campanha {
  id: string; nome: string; escopo: string; prazo: string; sem_resposta: string; estado: string; criada_em: string; encerrada_em: string | null; responsavel: string;
  itens: number; decididos: number; revogados: number; sem_revisor: number;
}
interface Item { id: string; decisao: string | null; decidida_em: string | null; decidida_por: string | null; comentario: string | null; identidade: string; tipo_da_identidade: string; direito: string; privilegiado: boolean; recurso: string; revisor: string | null }
interface Minha { id: string; campanha: string; prazo: string; identidade: string; tipo_da_identidade: string; cargo: string | null; departamento: string | null; direito: string; privilegiado: boolean; recurso: string; inicio: string; expira_em: string | null; veio_de_papel: boolean }

const ESCOPOS: Record<string, string> = { todos: "Todos os acessos", privilegiados: "Só privilegiados", recurso: "Um recurso" };

function MinhasRevisoes() {
  const { dados, erro, recarregar } = useDados<Minha[]>("/api/revisoes/minhas");
  const [revogando, setRevogando] = useState<Minha | null>(null);
  const [motivo, setMotivo] = useState("");
  const [falha, setFalha] = useState<string | null>(null);
  const decidir = async (item: Minha, decisao: "manter" | "revogar", comentario = "") => {
    setFalha(null);
    const r = await enviar(`/api/revisoes/${item.id}/decidir`, { decisao, comentario });
    if (!r.ok) {
      setFalha(await detalhe(r));
      return;
    }
    setRevogando(null);
    setMotivo("");
    recarregar();
  };
  if (!dados) return <Carregando erro={erro} />;
  return (
    <>
      {falha && <Alert color="red" variant="light" mb="sm" p="xs"><Text size="sm">{falha}</Text></Alert>}
      <Tabela linhas={dados} chave={(m) => m.id} vazio="Nada para você revisar agora." colunas={[
        { titulo: "Quem", celula: (m) => <><Text size="sm">{m.identidade}</Text><Text size="xs" c="dimmed">{[TIPOS[m.tipo_da_identidade], m.cargo, m.departamento].filter(Boolean).join(" · ")}</Text></> },
        { titulo: "Acesso", celula: (m) => <Group gap={6} wrap="nowrap"><Text size="sm">{m.direito} · {m.recurso}</Text>{m.privilegiado && <Privilegiado />}</Group> },
        { titulo: "Desde", celula: (m) => <><Data valor={m.inicio} />{m.veio_de_papel && <Text size="xs" c="dimmed">por papel</Text>}</> },
        { titulo: "Campanha", celula: (m) => <><Text size="sm">{m.campanha}</Text><Text size="xs" c="dimmed">termina em {falta(m.prazo)}</Text></> },
        { titulo: "", celula: (m) => (
          <Group gap="xs" wrap="nowrap" justify="flex-end">
            <Button size="xs" variant="subtle" color="red" onClick={() => setRevogando(m)}>Tirar</Button>
            <Button size="xs" variant="filled" onClick={() => decidir(m, "manter")}>Manter</Button>
          </Group>
        ) },
      ]} />
      <Modal opened={!!revogando} onClose={() => setRevogando(null)} title="Tirar acesso">
        <Stack>
          <Text size="sm"><b>{revogando?.identidade}</b> perde <b>{revogando?.direito}</b> em <b>{revogando?.recurso}</b> agora.</Text>
          <Textarea label="Por quê" value={motivo} onChange={(e) => setMotivo(e.currentTarget.value)} required />
          <Group justify="flex-end">
            <Button variant="subtle" color="gray" onClick={() => setRevogando(null)}>Cancelar</Button>
            <Button variant="filled" color="red" onClick={() => decidir(revogando!, "revogar", motivo)}>Tirar acesso</Button>
          </Group>
        </Stack>
      </Modal>
    </>
  );
}

function ItensDaCampanha({ campanha, aoFechar }: { campanha: Campanha | null; aoFechar: () => void }) {
  const { dados, erro } = useDados<Item[]>(campanha ? `/api/campanhas/${campanha.id}` : null);
  return (
    <Drawer opened={!!campanha} onClose={aoFechar} size="xl" title={campanha?.nome}>
      {!dados ? <Carregando erro={erro} /> : (
        <Tabela linhas={dados} chave={(i) => i.id} vazio="Nenhum item." colunas={[
          { titulo: "Quem", celula: (i) => <Text size="sm">{i.identidade}</Text> },
          { titulo: "Acesso", celula: (i) => <Text size="sm">{i.direito} · {i.recurso}</Text> },
          { titulo: "Revisor", celula: (i) => <Text size="sm" c={i.revisor ? undefined : "orange.4"}>{i.revisor ?? "◆ sem revisor"}</Text> },
          { titulo: "Decisão", celula: (i) => i.decisao
            ? <Estado tipo={i.decisao === "manter" ? "vigente" : "revogada"}>{i.decisao === "manter" ? "Manter" : "Tirar"}{i.decidida_por ? ` · ${i.decidida_por}` : ""}</Estado>
            : <Estado tipo="pendente">Pendente</Estado> },
        ]} />
      )}
    </Drawer>
  );
}

function NovaCampanha({ aberta, aoFechar, aoCriar }: { aberta: boolean; aoFechar: () => void; aoCriar: () => void }) {
  const [nome, setNome] = useState("");
  const [escopo, setEscopo] = useState("todos");
  const [recurso, setRecurso] = useState<string | null>(null);
  const [dias, setDias] = useState<number | string>(14);
  const [semResposta, setSemResposta] = useState("revogar");
  const [erro, setErro] = useState<string | null>(null);
  const recursos = useDados<Recurso[]>(aberta && escopo === "recurso" ? "/api/recursos" : null);
  const criar = async () => {
    setErro(null);
    const r = await enviar("/api/campanhas", { nome, escopo, recurso_id: escopo === "recurso" ? recurso : null, dias: Number(dias), sem_resposta: semResposta });
    if (!r.ok) {
      setErro(await detalhe(r));
      return;
    }
    setNome("");
    aoCriar();
  };
  return (
    <Modal opened={aberta} onClose={aoFechar} title="Nova revisão de acesso">
      <Stack>
        <TextInput label="Nome" placeholder="Revisão do 1º trimestre" value={nome} onChange={(e) => setNome(e.currentTarget.value)} required />
        <Select label="O que revisar" data={Object.entries(ESCOPOS).map(([value, label]) => ({ value, label }))} value={escopo} onChange={(v) => setEscopo(v ?? "todos")} allowDeselect={false} />
        {escopo === "recurso" && <Select label="Recurso" searchable data={(recursos.dados ?? []).map((r) => ({ value: r.id, label: r.nome }))} value={recurso} onChange={setRecurso} />}
        <NumberInput label="Prazo em dias" min={1} max={90} value={dias} onChange={setDias} />
        <Stack gap={4}>
          <Text size="sm" fw={500}>Quem não responder no prazo</Text>
          <SegmentedControl value={semResposta} onChange={setSemResposta} data={[{ value: "revogar", label: "Perde o acesso" }, { value: "manter", label: "Mantém o acesso" }]} />
        </Stack>
        <Text size="xs" c="dimmed">Cada acesso vai para o gestor da pessoa, ou para quem responde pela máquina ou pelo agente. Sem um deles, vai para você.</Text>
        {erro && <Alert color="red" variant="light" p="xs"><Text size="sm">{erro}</Text></Alert>}
        <Group justify="flex-end">
          <Button variant="subtle" color="gray" onClick={aoFechar}>Cancelar</Button>
          <Button variant="filled" onClick={criar}>Abrir revisão</Button>
        </Group>
      </Stack>
    </Modal>
  );
}

function Campanhas({ versao }: { versao: number }) {
  const pode = usePode();
  const { dados, erro, recarregar } = useDados<Campanha[]>(`/api/campanhas?v=${versao}`);
  const [aberta, setAberta] = useState<Campanha | null>(null);
  if (!dados) return <Carregando erro={erro} />;
  return (
    <>
      <Tabela linhas={dados} chave={(c) => c.id} vazio="Nenhuma revisão aberta ainda." colunas={[
        { titulo: "Revisão", celula: (c) => <><Text size="sm">{c.nome}</Text><Text size="xs" c="dimmed">{ESCOPOS[c.escopo]} · por {c.responsavel}</Text></> },
        { titulo: "Andamento", celula: (c) => (
          <Stack gap={2} miw={160}>
            <Progress value={c.itens ? (100 * c.decididos) / c.itens : 0} size="sm" />
            <Text size="xs" c="dimmed">{c.decididos} de {c.itens} · {c.revogados} tirados{c.sem_revisor ? ` · ${c.sem_revisor} sem revisor` : ""}</Text>
          </Stack>
        ) },
        { titulo: "Prazo", celula: (c) => c.estado === "aberta" ? <Text size="sm">{falta(c.prazo)}</Text> : <Data valor={c.encerrada_em} /> },
        { titulo: "Sem resposta", celula: (c) => <Text size="sm">{c.sem_resposta === "revogar" ? "Perde o acesso" : "Mantém"}</Text> },
        { titulo: "Estado", celula: (c) => <Estado tipo={c.estado === "aberta" ? "pendente" : "vencida"}>{c.estado === "aberta" ? "Aberta" : "Encerrada"}</Estado> },
        { titulo: "", celula: (c) => (
          <AcoesDaLinha rotulo="Ações da revisão" itens={[
            { texto: "Ver itens", aoClicar: () => setAberta(c) },
            ...(c.estado === "aberta" && pode("gerir_governanca") ? [{ texto: "Encerrar agora", perigo: true, aoClicar: async () => { await enviar(`/api/campanhas/${c.id}/encerrar`); recarregar(); } }] : []),
          ]} />
        ) },
      ]} />
      <ItensDaCampanha campanha={aberta} aoFechar={() => setAberta(null)} />
    </>
  );
}

export function Revisoes() {
  const pode = usePode();
  const [criando, setCriando] = useState(false);
  const [versao, setVersao] = useState(0);
  return (
    <>
      <Cabecalho titulo="Revisões de acesso" ajuda="Cada acesso vigente vai para quem responde pela pessoa confirmar ou tirar. Ninguém revisa o próprio acesso, e o prazo aplica a regra escolhida a quem não respondeu.">
        {pode("gerir_governanca") && <Button variant="filled" onClick={() => setCriando(true)}>Nova revisão</Button>}
      </Cabecalho>
      <Painel>
        <Tabs defaultValue="minhas">
          <Tabs.List mb="sm">
            <Tabs.Tab value="minhas">Para eu revisar</Tabs.Tab>
            {pode("ver_governanca") && <Tabs.Tab value="campanhas">Todas as revisões</Tabs.Tab>}
          </Tabs.List>
          <Tabs.Panel value="minhas"><MinhasRevisoes /></Tabs.Panel>
          {pode("ver_governanca") && <Tabs.Panel value="campanhas"><Campanhas versao={versao} /></Tabs.Panel>}
        </Tabs>
      </Painel>
      <NovaCampanha aberta={criando} aoFechar={() => setCriando(false)} aoCriar={() => { setCriando(false); setVersao((v) => v + 1); }} />
    </>
  );
}
