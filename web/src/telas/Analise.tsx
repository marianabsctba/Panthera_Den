import { Alert, Badge, Button, Code, Group, Modal, SegmentedControl, Select, Stack, Switch, Text, TextInput } from "@mantine/core";
import { useMemo, useState } from "react";

import { detalhe, enviar, useDados, usePode } from "../api";
import { Cabecalho, Carregando, Data, Painel, Tabela } from "../componentes";
import { ACOES_DA_ANALISE, GRAVIDADES } from "./Sessoes";

interface Evento { id: string; sessao_id: string; pessoa: string | null; protocolo: string; regra: string; gravidade: string; trecho: string; momento: number; acao: string; criado_em: string; recurso: string }
interface Regra { id: string; nome: string; onde: string; padrao: string; gravidade: string; acao: string; de_fabrica: boolean; ativa: boolean; criada_por: string }

const ONDE: Record<string, string> = { terminal: "Terminal", banco: "Banco", cluster: "Cluster" };
const ACOES_DA_REGRA: Record<string, string> = { alertar: "Alertar", encerrar: "Derrubar a sessão", encerrar_e_revogar: "Derrubar e revogar o acesso" };

function Gravidade({ valor }: { valor: string }) {
  return <Badge size="sm" variant="light" color={GRAVIDADES[valor][0]} tt="none">{GRAVIDADES[valor][1]}</Badge>;
}

export function Analise() {
  const pode = usePode();
  const gerir = pode("gerir_governanca");
  const { dados, erro, recarregar } = useDados<{ eventos: Evento[]; regras: Regra[] }>("/api/analise");
  const [filtro, setFiltro] = useState("graves");
  const [criando, setCriando] = useState(false);
  const [nova, setNova] = useState({ nome: "", onde: "terminal", padrao: "", gravidade: "alta", acao: "alertar" });
  const [erroNoModal, setErroNoModal] = useState<string | null>(null);
  const eventos = useMemo(() => (dados?.eventos ?? []).filter((e) => filtro === "todos" || ["alta", "critica"].includes(e.gravidade)), [dados, filtro]);

  const ligar = async (r: Regra, ativa: boolean) => {
    await enviar(`/api/regras-de-sessao/${r.id}/ligar`, { ativa });
    recarregar();
  };
  const criar = async () => {
    const r = await enviar("/api/regras-de-sessao", nova);
    if (!r.ok) {
      setErroNoModal(await detalhe(r));
      return;
    }
    setCriando(false);
    setNova({ nome: "", onde: "terminal", padrao: "", gravidade: "alta", acao: "alertar" });
    recarregar();
  };

  if (!dados) return <><Cabecalho titulo="Análise de sessão" ajuda="Regras de risco nas sessões do bastion." /><Carregando erro={erro} /></>;
  return (
    <>
      <Cabecalho titulo="Análise de sessão" ajuda="O Den acompanha as sessões do bastion enquanto acontecem: o que aparece no terminal, as consultas ao banco e as chamadas ao cluster passam pelas regras de risco. A regra que bate vira alerta, com o momento na gravação, e pode derrubar a sessão na hora ou derrubar e revogar o acesso. O Den age em segundos, depois do comando: ele derruba, mas não impede o que já foi feito.">
        {gerir && <Button variant="filled" onClick={() => setCriando(true)}>Nova regra</Button>}
      </Cabecalho>
      <Stack>
        <Painel titulo="Alertas" acao={<SegmentedControl size="xs" value={filtro} onChange={setFiltro} data={[{ value: "graves", label: "Altos e críticos" }, { value: "todos", label: "Todos" }]} />}>
          <Tabela linhas={eventos} chave={(e) => e.id} vazio="Nenhum alerta." colunas={[
            { titulo: "Quando", celula: (e) => <Data valor={e.criado_em} /> },
            { titulo: "Quem", celula: (e) => <Stack gap={2}><Text size="sm">{e.pessoa ?? "-"}</Text><Text size="xs" c="dimmed">{e.recurso} · {e.protocolo}</Text></Stack> },
            { titulo: "Regra", celula: (e) => <Stack gap={4} align="flex-start"><Gravidade valor={e.gravidade} /><Text size="sm">{e.regra}</Text></Stack> },
            { titulo: "O que aconteceu", celula: (e) => <Code className="mono" style={{ whiteSpace: "pre-wrap", wordBreak: "break-all" }}>{e.trecho}</Code> },
            { titulo: "Ação", celula: (e) => <Text size="sm" c={e.acao === "alertou" ? undefined : "red.4"}>{ACOES_DA_ANALISE[e.acao]}</Text> },
          ]} />
        </Painel>
        <Painel titulo="Regras">
          <Tabela linhas={dados.regras} chave={(r) => r.id} vazio="" colunas={[
            { titulo: "Regra", celula: (r) => <Stack gap={2}><Text size="sm">{r.nome}</Text><Text size="xs" c="dimmed">{r.de_fabrica ? "de fábrica" : `criada por ${r.criada_por}`}</Text></Stack> },
            { titulo: "Onde", celula: (r) => <Text size="sm">{ONDE[r.onde]}</Text> },
            { titulo: "Gravidade", celula: (r) => <Gravidade valor={r.gravidade} /> },
            { titulo: "Ação", celula: (r) => <Text size="sm" c={r.acao === "alertar" ? undefined : "red.4"}>{ACOES_DA_REGRA[r.acao]}</Text> },
            { titulo: "Padrão", celula: (r) => <Code className="mono" style={{ wordBreak: "break-all" }}>{r.padrao}</Code> },
            { titulo: "Ligada", celula: (r) => <Switch checked={r.ativa} disabled={!gerir} onChange={(e) => ligar(r, e.currentTarget.checked)} aria-label={`Ligar ${r.nome}`} /> },
          ]} />
        </Painel>
      </Stack>
      <Modal opened={criando} onClose={() => setCriando(false)} title="Nova regra" size="lg">
        <Stack>
          <TextInput label="Nome" placeholder="Mexer no banco de produção" value={nova.nome} onChange={(e) => setNova({ ...nova, nome: e.currentTarget.value })} />
          <Group grow>
            <Select label="Onde" value={nova.onde} allowDeselect={false} onChange={(v) => setNova({ ...nova, onde: v! })} data={Object.entries(ONDE).map(([value, label]) => ({ value, label }))} />
            <Select label="Gravidade" value={nova.gravidade} allowDeselect={false} onChange={(v) => setNova({ ...nova, gravidade: v! })}
              data={Object.entries(GRAVIDADES).map(([value, [, label]]) => ({ value, label }))} />
            <Select label="Ação" value={nova.acao} allowDeselect={false} onChange={(v) => setNova({ ...nova, acao: v! })}
              data={Object.entries(ACOES_DA_REGRA).map(([value, label]) => ({ value, label }))} />
          </Group>
          <TextInput label="Padrão" description={nova.onde === "cluster" ? "Expressão regular sobre \"MÉTODO caminho\", ex.: ^DELETE .*/pods/" : "Expressão regular, sem diferença de maiúsculas, sobre cada linha do terminal ou cada consulta"}
            className="mono" value={nova.padrao} onChange={(e) => setNova({ ...nova, padrao: e.currentTarget.value })} />
          {nova.acao !== "alertar" && <Alert color="orange" variant="light" p="xs"><Text size="sm">Esta regra derruba a sessão sem perguntar{nova.acao === "encerrar_e_revogar" ? " e tira o acesso da pessoa" : ""}. Teste o padrão antes com a ação "Alertar".</Text></Alert>}
          {erroNoModal && <Alert color="red" variant="light" p="xs"><Text size="sm">{erroNoModal}</Text></Alert>}
          <Group justify="flex-end">
            <Button variant="subtle" color="gray" onClick={() => setCriando(false)}>Cancelar</Button>
            <Button variant="filled" disabled={!nova.nome.trim() || !nova.padrao} onClick={criar}>Criar</Button>
          </Group>
        </Stack>
      </Modal>
    </>
  );
}
