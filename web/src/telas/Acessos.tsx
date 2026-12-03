import { Alert, Button, Group, Modal, NumberInput, SegmentedControl, Select, Stack, Tabs, Text, TextInput, Textarea } from "@mantine/core";
import { useState } from "react";

import { detalhe, enviar, useDados, useEu, usePode } from "../api";
import { AcoesDaLinha, Cabecalho, Carregando, Data, Estado, Painel, Privilegiado, Tabela } from "../componentes";
import { TIPOS, falta } from "../formato";
import type { Recurso } from "./Catalogo";
import type { Identidade } from "./Identidades";

interface Pedido {
  id: string; estado: string; motivo: string; criado_em: string; decidido_em: string | null; motivo_da_decisao: string | null; horas: number | null;
  chamado: string | null; chamado_conferido: { sistema: string; titulo: string | null; situacao: string | null } | null;
  identidade_id: string; identidade: string; tipo_da_identidade: string; dono_id: string | null; solicitante_id: string; solicitante: string;
  decidido_por: string | null; direito: string; privilegiado: boolean; recurso: string;
}

interface Concessao {
  id: string; inicio: string; expira_em: string | null; revogada_em: string | null; motivo_da_revogacao: string | null;
  identidade_id: string; identidade: string; tipo_da_identidade: string; direito: string; privilegiado: boolean; recurso: string; revogada_por: string | null;
}

const ESTADOS_DO_PEDIDO: Record<string, string> = { pendente: "Pendente", aprovado: "Aprovado", negado: "Negado", cancelado: "Cancelado" };

function NovoPedido({ aberto, aoFechar, aoPedir }: { aberto: boolean; aoFechar: () => void; aoPedir: () => void }) {
  const eu = useEu();
  const pode = usePode();
  const [direito, setDireito] = useState<string | null>(null);
  const [para, setPara] = useState<string | null>(null);
  const [motivo, setMotivo] = useState("");
  const [horas, setHoras] = useState<number | string>("");
  const [chamado, setChamado] = useState("");
  const [erro, setErro] = useState<string | null>(null);
  // A chave muda a cada formulário novo: clicar duas vezes no mesmo pedido não pede duas vezes.
  const [chave, setChave] = useState(() => crypto.randomUUID());
  const recursos = useDados<Recurso[]>(aberto ? "/api/recursos" : null);
  const identidades = useDados<{ itens: Identidade[] }>(aberto ? "/api/identidades" : null);
  const possiveis = (identidades.dados?.itens ?? []).filter((i) => i.estado === "ativa"
    && (i.id === eu.identidade_id || pode("pedir_para_outros") || i.dono_id === eu.identidade_id));
  const escolhido = recursos.dados?.flatMap((r) => r.direitos).find((d) => d.id === direito);

  const pedir = async () => {
    setErro(null);
    const r = await enviar("/api/pedidos", { direito_id: direito, identidade_id: para ?? eu.identidade_id, motivo, horas: Number(horas) || null,
      chamado: chamado.trim() || null }, { "Idempotency-Key": chave });
    if (!r.ok) {
      setErro(await detalhe(r));
      return;
    }
    setMotivo(""); setHoras(""); setDireito(null); setChave(crypto.randomUUID());
    aoPedir();
  };

  return (
    <Modal opened={aberto} onClose={aoFechar} title="Pedir acesso">
      <Stack>
        <Select label="Acesso" searchable required value={direito} onChange={setDireito}
          data={(recursos.dados ?? []).map((r) => ({ group: r.nome, items: r.direitos.map((d) => ({ value: d.id, label: `${d.nome}${d.privilegiado ? " (privilegiado)" : ""}` })) }))
            .filter((g) => g.items.length)} />
        <Select label="Para" value={para ?? eu.identidade_id} onChange={setPara} allowDeselect={false}
          data={possiveis.map((i) => ({ value: i.id, label: i.id === eu.identidade_id ? `${i.nome} (você)` : `${i.nome} · ${TIPOS[i.tipo]}` }))} />
        <NumberInput label="Por quantas horas" min={1} max={escolhido?.horas_maximas ?? 9600} value={horas} onChange={setHoras}
          description={escolhido?.horas_maximas ? `No máximo ${escolhido.horas_maximas} horas` : "Vazio para sem prazo"} />
        <Textarea label="Motivo" description="Quem decide lê isto" value={motivo} onChange={(e) => setMotivo(e.currentTarget.value)} required />
        <TextInput label="Chamado" description="O número no Jira ou no ServiceNow (CHG0012345, OPS-123). O Den confere se está aberto." placeholder="opcional, a não ser que a organização exija"
          value={chamado} onChange={(e) => setChamado(e.currentTarget.value)} />
        {erro && <Alert color="red" variant="light" p="xs"><Text size="sm">{erro}</Text></Alert>}
        <Group justify="flex-end">
          <Button variant="subtle" color="gray" onClick={aoFechar}>Cancelar</Button>
          <Button variant="filled" onClick={pedir}>Pedir</Button>
        </Group>
      </Stack>
    </Modal>
  );
}

function Decisao({ pedido, aprovar, aoFechar, aoDecidir }: { pedido: Pedido | null; aprovar: boolean; aoFechar: () => void; aoDecidir: () => void }) {
  const [motivo, setMotivo] = useState("");
  const [erro, setErro] = useState<string | null>(null);
  const decidir = async () => {
    setErro(null);
    const r = await enviar(`/api/pedidos/${pedido!.id}/decidir`, { aprovar, motivo });
    if (!r.ok) {
      setErro(await detalhe(r));
      return;
    }
    setMotivo("");
    aoDecidir();
  };
  return (
    <Modal opened={!!pedido} onClose={aoFechar} title={aprovar ? "Aprovar pedido" : "Negar pedido"}>
      {pedido && (
        <Stack>
          <Text size="sm"><b>{pedido.identidade}</b> quer <b>{pedido.direito}</b> em <b>{pedido.recurso}</b>{pedido.horas ? ` por ${pedido.horas} h` : ", sem prazo"}.</Text>
          <Text size="sm" c="dimmed">“{pedido.motivo}”, pedido por {pedido.solicitante}.</Text>
          {pedido.chamado && <Text size="sm">Chamado <b className="mono">{pedido.chamado}</b>{pedido.chamado_conferido ? `: ${pedido.chamado_conferido.titulo ?? ""} (${pedido.chamado_conferido.situacao ?? "aberto"}, conferido no ${pedido.chamado_conferido.sistema})` : " (não conferido)"}</Text>}
          <Textarea label={aprovar ? "Observação" : "Motivo"} required={!aprovar} value={motivo} onChange={(e) => setMotivo(e.currentTarget.value)} />
          {erro && <Alert color="red" variant="light" p="xs"><Text size="sm">{erro}</Text></Alert>}
          <Group justify="flex-end">
            <Button variant="subtle" color="gray" onClick={aoFechar}>Cancelar</Button>
            <Button variant="filled" color={aprovar ? undefined : "red"} onClick={decidir}>{aprovar ? "Aprovar" : "Negar"}</Button>
          </Group>
        </Stack>
      )}
    </Modal>
  );
}

function Revogacao({ concessao, aoFechar, aoRevogar }: { concessao: Concessao | null; aoFechar: () => void; aoRevogar: () => void }) {
  const [motivo, setMotivo] = useState("");
  const [erro, setErro] = useState<string | null>(null);
  const revogar = async () => {
    setErro(null);
    const r = await enviar(`/api/concessoes/${concessao!.id}/revogar`, { motivo });
    if (!r.ok) {
      setErro(await detalhe(r));
      return;
    }
    setMotivo("");
    aoRevogar();
  };
  return (
    <Modal opened={!!concessao} onClose={aoFechar} title="Revogar acesso">
      {concessao && (
        <Stack>
          <Text size="sm"><b>{concessao.identidade}</b> perde <b>{concessao.direito}</b> em <b>{concessao.recurso}</b> agora.</Text>
          <Textarea label="Motivo" required value={motivo} onChange={(e) => setMotivo(e.currentTarget.value)} />
          {erro && <Alert color="red" variant="light" p="xs"><Text size="sm">{erro}</Text></Alert>}
          <Group justify="flex-end">
            <Button variant="subtle" color="gray" onClick={aoFechar}>Cancelar</Button>
            <Button variant="filled" color="red" onClick={revogar}>Revogar</Button>
          </Group>
        </Stack>
      )}
    </Modal>
  );
}

function Pedidos({ versao }: { versao: number }) {
  const eu = useEu();
  const pode = usePode();
  const [estado, setEstado] = useState("pendente");
  const [decisao, setDecisao] = useState<{ pedido: Pedido; aprovar: boolean } | null>(null);
  const { dados, erro, recarregar } = useDados<Pedido[]>(`/api/pedidos?estado=${estado}&v=${versao}`);
  // Quem pede, recebe ou responde pela identidade não decide: a tela nem oferece, e a API recusa.
  const podeDecidir = (p: Pedido) => pode("decidir_pedidos") && p.estado === "pendente"
    && ![p.solicitante_id, p.identidade_id, p.dono_id].includes(eu.identidade_id);
  return (
    <>
      <Group mb="sm"><SegmentedControl size="xs" value={estado} onChange={setEstado} data={Object.entries(ESTADOS_DO_PEDIDO).map(([value, label]) => ({ value, label }))} /></Group>
      {!dados ? <Carregando erro={erro} /> : (
        <Tabela linhas={dados} chave={(p) => p.id} vazio="Nenhum pedido aqui." colunas={[
          { titulo: "Para", celula: (p) => <><Text size="sm">{p.identidade}</Text><Text size="xs" c="dimmed">{TIPOS[p.tipo_da_identidade]}</Text></> },
          { titulo: "Acesso", celula: (p) => <Group gap={6} wrap="nowrap"><Text size="sm">{p.direito} · {p.recurso}</Text>{p.privilegiado && <Privilegiado />}</Group> },
          { titulo: "Prazo", celula: (p) => <Text size="sm" c="dimmed">{p.horas ? `${p.horas} h` : "sem prazo"}</Text> },
          { titulo: "Motivo", celula: (p) => <Stack gap={2}><Text size="sm" lineClamp={2}>{p.motivo}</Text>{p.chamado && <Text size="xs" c="dimmed" className="mono">{p.chamado}</Text>}</Stack> },
          { titulo: "Pedido por", celula: (p) => <Text size="sm">{p.solicitante}</Text> },
          { titulo: "Quando", celula: (p) => <Data valor={p.criado_em} /> },
          { titulo: "Estado", celula: (p) => <Estado tipo={p.estado}>{ESTADOS_DO_PEDIDO[p.estado]}{p.decidido_por ? ` por ${p.decidido_por}` : ""}</Estado> },
          { titulo: "", celula: (p) => podeDecidir(p) ? (
            <AcoesDaLinha rotulo="Decidir" itens={[
              { texto: "Aprovar", aoClicar: () => setDecisao({ pedido: p, aprovar: true }) },
              { texto: "Negar", perigo: true, aoClicar: () => setDecisao({ pedido: p, aprovar: false }) },
            ]} />
          ) : null },
        ]} />
      )}
      <Decisao pedido={decisao?.pedido ?? null} aprovar={decisao?.aprovar ?? true} aoFechar={() => setDecisao(null)} aoDecidir={() => { setDecisao(null); recarregar(); }} />
    </>
  );
}

function Concessoes({ versao }: { versao: number }) {
  const pode = usePode();
  const [vigentes, setVigentes] = useState("1");
  const [revogando, setRevogando] = useState<Concessao | null>(null);
  const { dados, erro, recarregar } = useDados<Concessao[]>(`/api/concessoes?vigentes=${vigentes === "1"}&v=${versao}`);
  return (
    <>
      <Group mb="sm"><SegmentedControl size="xs" value={vigentes} onChange={setVigentes} data={[{ value: "1", label: "Vigentes" }, { value: "0", label: "Todas" }]} /></Group>
      {!dados ? <Carregando erro={erro} /> : (
        <Tabela linhas={dados} chave={(c) => c.id} vazio="Nenhum acesso aqui." colunas={[
          { titulo: "Quem", celula: (c) => <><Text size="sm">{c.identidade}</Text><Text size="xs" c="dimmed">{TIPOS[c.tipo_da_identidade]}</Text></> },
          { titulo: "Acesso", celula: (c) => <Group gap={6} wrap="nowrap"><Text size="sm">{c.direito} · {c.recurso}</Text>{c.privilegiado && <Privilegiado />}</Group> },
          { titulo: "Desde", celula: (c) => <Data valor={c.inicio} /> },
          { titulo: "Vence", celula: (c) => c.revogada_em ? <Text size="sm" c="dimmed">-</Text> : <Text size="sm">{falta(c.expira_em)}</Text> },
          { titulo: "Estado", celula: (c) => c.revogada_em
            ? <Estado tipo={c.motivo_da_revogacao === "venceu o prazo" ? "vencida" : "revogada"}>{c.motivo_da_revogacao === "venceu o prazo" ? "Venceu" : `Revogada${c.revogada_por ? ` por ${c.revogada_por}` : ""}`}</Estado>
            : <Estado tipo="vigente">Vigente</Estado> },
          { titulo: "", celula: (c) => pode("revogar_acessos") && !c.revogada_em ? (
            <AcoesDaLinha rotulo="Ações do acesso" itens={[{ texto: "Revogar agora", perigo: true, aoClicar: () => setRevogando(c) }]} />
          ) : null },
        ]} />
      )}
      <Revogacao concessao={revogando} aoFechar={() => setRevogando(null)} aoRevogar={() => { setRevogando(null); recarregar(); }} />
    </>
  );
}

export function Acessos() {
  const pode = usePode();
  const [pedindo, setPedindo] = useState(false);
  const [versao, setVersao] = useState(0);
  return (
    <>
      <Cabecalho titulo="Acessos" ajuda="Pedidos esperando decisão e acessos concedidos. Quem pede não aprova o próprio pedido, e acesso com prazo vence sozinho.">
        {pode("pedir_acesso") && <Button variant="filled" onClick={() => setPedindo(true)}>Pedir acesso</Button>}
      </Cabecalho>
      <Painel>
        <Tabs defaultValue="pedidos">
          <Tabs.List mb="sm">
            <Tabs.Tab value="pedidos">Pedidos</Tabs.Tab>
            <Tabs.Tab value="concessoes">Concessões</Tabs.Tab>
          </Tabs.List>
          <Tabs.Panel value="pedidos"><Pedidos versao={versao} /></Tabs.Panel>
          <Tabs.Panel value="concessoes"><Concessoes versao={versao} /></Tabs.Panel>
        </Tabs>
      </Painel>
      <NovoPedido aberto={pedindo} aoFechar={() => setPedindo(false)} aoPedir={() => { setPedindo(false); setVersao((v) => v + 1); }} />
    </>
  );
}
