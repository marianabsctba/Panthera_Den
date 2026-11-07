import { Alert, Badge, Button, Code, Group, Modal, NumberInput, Select, Stack, Switch, Table, Text, TextInput } from "@mantine/core";
import { useState } from "react";

import { detalhe, enviar, useDados, useEu, usePode } from "../api";
import { Cabecalho, Carregando, Painel, Privilegiado, Vazio } from "../componentes";
import { TIPOS_DE_RECURSO } from "../formato";

export interface Direito { id: string; recurso_id: string; nome: string; privilegiado: boolean; exige_aprovacao: boolean; horas_maximas: number | null; vigentes: number }
export interface Recurso { id: string; tipo: string; nome: string; criado_em: string; alvo_host: string | null; alvo_porta: number | null; alvo_usuario: string | null; direitos: Direito[] }

function NovoRecurso({ aberto, aoFechar, aoCriar }: { aberto: boolean; aoFechar: () => void; aoCriar: () => void }) {
  const [tipo, setTipo] = useState("aplicacao");
  const [nome, setNome] = useState("");
  const [bastion, setBastion] = useState(false);
  const [host, setHost] = useState("");
  const [porta, setPorta] = useState<number | string>(22);
  const [usuario, setUsuario] = useState("");
  const [erro, setErro] = useState<string | null>(null);
  const criar = async () => {
    setErro(null);
    const alvo = tipo === "servidor" && bastion ? { alvo_host: host.trim(), alvo_porta: Number(porta), alvo_usuario: usuario.trim() } : {};
    const r = await enviar("/api/recursos", { tipo, nome, ...alvo });
    if (!r.ok) {
      setErro(await detalhe(r));
      return;
    }
    setNome("");
    aoCriar();
  };
  return (
    <Modal opened={aberto} onClose={aoFechar} title="Novo recurso">
      <Stack>
        <Select label="Tipo" value={tipo} onChange={(v) => setTipo(v ?? "aplicacao")} allowDeselect={false} data={Object.entries(TIPOS_DE_RECURSO).map(([value, label]) => ({ value, label }))} />
        <TextInput label="Nome" placeholder="ERP, banco de vendas, conta da nuvem" value={nome} onChange={(e) => setNome(e.currentTarget.value)} required />
        {tipo === "servidor" && (
          <>
            <Switch label="Acesso pelo bastion" description="SSH com sessão gravada, liberado só pelo tempo aprovado" checked={bastion} onChange={(e) => setBastion(e.currentTarget.checked)} />
            {bastion && (
              <Group grow align="flex-start">
                <TextInput label="Endereço" placeholder="10.0.0.12" value={host} onChange={(e) => setHost(e.currentTarget.value)} required />
                <NumberInput label="Porta" min={1} max={65535} value={porta} onChange={setPorta} />
                <TextInput label="Usuário" placeholder="admin" value={usuario} onChange={(e) => setUsuario(e.currentTarget.value)} required />
              </Group>
            )}
          </>
        )}
        {erro && <Alert color="red" variant="light" p="xs"><Text size="sm">{erro}</Text></Alert>}
        <Group justify="flex-end">
          <Button variant="subtle" color="gray" onClick={aoFechar}>Cancelar</Button>
          <Button variant="filled" onClick={criar}>Criar</Button>
        </Group>
      </Stack>
    </Modal>
  );
}

function NovoDireito({ recurso, aoFechar, aoCriar }: { recurso: Recurso | null; aoFechar: () => void; aoCriar: () => void }) {
  const [nome, setNome] = useState("");
  const [privilegiado, setPrivilegiado] = useState(false);
  const [aprovacao, setAprovacao] = useState(true);
  const [horas, setHoras] = useState<number | string>(8);
  const [erro, setErro] = useState<string | null>(null);
  const criar = async () => {
    setErro(null);
    const r = await enviar(`/api/recursos/${recurso!.id}/direitos`, { nome, privilegiado, exige_aprovacao: privilegiado || aprovacao, horas_maximas: Number(horas) || null });
    if (!r.ok) {
      setErro(await detalhe(r));
      return;
    }
    setNome("");
    aoCriar();
  };
  return (
    <Modal opened={!!recurso} onClose={aoFechar} title={`Novo direito em ${recurso?.nome ?? ""}`}>
      <Stack>
        <TextInput label="Nome" placeholder="leitura, administrador" value={nome} onChange={(e) => setNome(e.currentTarget.value)} required />
        <Switch label="Privilegiado" description="Sempre com aprovação e no máximo 12 horas" checked={privilegiado} onChange={(e) => { setPrivilegiado(e.currentTarget.checked); if (e.currentTarget.checked) setHoras((h) => Math.min(Number(h) || 8, 12)); }} />
        <Switch label="Exige aprovação" checked={privilegiado || aprovacao} disabled={privilegiado} onChange={(e) => setAprovacao(e.currentTarget.checked)} />
        <NumberInput label="Duração máxima em horas" description={privilegiado ? undefined : "Vazio para sem prazo"} min={1} max={privilegiado ? 12 : 9600} value={horas} onChange={setHoras} />
        {erro && <Alert color="red" variant="light" p="xs"><Text size="sm">{erro}</Text></Alert>}
        <Group justify="flex-end">
          <Button variant="subtle" color="gray" onClick={aoFechar}>Cancelar</Button>
          <Button variant="filled" onClick={criar}>Criar</Button>
        </Group>
      </Stack>
    </Modal>
  );
}

export function Catalogo() {
  const eu = useEu();
  const pode = usePode();
  const [criando, setCriando] = useState(false);
  const [noRecurso, setNoRecurso] = useState<Recurso | null>(null);
  const { dados, erro, recarregar } = useDados<Recurso[]>("/api/recursos");
  const gerir = pode("gerir_catalogo");
  return (
    <>
      <Cabecalho titulo="Recursos e direitos" ajuda="O que se pode pedir. Cada recurso tem os seus direitos, com prazo máximo e regra de aprovação.">
        {gerir && <Button variant="filled" onClick={() => setCriando(true)}>Novo recurso</Button>}
      </Cabecalho>
      {!dados ? <Carregando erro={erro} /> : dados.length === 0 ? <Painel><Vazio>Nenhum recurso cadastrado.</Vazio></Painel> : (
        <Stack>
          {dados.map((r) => (
            <Painel key={r.id} titulo={r.nome} acao={<Group gap="xs"><Badge variant="light" color="gray" tt="none">{TIPOS_DE_RECURSO[r.tipo]}</Badge>{r.alvo_host && <Badge variant="outline" color="pink" tt="none">bastion</Badge>}{gerir && <Button size="xs" onClick={() => setNoRecurso(r)}>Novo direito</Button>}</Group>}>
              {r.alvo_host && (
                <Text size="xs" c="dimmed" mb="sm">
                  Com o acesso liberado, entre com <Code className="mono">{`ssh -p 2232 "${eu.email}:den-${r.id}"@${window.location.hostname}`}</Code>
                </Text>
              )}
              {r.direitos.length === 0 ? <Text size="sm" c="dimmed">Nenhum direito ainda.</Text> : (
                <Table>
                  <Table.Thead><Table.Tr><Table.Th>Direito</Table.Th><Table.Th>Aprovação</Table.Th><Table.Th>Prazo máximo</Table.Th><Table.Th ta="right">Vigentes</Table.Th></Table.Tr></Table.Thead>
                  <Table.Tbody>
                    {r.direitos.map((d) => (
                      <Table.Tr key={d.id}>
                        <Table.Td><Group gap={6}><Text size="sm">{d.nome}</Text>{d.privilegiado && <Privilegiado />}</Group></Table.Td>
                        <Table.Td><Text size="sm">{d.exige_aprovacao ? "Exige" : "Automática"}</Text></Table.Td>
                        <Table.Td><Text size="sm">{d.horas_maximas ? `${d.horas_maximas} h` : "sem prazo"}</Text></Table.Td>
                        <Table.Td ta="right" className="numero">{d.vigentes}</Table.Td>
                      </Table.Tr>
                    ))}
                  </Table.Tbody>
                </Table>
              )}
            </Painel>
          ))}
        </Stack>
      )}
      <NovoRecurso aberto={criando} aoFechar={() => setCriando(false)} aoCriar={() => { setCriando(false); recarregar(); }} />
      <NovoDireito recurso={noRecurso} aoFechar={() => setNoRecurso(null)} aoCriar={() => { setNoRecurso(null); recarregar(); }} />
    </>
  );
}
