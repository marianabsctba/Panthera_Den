import { Alert, Badge, Button, Group, Modal, Select, Stack, Text, TextInput } from "@mantine/core";
import { useState } from "react";

import { detalhe, enviar, pedir, useDados, usePode } from "../api";
import { AcoesDaLinha, Cabecalho, Carregando, Painel, Vazio } from "../componentes";
import type { Recurso } from "./Catalogo";
import type { Identidade } from "./Identidades";

interface Papel {
  id: string; nome: string; descricao: string | null; area_automatica: string | null; pessoas: number;
  direitos: { id: string; nome: string; recurso: string }[];
  atribuicoes: { id: string; origem: string; identidade_id: string; nome: string }[];
}

function NovoPapel({ aberto, aoFechar, aoCriar }: { aberto: boolean; aoFechar: () => void; aoCriar: () => void }) {
  const [nome, setNome] = useState("");
  const [descricao, setDescricao] = useState("");
  const [area, setArea] = useState("");
  const [erro, setErro] = useState<string | null>(null);
  const criar = async () => {
    setErro(null);
    const r = await enviar("/api/papeis", { nome, descricao: descricao || null, area_automatica: area.trim() || null });
    if (!r.ok) {
      setErro(await detalhe(r));
      return;
    }
    setNome(""); setDescricao(""); setArea("");
    aoCriar();
  };
  return (
    <Modal opened={aberto} onClose={aoFechar} title="Novo papel">
      <Stack>
        <TextInput label="Nome" placeholder="Financeiro, Atendimento" value={nome} onChange={(e) => setNome(e.currentTarget.value)} required />
        <TextInput label="Descrição" value={descricao} onChange={(e) => setDescricao(e.currentTarget.value)} />
        <TextInput label="Automático para a área" description="Quem for desta área recebe o papel sozinho, e perde ao mudar de área. Vazio para atribuir na mão."
          placeholder="Financeiro" value={area} onChange={(e) => setArea(e.currentTarget.value)} />
        {erro && <Alert color="red" variant="light" p="xs"><Text size="sm">{erro}</Text></Alert>}
        <Group justify="flex-end">
          <Button variant="subtle" color="gray" onClick={aoFechar}>Cancelar</Button>
          <Button variant="filled" onClick={criar}>Criar</Button>
        </Group>
      </Stack>
    </Modal>
  );
}

/** Uma escolha, um botão: serve tanto para incluir direito quanto para atribuir a alguém. */
function Escolha({ titulo, rotulo, opcoes, aberta, aoFechar, aoEscolher }: {
  titulo: string; rotulo: string; opcoes: { value: string; label: string }[] | { group: string; items: { value: string; label: string }[] }[];
  aberta: boolean; aoFechar: () => void; aoEscolher: (valor: string) => Promise<string | null>;
}) {
  const [valor, setValor] = useState<string | null>(null);
  const [erro, setErro] = useState<string | null>(null);
  const confirmar = async () => {
    setErro(await aoEscolher(valor!));
  };
  return (
    <Modal opened={aberta} onClose={() => { setErro(null); aoFechar(); }} title={titulo}>
      <Stack>
        <Select label={rotulo} searchable data={opcoes} value={valor} onChange={setValor} />
        {erro && <Alert color="red" variant="light" p="xs"><Text size="sm">{erro}</Text></Alert>}
        <Group justify="flex-end">
          <Button variant="subtle" color="gray" onClick={aoFechar}>Cancelar</Button>
          <Button variant="filled" disabled={!valor} onClick={confirmar}>Confirmar</Button>
        </Group>
      </Stack>
    </Modal>
  );
}

export function Papeis() {
  const pode = usePode();
  const gerir = pode("gerir_governanca");
  const [criando, setCriando] = useState(false);
  const [incluindo, setIncluindo] = useState<Papel | null>(null);
  const [atribuindo, setAtribuindo] = useState<Papel | null>(null);
  const { dados, erro, recarregar } = useDados<Papel[]>("/api/papeis");
  const recursos = useDados<Recurso[]>(incluindo ? "/api/recursos" : null);
  const pessoas = useDados<{ itens: Identidade[] }>(atribuindo ? "/api/identidades?tipo=pessoa" : null);

  const responder = async (r: Response) => {
    if (!r.ok) return detalhe(r);
    setIncluindo(null);
    setAtribuindo(null);
    recarregar();
    return null;
  };
  return (
    <>
      <Cabecalho titulo="Papéis" ajuda="Pacotes de direitos. Papel automático vai para quem é da área e sai quando a pessoa muda de área. Acesso privilegiado não entra em papel: ele é pedido a cada vez.">
        {gerir && <Button variant="filled" onClick={() => setCriando(true)}>Novo papel</Button>}
      </Cabecalho>
      {!dados ? <Carregando erro={erro} /> : dados.length === 0 ? <Painel><Vazio>Nenhum papel ainda.</Vazio></Painel> : (
        <Stack>
          {dados.map((p) => (
            <Painel key={p.id} titulo={p.nome} acao={
              <Group gap="xs">
                {p.area_automatica ? <Badge variant="outline" color="pink" tt="none">automático: {p.area_automatica}</Badge> : <Badge variant="light" color="gray" tt="none">manual</Badge>}
                <Badge variant="light" color="gray" tt="none">{p.pessoas} pessoa{p.pessoas === 1 ? "" : "s"}</Badge>
                {gerir && <Button size="xs" onClick={() => setIncluindo(p)}>Incluir direito</Button>}
                {gerir && !p.area_automatica && <Button size="xs" onClick={() => setAtribuindo(p)}>Atribuir</Button>}
              </Group>
            }>
              {p.descricao && <Text size="sm" c="dimmed" mb="xs">{p.descricao}</Text>}
              <Group gap="xs" mb="sm">
                {p.direitos.length === 0 ? <Text size="sm" c="dimmed">Nenhum direito ainda.</Text> : p.direitos.map((d) => (
                  <Badge key={d.id} variant="light" color="gray" tt="none" size="lg" rightSection={gerir ? (
                    <AcoesDaLinha rotulo={`Ações de ${d.nome}`} itens={[{ texto: "Tirar do papel", perigo: true, aoClicar: async () => {
                      await pedir(`/api/papeis/${p.id}/direitos/${d.id}`, { method: "DELETE" }); recarregar();
                    } }]} />
                  ) : undefined}>{d.nome} · {d.recurso}</Badge>
                ))}
              </Group>
              {p.atribuicoes.length > 0 && (
                <Text size="xs" c="dimmed">
                  Com o papel: {p.atribuicoes.map((a) => a.nome).join(", ")}
                </Text>
              )}
              {gerir && p.atribuicoes.some((a) => a.origem === "manual") && (
                <Group gap={4} mt={4}>
                  {p.atribuicoes.filter((a) => a.origem === "manual").map((a) => (
                    <Button key={a.id} size="compact-xs" variant="subtle" color="gray" onClick={async () => {
                      await enviar(`/api/atribuicoes/${a.id}/remover`, { motivo: "removido na tela de papéis" }); recarregar();
                    }}>Tirar de {a.nome}</Button>
                  ))}
                </Group>
              )}
            </Painel>
          ))}
        </Stack>
      )}
      <NovoPapel aberto={criando} aoFechar={() => setCriando(false)} aoCriar={() => { setCriando(false); recarregar(); }} />
      <Escolha titulo={`Incluir direito em ${incluindo?.nome ?? ""}`} rotulo="Direito" aberta={!!incluindo} aoFechar={() => setIncluindo(null)}
        opcoes={(recursos.dados ?? []).map((r) => ({ group: r.nome, items: r.direitos.filter((d) => !d.privilegiado && !d.horas_maximas).map((d) => ({ value: d.id, label: d.nome })) }))
          .filter((g) => g.items.length)}
        aoEscolher={async (v) => responder(await enviar(`/api/papeis/${incluindo!.id}/direitos`, { direito_id: v }))} />
      <Escolha titulo={`Atribuir ${atribuindo?.nome ?? ""}`} rotulo="Pessoa" aberta={!!atribuindo} aoFechar={() => setAtribuindo(null)}
        opcoes={(pessoas.dados?.itens ?? []).filter((i) => i.estado === "ativa").map((i) => ({ value: i.id, label: i.nome }))}
        aoEscolher={async (v) => responder(await enviar(`/api/papeis/${atribuindo!.id}/atribuir`, { identidade_id: v }))} />
    </>
  );
}
