import { Alert, Button, Group, Modal, Select, Stack, Text, TextInput } from "@mantine/core";
import { useState } from "react";

import { detalhe, enviar, pedir, useDados, usePode } from "../api";
import { AcoesDaLinha, Cabecalho, Carregando, Data, Painel, Tabela } from "../componentes";
import type { Recurso } from "./Catalogo";

interface Regra { id: string; nome: string; criada_em: string; direito_a: string; recurso_a: string; direito_b: string; recurso_b: string }
interface Violacao { regra: string; identidade_id: string; identidade: string; direito_a: string; direito_b: string }

export function Segregacao() {
  const pode = usePode();
  const gerir = pode("gerir_governanca");
  const [criando, setCriando] = useState(false);
  const [nome, setNome] = useState("");
  const [a, setA] = useState<string | null>(null);
  const [b, setB] = useState<string | null>(null);
  const [erro, setErro] = useState<string | null>(null);
  const regras = useDados<Regra[]>("/api/segregacao");
  const violacoes = useDados<Violacao[]>("/api/segregacao/violacoes");
  const recursos = useDados<Recurso[]>(criando ? "/api/recursos" : null);
  const opcoes = (recursos.dados ?? []).map((r) => ({ group: r.nome, items: r.direitos.map((d) => ({ value: d.id, label: d.nome })) })).filter((g) => g.items.length);

  const criar = async () => {
    setErro(null);
    const r = await enviar("/api/segregacao", { nome, direito_a: a, direito_b: b });
    if (!r.ok) {
      setErro(await detalhe(r));
      return;
    }
    setNome(""); setA(null); setB(null); setCriando(false);
    regras.recarregar();
    violacoes.recarregar();
  };
  return (
    <>
      <Cabecalho titulo="Segregação de funções" ajuda="Pares de direitos que não ficam com a mesma pessoa. O Den barra o pedido, a aprovação ou o papel que juntaria os dois, e mostra quem já estava em conflito.">
        {gerir && <Button variant="filled" onClick={() => setCriando(true)}>Nova regra</Button>}
      </Cabecalho>
      <Stack>
        {violacoes.dados && violacoes.dados.length > 0 && (
          <Painel titulo="Conflitos para resolver">
            <Tabela linhas={violacoes.dados} chave={(v) => v.regra + v.identidade_id} vazio="" colunas={[
              { titulo: "Quem", celula: (v) => <Text size="sm">{v.identidade}</Text> },
              { titulo: "Regra", celula: (v) => <Text size="sm">{v.regra}</Text> },
              { titulo: "Tem os dois", celula: (v) => <Text size="sm" c="orange.4">◆ {v.direito_a} e {v.direito_b}</Text> },
            ]} />
            <Text size="xs" c="dimmed" mt="xs">Revogue um dos dois em Pedidos e concessões, ou numa revisão de acesso.</Text>
          </Painel>
        )}
        <Painel titulo="Regras">
          {!regras.dados ? <Carregando erro={regras.erro} /> : (
            <Tabela linhas={regras.dados} chave={(r) => r.id} vazio="Nenhuma regra ainda." colunas={[
              { titulo: "Regra", celula: (r) => <Text size="sm">{r.nome}</Text> },
              { titulo: "Este direito", celula: (r) => <Text size="sm">{r.direito_a} · {r.recurso_a}</Text> },
              { titulo: "não fica com quem tem", celula: (r) => <Text size="sm">{r.direito_b} · {r.recurso_b}</Text> },
              { titulo: "Criada", celula: (r) => <Data valor={r.criada_em} /> },
              { titulo: "", celula: (r) => gerir ? (
                <AcoesDaLinha rotulo="Ações da regra" itens={[{ texto: "Apagar", perigo: true, aoClicar: async () => {
                  await pedir(`/api/segregacao/${r.id}`, { method: "DELETE" }); regras.recarregar(); violacoes.recarregar();
                } }]} />
              ) : null },
            ]} />
          )}
        </Painel>
      </Stack>
      <Modal opened={criando} onClose={() => setCriando(false)} title="Nova regra de segregação">
        <Stack>
          <TextInput label="Nome" placeholder="Quem cria fornecedor não aprova pagamento" value={nome} onChange={(e) => setNome(e.currentTarget.value)} required />
          <Select label="Este direito" searchable data={opcoes} value={a} onChange={setA} />
          <Select label="não fica com quem tem este" searchable data={opcoes} value={b} onChange={setB} />
          {erro && <Alert color="red" variant="light" p="xs"><Text size="sm">{erro}</Text></Alert>}
          <Group justify="flex-end">
            <Button variant="subtle" color="gray" onClick={() => setCriando(false)}>Cancelar</Button>
            <Button variant="filled" disabled={!nome || !a || !b} onClick={criar}>Criar</Button>
          </Group>
        </Stack>
      </Modal>
    </>
  );
}
