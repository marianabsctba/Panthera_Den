import { Alert, Button, Code, Group, Modal, Stack, Text, TextInput } from "@mantine/core";
import { useState } from "react";

import { detalhe, enviar, useDados } from "../api";
import { AcoesDaLinha, Cabecalho, Carregando, Data, Estado, Painel, SegredoUmaVez, Tabela } from "../componentes";

interface Chave { id: string; nome: string; inicio: string; criada_em: string; usada_em: string | null; revogada_em: string | null; criada_por: string }

export function Chaves() {
  const [criando, setCriando] = useState(false);
  const [nome, setNome] = useState("");
  const [erro, setErro] = useState<string | null>(null);
  const [nova, setNova] = useState<string | null>(null);
  const { dados, erro: erroDaLista, recarregar } = useDados<Chave[]>("/api/chaves");
  const criar = async () => {
    setErro(null);
    const r = await enviar("/api/chaves", { nome });
    if (!r.ok) {
      setErro(await detalhe(r));
      return;
    }
    setNova((await r.json()).chave);
    setNome("");
    setCriando(false);
    recarregar();
  };
  const exemplo = [
    `curl -X POST ${window.location.origin}/api/v1/verificar \\`,
    `  -H "Authorization: Bearer den_..." -H "Content-Type: application/json" \\`,
    `  -d '{"identidade": "pessoa@empresa.com", "direito": "<id do direito>"}'`,
  ].join("\n");
  return (
    <>
      <Cabecalho titulo="Chaves de API" ajuda="Para os sistemas da organização perguntarem ao Den se alguém pode fazer algo. Cada chave vale só para esta organização.">
        <Button variant="filled" onClick={() => setCriando(true)}>Nova chave</Button>
      </Cabecalho>
      <Stack>
        <Painel>
          {!dados ? <Carregando erro={erroDaLista} /> : (
            <Tabela linhas={dados} chave={(c) => c.id} vazio="Nenhuma chave criada." colunas={[
              { titulo: "Nome", celula: (c) => <Text size="sm">{c.nome}</Text> },
              { titulo: "Começa com", celula: (c) => <Text size="xs" className="mono">{c.inicio}…</Text> },
              { titulo: "Criada por", celula: (c) => <Text size="sm">{c.criada_por}</Text> },
              { titulo: "Criada", celula: (c) => <Data valor={c.criada_em} /> },
              { titulo: "Último uso", celula: (c) => <Data valor={c.usada_em} /> },
              { titulo: "Estado", celula: (c) => <Estado tipo={c.revogada_em ? "revogada" : "ativa"}>{c.revogada_em ? "Revogada" : "Ativa"}</Estado> },
              { titulo: "", celula: (c) => c.revogada_em ? null : (
                <AcoesDaLinha rotulo="Ações da chave" itens={[{ texto: "Revogar", perigo: true, aoClicar: async () => { await enviar(`/api/chaves/${c.id}/revogar`); recarregar(); } }]} />
              ) },
            ]} />
          )}
        </Painel>
        <Painel titulo="Como perguntar">
          <Text size="sm" mb="xs">A resposta é <Code>{`{"pode": true}`}</Code> ou <Code>{`{"pode": false}`}</Code>. Na dúvida, o Den responde que não.</Text>
          <Code block className="mono">{exemplo}</Code>
        </Painel>
      </Stack>
      <Modal opened={criando} onClose={() => setCriando(false)} title="Nova chave">
        <Stack>
          <TextInput label="Nome" description="Para reconhecer onde a chave é usada" placeholder="ERP, portal do cliente" value={nome} onChange={(e) => setNome(e.currentTarget.value)} required />
          {erro && <Alert color="red" variant="light" p="xs"><Text size="sm">{erro}</Text></Alert>}
          <Group justify="flex-end">
            <Button variant="subtle" color="gray" onClick={() => setCriando(false)}>Cancelar</Button>
            <Button variant="filled" onClick={criar}>Criar</Button>
          </Group>
        </Stack>
      </Modal>
      <SegredoUmaVez titulo="Chave criada" segredo={nova} aoFechar={() => setNova(null)}
        explicacao="Guarde esta chave no sistema que vai usá-la. O Den não mostra de novo: se perder, revogue e crie outra." />
    </>
  );
}
