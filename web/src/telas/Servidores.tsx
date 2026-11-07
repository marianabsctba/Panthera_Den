import { Alert, Button, Code, CopyButton, Group, Stack, Text } from "@mantine/core";
import { IconPlugConnected, IconTerminal2 } from "@tabler/icons-react";
import { useCallback, useEffect, useState } from "react";

import { useDados } from "../api";
import { Cabecalho, Carregando, Painel, Privilegiado, Tabela } from "../componentes";
import { falta } from "../formato";

interface Servidor { recurso_id: string; nome: string; alvo_usuario: string; direito: string; privilegiado: boolean; expira_em: string | null }
interface PedidoDoSsh { id: string; protocol: string; address?: string; started: string; identification_string: string }

// A API do bastion responde no mesmo endereço do Den, pela borda: o navegador fala com ela como fala com a console.
const BASTION = "/@warpgate/api";

/** O SSH pede aprovação no navegador: o link que ele mostra traz o pedido depois do #, e esta tela o destaca. */
const pedidoDoEndereco = () => window.location.hash.match(/login\/([0-9a-f-]{36})/i)?.[1] ?? null;

async function conectarAoBastion() {
  // O login do bastion é o mesmo do Den: quem já entrou aqui passa direto, sem digitar nada.
  const r = await fetch(`${BASTION}/sso/providers/den/start?next=${encodeURIComponent("/servidores" + window.location.hash)}`, { credentials: "same-origin" });
  if (r.ok) window.location.assign((await r.json()).url);
}

function Aprovacoes() {
  const [conectado, setConectado] = useState<boolean | null>(null);
  const [pedidos, setPedidos] = useState<PedidoDoSsh[]>([]);
  const [destaque] = useState(pedidoDoEndereco);
  const atualizar = useCallback(async () => {
    const info = await fetch(`${BASTION}/info`, { credentials: "same-origin" }).then((r) => r.json()).catch(() => ({}));
    setConectado(!!info.username);
    if (!info.username) return;
    const lista = await fetch(`${BASTION}/auth/web-auth-requests`, { credentials: "same-origin" }).then((r) => (r.ok ? r.json() : [])).catch(() => []);
    setPedidos(lista ?? []);
  }, []);
  useEffect(() => {
    atualizar();
    const relogio = setInterval(atualizar, 2000);
    return () => clearInterval(relogio);
  }, [atualizar]);
  useEffect(() => {
    // Chegou pelo link do SSH e ainda não está ligada ao bastion: liga sozinha, uma vez.
    if (conectado === false && destaque && !sessionStorage.getItem("den:bastion-tentado")) {
      sessionStorage.setItem("den:bastion-tentado", "1");
      conectarAoBastion();
    }
  }, [conectado, destaque]);
  const decidir = async (id: string, aprovar: boolean) => {
    await fetch(`${BASTION}/auth/state/${id}/${aprovar ? "approve" : "reject"}`, {
      method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: aprovar ? JSON.stringify({ scope: "Once" }) : "{}",
    });
    if (aprovar && id === destaque) window.history.replaceState(null, "", "/servidores");
    atualizar();
  };

  if (conectado === null) return <Carregando />;
  if (!conectado) {
    return (
      <Group justify="space-between">
        <Text size="sm">Para aprovar suas entradas por SSH, ligue este navegador ao bastion. Você não precisa digitar nada.</Text>
        <Button variant="filled" leftSection={<IconPlugConnected size={16} />} onClick={conectarAoBastion}>Ligar ao bastion</Button>
      </Group>
    );
  }
  if (!pedidos.length) return <Text size="sm" c="dimmed">Nenhuma entrada esperando você. Quando abrir o SSH, a aprovação aparece aqui.</Text>;
  return (
    <Stack>
      {pedidos.map((p) => (
        <Alert key={p.id} color={p.id === destaque ? "pink" : "gray"} variant="light" icon={<IconTerminal2 size={18} />}
          title={`Entrada por ${p.protocol.toUpperCase()} esperando você`}>
          <Group justify="space-between" align="center">
            <Stack gap={4}>
              <Text size="sm">Confira se o terminal mostra este código de segurança. Se for diferente, não aprove.</Text>
              <Text fz={28} fw={600} className="numero" style={{ letterSpacing: "0.3em" }}>{p.identification_string}</Text>
              <Text size="xs" c="dimmed">De <span className="mono">{p.address ?? "-"}</span></Text>
            </Stack>
            <Group gap="xs">
              <Button variant="subtle" color="gray" onClick={() => decidir(p.id, false)}>Não fui eu</Button>
              <Button variant="filled" onClick={() => decidir(p.id, true)}>Aprovar</Button>
            </Group>
          </Group>
        </Alert>
      ))}
    </Stack>
  );
}

export function Servidores() {
  const { dados, erro } = useDados<{ email: string; porta_ssh: number; servidores: Servidor[] }>("/api/meus-servidores");
  const comando = (s: Servidor) => `ssh -p ${dados!.porta_ssh} "${dados!.email}:den-${s.recurso_id}"@${window.location.hostname}`;
  return (
    <>
      <Cabecalho titulo="Meus servidores" ajuda="Os servidores que você pode acessar agora, e as entradas por SSH esperando a sua aprovação. A sessão é gravada." />
      <Stack>
        <Painel titulo="Aprovação de entrada">
          <Aprovacoes />
        </Painel>
        <Painel titulo="Acesso liberado agora">
          {!dados ? <Carregando erro={erro} /> : (
            <Tabela linhas={dados.servidores} chave={(s) => s.recurso_id + s.direito} vazio="Nenhum servidor liberado agora. Peça acesso em Pedidos e concessões." colunas={[
              { titulo: "Servidor", celula: (s) => <Stack gap={4} align="flex-start"><Text size="sm">{s.nome}</Text>{s.privilegiado && <Privilegiado />}</Stack> },
              { titulo: "Como", celula: (s) => <Text size="sm" className="mono">{s.alvo_usuario}</Text> },
              { titulo: "Vence", celula: (s) => <Text size="sm">{falta(s.expira_em)}</Text> },
              { titulo: "Para entrar", celula: (s) => (
                <Group gap="xs" wrap="nowrap">
                  <Code className="mono">{comando(s)}</Code>
                  <CopyButton value={comando(s)}>{({ copied, copy }) => <Button size="xs" miw={80} style={{ flexShrink: 0 }} onClick={copy}>{copied ? "Copiado" : "Copiar"}</Button>}</CopyButton>
                </Group>
              ) },
            ]} />
          )}
        </Painel>
      </Stack>
    </>
  );
}
