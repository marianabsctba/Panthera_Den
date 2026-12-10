import { Alert, Button, Code, CopyButton, Group, Stack, Text } from "@mantine/core";
import { IconPlugConnected, IconTerminal2 } from "@tabler/icons-react";
import { useCallback, useEffect, useState } from "react";

import { detalhe, enviar, useDados } from "../api";
import { Cabecalho, Carregando, Painel, Privilegiado, SegredoUmaVez, Tabela } from "../componentes";
import { PROTOCOLOS, comandoDeEntrada, falta, quando } from "../formato";

interface Servidor { recurso_id: string; nome: string; alvo_usuario: string; protocolo: string; banco: string | null; direito: string; privilegiado: boolean; expira_em: string | null }
interface SessaoNaAws { chave_de_acesso: string; segredo: string; token: string; expira_em: string; identidade: string; link_do_console: string | null }
interface Bilhete { usuario: string; vence_em: string; usos: number; porta: number; arquivo_rdp?: string }

/** Entrega um arquivo gerado agora, sem ele passar por nenhum outro lugar. */
function baixar(nome: string, conteudo: string, tipo: string) {
  const url = URL.createObjectURL(new Blob([conteudo], { type: tipo }));
  const link = Object.assign(document.createElement("a"), { href: url, download: nome });
  link.click();
  URL.revokeObjectURL(url);
}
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
        <Text size="sm">Para aprovar suas entradas por SSH e PostgreSQL, ligue este navegador ao bastion. Você não precisa digitar nada.</Text>
        <Button variant="filled" leftSection={<IconPlugConnected size={16} />} onClick={conectarAoBastion}>Ligar ao bastion</Button>
      </Group>
    );
  }
  if (!pedidos.length) return <Text size="sm" c="dimmed">Nenhuma entrada esperando você. Quando abrir o SSH ou o psql, a aprovação aparece aqui.</Text>;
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
  const { dados, erro } = useDados<{ email: string; servidores: Servidor[]; endereco_das_aplicacoes: string | null }>("/api/meus-servidores");
  const [bilhete, setBilhete] = useState<Bilhete | null>(null);
  const [falha, setFalha] = useState<string | null>(null);
  const [aviso, setAviso] = useState<string | null>(null);
  const [aws, setAws] = useState<SessaoNaAws | null>(null);
  const enderecoDaAplicacao = (id: string) => `${dados!.endereco_das_aplicacoes}/?warpgate-target=den-${id}`;
  // A aplicação web abre pelo bastion, que precisa saber quem é a pessoa: sem a ligação, liga antes (sem digitar nada) e volta.
  const abrirAplicacao = async (s: Servidor) => {
    setFalha(null);
    const info = await fetch(`${BASTION}/info`, { credentials: "same-origin" }).then((r) => r.json()).catch(() => ({}));
    if (info.username) {
      window.open(enderecoDaAplicacao(s.recurso_id), "_blank", "noopener");
      return;
    }
    sessionStorage.setItem("den:abrir-aplicacao", s.recurso_id);
    conectarAoBastion();
  };
  useEffect(() => {
    const pendente = sessionStorage.getItem("den:abrir-aplicacao");
    if (!dados || !pendente) return;
    sessionStorage.removeItem("den:abrir-aplicacao");
    if (dados.servidores.some((s) => s.recurso_id === pendente && s.protocolo === "web")) window.location.assign(enderecoDaAplicacao(pendente));
  }, [dados]);
  const comando = (s: Servidor) => comandoDeEntrada(s.protocolo, dados!.email, s.recurso_id, s.banco);
  const pedirBilhete = async (s: Servidor) => {
    setFalha(null);
    const r = await enviar(`/api/meus-servidores/${s.recurso_id}/bilhete`);
    if (!r.ok) {
      setFalha(await detalhe(r));
      return;
    }
    const novo: Bilhete = await r.json();
    // RDP: o bilhete já vai dentro do arquivo .rdp, que o cliente de área de trabalho remota abre direto.
    if (novo.arquivo_rdp) baixar(`den-${s.recurso_id.slice(0, 8)}.rdp`, novo.arquivo_rdp, "application/x-rdp");
    setBilhete(novo);
  };
  const pedirKubeconfig = async (s: Servidor) => {
    setFalha(null);
    const r = await enviar(`/api/meus-servidores/${s.recurso_id}/kubeconfig`);
    if (!r.ok) {
      setFalha(await detalhe(r));
      return;
    }
    baixar(`den-${s.recurso_id.slice(0, 8)}.yaml`, (await r.json()).kubeconfig, "application/yaml");
    setAviso("O kubeconfig foi baixado. Ele traz um certificado só seu, que para de valer quando o acesso vencer ou for revogado. Guarde como guardaria uma senha.");
  };
  const pedirSessaoNaAws = async (s: Servidor) => {
    setFalha(null);
    const r = await enviar(`/api/meus-servidores/${s.recurso_id}/aws`);
    if (!r.ok) {
      setFalha(await detalhe(r));
      return;
    }
    setAws(await r.json());
  };
  // As variáveis que a AWS CLI e os SDKs leem: colar no terminal e usar.
  const variaveis = aws && [`export AWS_ACCESS_KEY_ID=${aws.chave_de_acesso}`, `export AWS_SECRET_ACCESS_KEY=${aws.segredo}`, `export AWS_SESSION_TOKEN=${aws.token}`].join("\n");
  return (
    <>
      <Cabecalho titulo="Meus servidores" ajuda="Os servidores, bancos, clusters, aplicações e equipamentos de rede que você pode acessar agora, e as entradas esperando a sua aprovação. A sessão é gravada." />
      <Stack>
        <Painel titulo="Aprovação de entrada">
          <Aprovacoes />
        </Painel>
        <Painel titulo="Acesso liberado agora">
          {!dados ? <Carregando erro={erro} /> : (
            <Tabela linhas={dados.servidores} chave={(s) => s.recurso_id + s.direito} vazio="Nenhum servidor liberado agora. Peça acesso em Pedidos e concessões." colunas={[
              { titulo: "Servidor", celula: (s) => <Stack gap={4} align="flex-start"><Text size="sm">{s.nome}</Text>{s.privilegiado && <Privilegiado />}</Stack> },
              { titulo: "Como", celula: (s) => <Stack gap={2}><Text size="sm" className="mono">{s.alvo_usuario}</Text><Text size="xs" c="dimmed">{PROTOCOLOS[s.protocolo]}</Text></Stack> },
              { titulo: "Vence", celula: (s) => <Text size="sm">{falta(s.expira_em)}</Text> },
              { titulo: "Para entrar", celula: (s) => (
                s.protocolo === "aws" ? <Button size="xs" variant="light" onClick={() => pedirSessaoNaAws(s)}>Gerar credenciais temporárias</Button> :
                s.protocolo === "web" ? <Button size="xs" variant="light" disabled={!dados.endereco_das_aplicacoes} onClick={() => abrirAplicacao(s)}>Abrir a aplicação</Button> :
                <Group gap="xs" wrap="nowrap">
                  <Code className="mono">{comando(s)}</Code>
                  <CopyButton value={comando(s)}>{({ copied, copy }) => <Button size="xs" miw={80} style={{ flexShrink: 0 }} onClick={copy}>{copied ? "Copiado" : "Copiar"}</Button>}</CopyButton>
                  {["postgres", "mysql"].includes(s.protocolo) && <Button size="xs" variant="light" style={{ flexShrink: 0 }} onClick={() => pedirBilhete(s)}>Gerar bilhete</Button>}
                  {s.protocolo === "rdp" && <Button size="xs" variant="light" style={{ flexShrink: 0 }} onClick={() => pedirBilhete(s)}>Baixar .rdp</Button>}
                  {s.protocolo === "kubernetes" && <Button size="xs" variant="light" style={{ flexShrink: 0 }} onClick={() => pedirKubeconfig(s)}>Baixar kubeconfig</Button>}
                </Group>
              ) },
            ]} />
          )}
          {falha && <Alert color="red" variant="light" mt="sm" p="xs"><Text size="sm">{falha}</Text></Alert>}
          {aviso && <Alert color="pink" variant="light" mt="sm" p="xs" withCloseButton onClose={() => setAviso(null)}><Text size="sm">{aviso}</Text></Alert>}
        </Painel>
      </Stack>
      <SegredoUmaVez titulo="Credenciais temporárias da AWS" segredo={variaveis || null} aoFechar={() => setAws(null)}
        explicacao={!aws ? "" : `Sessão de ${aws.identidade}, até ${quando(aws.expira_em)}. Fica no CloudTrail com o seu e-mail, e o Den a nega se o acesso cair antes. Aparece uma vez só.`} />
      {aws?.link_do_console && (
        <Alert color="pink" variant="light" mt="sm" p="xs" withCloseButton onClose={() => setAws({ ...aws, link_do_console: null })}>
          <Text size="sm">Console da AWS com esta sessão: <a href={aws.link_do_console} target="_blank" rel="noreferrer noopener">abrir</a> (o link vale 15 minutos).</Text>
        </Alert>
      )}
      <SegredoUmaVez titulo="Bilhete de entrada" segredo={bilhete?.usuario ?? null} aoFechar={() => setBilhete(null)}
        explicacao={!bilhete ? "" : bilhete.arquivo_rdp
          ? `O arquivo .rdp foi baixado com este bilhete dentro: abra-o no cliente de área de trabalho remota. Vale até ${quando(bilhete.vence_em)} e para ${bilhete.usos} conexões, só para você.`
          : `Use como usuário no cliente do banco (porta ${bilhete.porta}), sem senha. Vale até ${quando(bilhete.vence_em)} e para ${bilhete.usos} conexões, só para você. Ele aparece uma vez só.`} />
    </>
  );
}
