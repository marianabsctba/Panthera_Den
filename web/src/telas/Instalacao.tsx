import { Alert, Badge, Code, Group, SimpleGrid, Stack, Text } from "@mantine/core";
import { useEffect } from "react";

import { useDados } from "../api";
import { Cabecalho, Carregando, Data, Estado, Numero, Painel, Tabela } from "../componentes";
import { quando } from "../formato";

interface Registro {
  id: number; tipo: string; comecou_em: string; terminou_em: string; ok: boolean; arquivo: string | null; tamanho: number | null;
  resumo: string | null; detalhes: Record<string, unknown>; erro: string | null;
}
interface Copias {
  ultima_copia: string | null; ultimo_ensaio: string | null; ultima_deu_certo: boolean | null; copia_atrasada: boolean; ensaio_atrasado: boolean;
  registros: Registro[];
}

interface Processo { nome: string; maquina: string; pid: number; detalhe: string | null; visto_em: string; vivo: boolean }
interface No { no: string; estado: string; papel?: string; atraso_bytes?: number | null; sincrona?: boolean | null }
interface AltaDisponibilidade {
  processos: Processo[]; banco: No[]; cofre: No[]; motor: No[]; trocas_de_banco: { quando: string; detalhes: Record<string, string | number> }[];
  // Só em várias máquinas: a máquina que respondeu e onde o bastion está rodando, com o último retrato dele.
  maquina?: string; bastion?: { maquina: string; retrato_em: string } | null;
}

const PARTES: [string, string][] = [
  ["api", "API"], ["propagador", "Propagador"], ["expirador", "Expirador"], ["arquivador", "Arquivador"], ["rotacionador", "Rotacionador"],
  ["descobridor", "Descobridor"], ["analista", "Analista de sessão"], ["integrador", "Integrador"],
];

/** Uma cópia é um processo (trabalhador) ou uma porta (a API, que tem vários processos por cópia). */
function copias(processos: Processo[], nome: string) {
  const chave = (p: Processo) => `${p.maquina}/${nome === "api" ? p.detalhe : p.pid}`;
  const dele = processos.filter((p) => p.nome === nome);
  return { vivas: new Set(dele.filter((p) => p.vivo).map(chave)).size, maquinas: new Set(dele.filter((p) => p.vivo).map((p) => p.maquina)).size };
}

const cor = (vivas: number) => (vivas === 0 ? "red" : vivas === 1 ? "orange" : "green");

function Nos({ nos }: { nos: No[] }) {
  return (
    <Group gap={6}>
      {nos.map((n) => {
        const bom = ["de pé", "ativo", "seguidor", "streaming"].includes(n.estado);
        return (
          <Badge key={n.no} size="sm" variant="light" tt="none" color={bom ? "green" : "red"}>
            {n.no}{n.papel ? `: ${n.papel}` : ""}, {n.estado}{n.atraso_bytes ? `, ${tamanho(n.atraso_bytes)} atrás` : ""}
          </Badge>
        );
      })}
    </Group>
  );
}

function AltaDisponibilidadePainel() {
  const { dados, erro, recarregar } = useDados<AltaDisponibilidade>("/api/instalacao/alta-disponibilidade");
  useEffect(() => {
    const relogio = setInterval(recarregar, 10000);
    return () => clearInterval(relogio);
  }, [recarregar]);
  if (!dados) return <Painel titulo="Alta disponibilidade"><Carregando erro={erro} /></Painel>;
  const linhas = [
    ...PARTES.map(([nome, rotulo]) => {
      const c = copias(dados.processos, nome);
      return { parte: rotulo, oque: <Badge size="sm" variant="light" tt="none" color={cor(c.vivas)}>{c.vivas} {c.vivas === 1 ? "cópia" : "cópias"} de pé</Badge>,
        nota: c.vivas === 0 ? "parado: nada desta parte está rodando" : c.vivas === 1 ? "uma cópia só: se ela cair, a parte para" : `em ${c.maquinas} ${c.maquinas === 1 ? "máquina" : "máquinas"}` };
    }),
    { parte: "Banco", oque: <Nos nos={dados.banco} />, nota: dados.banco.some((n) => n.estado === "fora") ? "sem reserva: se o primário cair, o Den para" : "a reserva recebe cada mudança e assume sozinha se o primário cair" },
    { parte: "Cofre", oque: <Nos nos={dados.cofre} />, nota: `${dados.cofre.filter((n) => n.estado !== "fora").length} de ${dados.cofre.length} nós; com a maioria de pé, segue` },
    { parte: "Motor de autorização", oque: <Nos nos={dados.motor} />, nota: "a borda manda para o que estiver de pé" },
    ...(dados.maquina ? [{
      parte: "Bastion",
      oque: dados.bastion
        ? <Badge size="sm" variant="light" tt="none" color="green">na máquina {dados.bastion.maquina}</Badge>
        : <Badge size="sm" variant="light" tt="none" color="orange">sem retrato ainda</Badge>,
      nota: dados.bastion ? <>uma máquina por vez; se ela cair, outra assume com o retrato de <Data valor={dados.bastion.retrato_em} /></> : "o retrato sai no primeiro minuto do bastion no ar",
    }] : []),
  ];
  return (
    <Painel titulo="Alta disponibilidade">
      <Stack gap="sm">
        <Tabela linhas={linhas} chave={(l) => l.parte} vazio="" colunas={[
          { titulo: "Parte", celula: (l) => <Text size="sm" style={{ whiteSpace: "nowrap" }}>{l.parte}</Text> },
          { titulo: "Agora", celula: (l) => l.oque },
          { titulo: "", celula: (l) => <Text size="xs" c="dimmed">{l.nota}</Text> },
        ]} />
        {dados.maquina && <Text size="xs" c="dimmed">Célula em várias máquinas: esta tela foi montada pela máquina {dados.maquina}.</Text>}
        {dados.trocas_de_banco.length > 0 && (
          <Text size="xs" c="dimmed">Última troca do banco: <Data valor={dados.trocas_de_banco[0].quando} />, {String(dados.trocas_de_banco[0].detalhes.motivo)}, de {String(dados.trocas_de_banco[0].detalhes.de)} para {String(dados.trocas_de_banco[0].detalhes.para)}, escritas paradas por {String(dados.trocas_de_banco[0].detalhes.segundos)} s.</Text>
        )}
      </Stack>
    </Painel>
  );
}

const tamanho = (bytes: number | null) => (bytes === null ? "-" : bytes > 1 << 30 ? `${(bytes / (1 << 30)).toFixed(1)} GiB` : `${(bytes / (1 << 20)).toFixed(1)} MiB`);
// No cartão, a data cabe numa linha: dia, mês e hora.
const curto = (valor: string) => new Date(valor).toLocaleString("pt-BR", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
const nomeDoArquivo = (caminho: string | null) => (caminho ? caminho.split("/").pop() : "-");

function oQueFoiConferido(r: Registro) {
  const d = r.detalhes as { organizacoes?: number; auditoria?: number; trilhas_quebradas?: number; senha_conferida?: boolean; restauracao?: boolean; partes?: number };
  if (r.tipo === "copia") return d.partes ? `${d.partes} partes, ${d.organizacoes} organizações` : "";
  if (!r.ok) return "";
  return [`${d.organizacoes} trilhas iguais à cópia`, d.trilhas_quebradas ? `${d.trilhas_quebradas} já quebradas antes` : "",
    d.senha_conferida ? "cofre lendo senha" : "", d.restauracao ? "restaurada nesta máquina" : ""].filter(Boolean).join(", ");
}

export function Instalacao() {
  const { dados, erro } = useDados<Copias>("/api/instalacao/copias");
  if (!dados) return <><Cabecalho titulo="Instalação" ajuda="Cópias de segurança e ensaios de restauração." /><Carregando erro={erro} /></>;
  return (
    <>
      <Cabecalho titulo="Instalação" ajuda="O que mantém esta célula de pé. Cada parte roda em mais de uma cópia ou nó: a tabela mostra quantas estão respondendo agora. A cópia sai todo dia, cifrada para uma chave cuja parte privada fica fora da máquina; o ensaio restaura a cópia de lado, sem tocar na instalação, e confere a trilha de cada organização, o cofre e o bastion." />
      <Stack>
        <AltaDisponibilidadePainel />
        {(dados.copia_atrasada || dados.ultima_deu_certo === false) && (
          <Alert color="red" variant="light" p="xs"><Text size="sm">{dados.ultima_copia
            ? `A última cópia que deu certo é de ${quando(dados.ultima_copia)}.${dados.ultima_deu_certo === false ? " A mais recente falhou: veja o erro abaixo." : ""}`
            : "Esta instalação ainda não tem cópia de segurança. Gere a chave e ligue a cópia diária (veja como, abaixo)."}</Text></Alert>
        )}
        {!dados.copia_atrasada && dados.ensaio_atrasado && (
          <Alert color="orange" variant="light" p="xs"><Text size="sm">Nenhum ensaio de restauração nos últimos 31 dias. Cópia que nunca foi restaurada é uma aposta: ensaie uma vez por mês.</Text></Alert>
        )}
        <SimpleGrid cols={{ base: 1, sm: 3 }}>
          <Numero rotulo="Última cópia" valor={dados.ultima_copia ? curto(dados.ultima_copia) : "nenhuma"} destaque={dados.copia_atrasada ? "#ff5a52" : undefined} detalhe="todo dia, cifrada" />
          <Numero rotulo="Último ensaio de restauração" valor={dados.ultimo_ensaio ? curto(dados.ultimo_ensaio) : "nenhum"} destaque={dados.ensaio_atrasado ? "#ff9f43" : undefined} detalhe="restaurada de lado e conferida" />
          <Numero rotulo="Cópias que deram certo" valor={dados.registros.filter((r) => r.tipo === "copia" && r.ok).length} detalhe="nos registros recentes; as mais novas ficam no disco" />
        </SimpleGrid>
        <Painel titulo="Cópias e ensaios">
          <Tabela linhas={dados.registros} chave={(r) => r.id} vazio="Nenhuma cópia ainda." colunas={[
            { titulo: "Quando", celula: (r) => <Data valor={r.terminou_em} /> },
            { titulo: "O quê", celula: (r) => <Text size="sm" style={{ whiteSpace: "nowrap" }}>{r.tipo === "copia" ? "Cópia" : (r.detalhes as { restauracao?: boolean }).restauracao ? "Restauração" : "Ensaio"}</Text> },
            { titulo: "Resultado", celula: (r) => (
              <Stack gap={2}>
                {r.ok ? <Estado tipo="aprovado">deu certo</Estado> : <Estado tipo="negado">falhou</Estado>}
                <Text size="xs" c={r.ok ? "dimmed" : "red.4"} lineClamp={3} title={r.erro ?? undefined}>{r.ok ? oQueFoiConferido(r) : r.erro}</Text>
              </Stack>
            ) },
            { titulo: "Arquivo", celula: (r) => <Stack gap={2}><Text size="xs" className="mono" style={{ whiteSpace: "nowrap" }}>{nomeDoArquivo(r.arquivo)}</Text>
              {r.resumo && <Text size="xs" c="dimmed" className="mono" style={{ whiteSpace: "nowrap" }} title={r.resumo}>SHA-256 {r.resumo.slice(0, 12)}…</Text>}</Stack> },
            { titulo: "Tamanho", alinhar: "right", celula: (r) => <Text size="sm">{tamanho(r.tamanho)}</Text> },
          ]} />
        </Painel>
        <Painel titulo="Como restaurar">
          <Stack gap="xs">
            <Text size="sm">Os comandos rodam como root, na máquina, com o arquivo da chave privada trazido só para a hora.</Text>
            <Group gap="xs"><Text size="sm" w={150}>Conferir uma cópia</Text><Code className="mono">copia.py conferir ARQUIVO --chave CHAVE</Code></Group>
            <Group gap="xs"><Text size="sm" w={150}>Ensaiar (de lado)</Text><Code className="mono">copia.py ensaiar ARQUIVO --chave CHAVE</Code></Group>
            <Group gap="xs"><Text size="sm" w={150}>Restaurar (desastre)</Text><Code className="mono">copia.py restaurar ARQUIVO --chave CHAVE --confirmar</Code></Group>
            <Text size="xs" c="dimmed">O copia.py fica em infra/ do código do Den e em /opt/panthera-den/app/infra. A restauração apaga o banco, o cofre, o bastion e a borda da máquina e põe os da cópia no lugar; depois sobe tudo pelo instalador e confere a trilha de cada organização.</Text>
          </Stack>
        </Painel>
      </Stack>
    </>
  );
}
