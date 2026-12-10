import { ActionIcon, Badge, Box, Button, Card, Center, Code, CopyButton, Group, Loader, Menu, Modal, Popover, Stack, Table, Text, TextInput, Title } from "@mantine/core";
import { IconDots, IconHelp, IconSearch } from "@tabler/icons-react";
import { useEffect, useState, type ReactNode } from "react";

import { numero, quando } from "./formato";

export function Cabecalho({ titulo, ajuda, children }: { titulo: string; ajuda: string; children?: ReactNode }) {
  return (
    <Group justify="space-between" mb="md" wrap="wrap" gap="sm">
      <Group gap={6}>
        <Title order={1}>{titulo}</Title>
        <Popover width={320} position="bottom-start" withArrow shadow="md">
          <Popover.Target>
            <ActionIcon variant="subtle" color="gray" size="sm" aria-label={`O que é ${titulo}`}><IconHelp size={16} /></ActionIcon>
          </Popover.Target>
          <Popover.Dropdown><Text size="sm">{ajuda}</Text></Popover.Dropdown>
        </Popover>
      </Group>
      <Group gap="xs">{children}</Group>
    </Group>
  );
}

export function Painel({ titulo, acao, children }: { titulo?: string; acao?: ReactNode; children: ReactNode }) {
  return (
    <Card>
      {(titulo || acao) && (
        <Group justify="space-between" mb="sm" wrap="nowrap">
          {titulo && <Title order={2}>{titulo}</Title>}
          {acao}
        </Group>
      )}
      {children}
    </Card>
  );
}

export function Numero({ rotulo, valor, detalhe, destaque, aoClicar }: { rotulo: string; valor: number | string | null | undefined; detalhe?: string; destaque?: string; aoClicar?: () => void }) {
  return (
    <Card p="sm" className={aoClicar ? "clicavel" : undefined} {...(aoClicar ? { component: "button" as const, type: "button" as const, onClick: aoClicar } : {})}>
      <Text size="xs" c="dimmed">{rotulo}</Text>
      <Text fz={24} fw={600} lh="32px" className="numero" style={destaque ? { color: destaque } : undefined}>{typeof valor === "string" && Number.isNaN(Number(valor)) ? valor : numero(valor)}</Text>
      {detalhe && <Text size="xs" c="dimmed">{detalhe}</Text>}
    </Card>
  );
}

const CORES_DE_ESTADO: Record<string, string> = {
  ativa: "green", aprovado: "green", vigente: "green", pendente: "yellow", suspensa: "orange",
  negado: "red", desligada: "red", revogada: "red", vencida: "gray", cancelado: "gray",
};

export function Estado({ tipo, children }: { tipo: string; children: ReactNode }) {
  return <Badge variant="light" size="sm" radius="sm" color={CORES_DE_ESTADO[tipo] ?? "gray"} tt="none" fw={500}>{children}</Badge>;
}

/** Acesso privilegiado nunca é só cor: leva o texto junto. */
export function Privilegiado() {
  return <Badge variant="outline" size="sm" radius="sm" color="orange" tt="none" fw={500}>◆ privilegiado</Badge>;
}

/** Data e hora nunca quebram em duas linhas. */
export function Data({ valor }: { valor: string | null | undefined }) {
  return <Text span size="sm" c="dimmed" className="numero" style={{ whiteSpace: "nowrap" }}>{quando(valor)}</Text>;
}

export function Vazio({ children }: { children: ReactNode }) {
  return <Center py="xl"><Text size="sm" c="dimmed">{children}</Text></Center>;
}

export function Carregando({ erro }: { erro?: string | null }) {
  if (erro) return <Vazio>{erro}</Vazio>;
  return <Center py="xl"><Loader size="sm" color="gray" /></Center>;
}

/** Busca compacta que aplica sozinha, um instante depois de a pessoa parar de digitar. */
export function Busca({ valor, aoMudar, dica }: { valor: string; aoMudar: (v: string) => void; dica: string }) {
  const [texto, setTexto] = useState(valor);
  useEffect(() => {
    const relogio = setTimeout(() => { if (texto !== valor) aoMudar(texto); }, 300);
    return () => clearTimeout(relogio);
  }, [texto, valor, aoMudar]);
  return <TextInput w={240} size="xs" placeholder={dica} aria-label={dica} leftSection={<IconSearch size={14} />} value={texto} onChange={(e) => setTexto(e.currentTarget.value)} />;
}

export interface Coluna<T> { titulo: string; celula: (linha: T) => ReactNode; alinhar?: "right" }

export function Tabela<T>({ colunas, linhas, chave, vazio }: { colunas: Coluna<T>[]; linhas: T[]; chave: (linha: T) => string | number; vazio: string }) {
  if (!linhas.length) return <Vazio>{vazio}</Vazio>;
  return (
    <Table.ScrollContainer minWidth={640}>
      <Table>
        <Table.Thead>
          <Table.Tr>{colunas.map((c) => <Table.Th key={c.titulo} ta={c.alinhar}>{c.titulo}</Table.Th>)}</Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {linhas.map((l) => (
            <Table.Tr key={chave(l)}>{colunas.map((c) => <Table.Td key={c.titulo} ta={c.alinhar}>{c.celula(l)}</Table.Td>)}</Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Table.ScrollContainer>
  );
}

export function AcoesDaLinha({ rotulo, itens }: { rotulo: string; itens: { texto: string; aoClicar: () => void; perigo?: boolean }[] }) {
  if (!itens.length) return null;
  return (
    <Box onClick={(e) => e.stopPropagation()}>
      <Menu position="bottom-end" shadow="md" withinPortal>
        <Menu.Target>
          <ActionIcon variant="subtle" color="gray" size="sm" aria-label={rotulo}><IconDots size={16} /></ActionIcon>
        </Menu.Target>
        <Menu.Dropdown>
          {itens.map((i) => <Menu.Item key={i.texto} fz="sm" color={i.perigo ? "red" : undefined} onClick={i.aoClicar}>{i.texto}</Menu.Item>)}
        </Menu.Dropdown>
      </Menu>
    </Box>
  );
}

/** Senha ou chave que o Den não guarda: aparece uma vez, com botão de copiar, e some ao fechar. */
export function SegredoUmaVez({ titulo, explicacao, segredo, aoFechar }: { titulo: string; explicacao: string; segredo: string | null; aoFechar: () => void }) {
  return (
    <Modal opened={!!segredo} onClose={aoFechar} title={titulo} closeOnClickOutside={false}>
      <Stack>
        <Text size="sm">{explicacao}</Text>
        <Group gap="xs" wrap="nowrap">
          <Code className="mono" style={{ flex: 1, padding: "8px 10px", fontSize: 14, whiteSpace: "pre-wrap", wordBreak: "break-all" }}>{segredo}</Code>
          <CopyButton value={segredo ?? ""}>
            {({ copied, copy }) => <Button variant={copied ? "default" : "filled"} onClick={copy}>{copied ? "Copiado" : "Copiar"}</Button>}
          </CopyButton>
        </Group>
        <Group justify="flex-end"><Button variant="subtle" color="gray" onClick={aoFechar}>Fechar</Button></Group>
      </Stack>
    </Modal>
  );
}
