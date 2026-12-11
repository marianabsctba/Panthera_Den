import { Accordion, Badge, Button, Group, SimpleGrid, Stack, Text } from "@mantine/core";
import { IconDownload } from "@tabler/icons-react";

import { useDados } from "../api";
import { Cabecalho, Carregando, Numero, Painel } from "../componentes";
import { quando } from "../formato";

type EstadoDoControle = "ok" | "atencao" | "falha";
interface Controle {
  id: string; titulo: string; estado: EstadoDoControle; valor: string | number | null; detalhe: string;
  normas: { iso?: string[]; soc2?: string[]; pci?: string[] }; itens: Record<string, unknown>[];
}
interface Avaliacao {
  organizacao: string; gerado_em: string; resumo: Record<EstadoDoControle, number>; controles: Controle[];
  trilha: { posicao: number; hash: string | null; inteira: boolean };
}

// Estado nunca é só cor: o texto vai junto.
const ESTADOS: Record<EstadoDoControle, { cor: string; texto: string }> = {
  ok: { cor: "green", texto: "✓ em dia" }, atencao: { cor: "yellow", texto: "! atenção" }, falha: { cor: "red", texto: "✕ falha" },
};

const NOMES: Record<string, string> = { iso: "ISO 27001", soc2: "SOC 2", pci: "PCI DSS" };

function valorDoItem(v: unknown) {
  if (v === null || v === undefined) return "—";
  if (typeof v === "string" && /^\d{4}-\d{2}-\d{2}T/.test(v)) return quando(v);
  return String(v);
}

export function Conformidade() {
  const { dados, erro } = useDados<Avaliacao>("/api/conformidade");
  return (
    <>
      <Cabecalho titulo="Conformidade" ajuda="Os controles da ISO 27001, do SOC 2 e do PCI DSS que o Den cobre, com a evidência tirada agora. O relatório exportado leva o topo da trilha de auditoria e fica registrado nela.">
        <Group gap="xs">
          <Button component="a" href="/api/conformidade/relatorio?formato=csv" variant="default" leftSection={<IconDownload size={14} />}>Planilha</Button>
          <Button component="a" href="/api/conformidade/relatorio?formato=json" variant="filled" leftSection={<IconDownload size={14} />}>Relatório</Button>
        </Group>
      </Cabecalho>
      {!dados ? <Carregando erro={erro} /> : (
        <Stack>
          <SimpleGrid cols={{ base: 2, md: 4 }}>
            <Numero rotulo="Em dia" valor={dados.resumo.ok} destaque="var(--mantine-color-green-4)" />
            <Numero rotulo="Atenção" valor={dados.resumo.atencao} destaque={dados.resumo.atencao ? "var(--mantine-color-yellow-4)" : undefined} />
            <Numero rotulo="Falha" valor={dados.resumo.falha} destaque={dados.resumo.falha ? "var(--mantine-color-red-4)" : undefined} />
            <Numero rotulo="Trilha de auditoria" valor={dados.trilha.inteira ? "inteira" : "quebrada"} detalhe={`até a posição ${dados.trilha.posicao}`}
              destaque={dados.trilha.inteira ? undefined : "var(--mantine-color-red-4)"} />
          </SimpleGrid>
          <Painel titulo="Controles">
            <Accordion variant="separated" chevronPosition="left" multiple>
              {dados.controles.map((c) => (
                <Accordion.Item key={c.id} value={c.id}>
                  <Accordion.Control>
                    <Group justify="space-between" wrap="nowrap">
                      <Stack gap={2}>
                        <Text size="sm" fw={500}>{c.titulo}</Text>
                        <Group gap={4}>
                          {(["iso", "soc2", "pci"] as const).flatMap((n) => (c.normas[n] ?? []).length ? [
                            <Badge key={n} size="xs" variant="outline" color="gray" tt="none" fw={400}>{NOMES[n]} {c.normas[n]!.join(", ")}</Badge>,
                          ] : [])}
                        </Group>
                      </Stack>
                      <Group gap="sm" wrap="nowrap">
                        <Text size="sm" className="numero" c="dimmed">{valorDoItem(c.valor)}</Text>
                        <Badge variant="light" color={ESTADOS[c.estado].cor} tt="none" fw={500}>{ESTADOS[c.estado].texto}</Badge>
                      </Group>
                    </Group>
                  </Accordion.Control>
                  <Accordion.Panel>
                    <Text size="sm">{c.detalhe}</Text>
                    {c.itens.length > 0 && (
                      <Stack gap={4} mt="sm">
                        {c.itens.slice(0, 50).map((i, n) => (
                          <Text key={n} size="xs" c="dimmed">{Object.entries(i).map(([k, v]) => `${k.replace(/_/g, " ")}: ${valorDoItem(v)}`).join(" · ")}</Text>
                        ))}
                        {c.itens.length > 50 && <Text size="xs" c="dimmed">e mais {c.itens.length - 50} no relatório.</Text>}
                      </Stack>
                    )}
                  </Accordion.Panel>
                </Accordion.Item>
              ))}
            </Accordion>
          </Painel>
          <Text size="xs" c="dimmed">
            {dados.organizacao} · avaliado em {quando(dados.gerado_em)} · topo da trilha {dados.trilha.hash?.slice(0, 16) ?? "—"}…
            {" "}O selo vem da auditoria externa; este painel mostra a evidência que ela pede. Veja docs/conformidade no repositório.
          </Text>
        </Stack>
      )}
    </>
  );
}
