import { Alert, Badge, Button, Group, Modal, SegmentedControl, Stack, Text, TextInput, Textarea } from "@mantine/core";
import { useMemo, useState } from "react";

import { detalhe, enviar, useDados, usePode } from "../api";
import { AcoesDaLinha, Cabecalho, Carregando, Data, Estado, Painel, Tabela } from "../componentes";
import { PROTOCOLOS } from "../formato";

interface Conta {
  id: string; destino: string; nome: string; login: string; tipo: string; privilegiada: boolean; motivos: string[]; detalhes: Record<string, unknown>;
  situacao: string; motivo_da_decisao: string | null; decidida_por: string | null; primeira_vez: string; ultima_vez: string; sumiu_em: string | null;
  recurso: string; protocolo: string; recurso_gerenciado: string | null;
}
interface Varredura { recurso_id: string; nome: string; protocolo: string; estado: string | null; pedida_em: string | null; feita_em: string | null; encontradas: number | null; erro: string | null }

const TIPOS_DE_CONTA: Record<string, string> = { usuario: "Usuário", papel: "Papel", conta_de_servico: "Conta de serviço", grupo: "Grupo", segredo: "Segredo do equipamento" };

function Situacao({ conta }: { conta: Conta }) {
  if (conta.sumiu_em) return <Estado tipo="vencida">Sumiu do destino</Estado>;
  if (conta.situacao === "gerenciada") return <Estado tipo="vigente">No cofre{conta.recurso_gerenciado ? `: ${conta.recurso_gerenciado}` : ""}</Estado>;
  if (conta.situacao === "ignorada") return <Stack gap={2}><Estado tipo="vencida">Ignorada</Estado><Text size="xs" c="dimmed">{conta.motivo_da_decisao}</Text></Stack>;
  return <Estado tipo={conta.privilegiada ? "negado" : "pendente"}>{conta.privilegiada ? "Fora do cofre" : "Sem decisão"}</Estado>;
}

export function Descobertas() {
  const pode = usePode();
  const gerir = pode("gerir_catalogo");
  const [filtro, setFiltro] = useState("risco");
  const [ignorando, setIgnorando] = useState<Conta | null>(null);
  const [trazendo, setTrazendo] = useState<Conta | null>(null);
  const [texto, setTexto] = useState("");
  const [erro, setErro] = useState<string | null>(null);
  const [aviso, setAviso] = useState<string | null>(null);
  const { dados, erro: erroAoCarregar, recarregar } = useDados<{ contas: Conta[]; varreduras: Varredura[] }>("/api/descobertas");
  const contas = useMemo(() => (dados?.contas ?? []).filter((c) =>
    filtro === "todas" ? true : filtro === "privilegiadas" ? c.privilegiada : c.privilegiada && c.situacao === "nova" && !c.sumiu_em), [dados, filtro]);
  const emRisco = (dados?.contas ?? []).filter((c) => c.privilegiada && c.situacao === "nova" && !c.sumiu_em).length;

  const fechar = () => { setIgnorando(null); setTrazendo(null); setTexto(""); setErro(null); };
  const agir = async (rota: string, corpo: object, sucesso?: string) => {
    setErro(null);
    const r = await enviar(rota, corpo);
    if (!r.ok) {
      setErro(await detalhe(r));
      return;
    }
    fechar();
    if (sucesso) setAviso(sucesso);
    recarregar();
  };
  const varrer = async (v: Varredura) => {
    const r = await enviar(`/api/recursos/${v.recurso_id}/descobrir`);
    setAviso(r.ok ? `${v.nome} entrou na fila: em alguns segundos as contas de lá aparecem aqui.` : await detalhe(r));
    setTimeout(recarregar, 6000);
  };

  return (
    <>
      <Cabecalho titulo="Contas descobertas" ajuda="O Den entra nos servidores, bancos e clusters que conhece, uma vez por dia, e lista as contas de lá. Conta privilegiada fora do cofre é alguém com uma senha que o Den não troca nem grava: traga para o cofre ou ignore com um motivo.">
        <SegmentedControl size="xs" value={filtro} onChange={setFiltro} data={[
          { value: "risco", label: `Fora do cofre (${emRisco})` }, { value: "privilegiadas", label: "Privilegiadas" }, { value: "todas", label: "Todas" }]} />
        <Button onClick={recarregar}>Atualizar</Button>
      </Cabecalho>
      <Stack>
        {aviso && <Alert color="pink" variant="light" p="xs" withCloseButton onClose={() => setAviso(null)}><Text size="sm">{aviso}</Text></Alert>}
        <Painel titulo="Contas">
          {!dados ? <Carregando erro={erroAoCarregar} /> : (
            <Tabela linhas={contas} chave={(c) => c.id} vazio={filtro === "risco" ? "Nenhuma conta privilegiada fora do cofre." : "Nenhuma conta descoberta ainda."} colunas={[
              { titulo: "Conta", celula: (c) => (
                <Stack gap={2}>
                  <Text size="sm" className="mono">{c.nome}</Text>
                  <Text size="xs" c="dimmed">{TIPOS_DE_CONTA[c.tipo]}{typeof c.detalhes.chaves_autorizadas === "number" ? ` · ${c.detalhes.chaves_autorizadas} chaves SSH` : ""}</Text>
                </Stack>
              ) },
              { titulo: "Onde", celula: (c) => <Stack gap={2}><Text size="sm">{c.recurso}</Text><Text size="xs" c="dimmed" className="mono">{c.destino}</Text></Stack> },
              { titulo: "Privilégio", celula: (c) => c.privilegiada
                ? <Group gap={4}>{c.motivos.map((m) => <Badge key={m} size="sm" variant="light" color="orange" tt="none">{m}</Badge>)}</Group>
                : <Text size="xs" c="dimmed">comum</Text> },
              { titulo: "Situação", celula: (c) => <Situacao conta={c} /> },
              { titulo: "Visto", celula: (c) => <Stack gap={0}><Data valor={c.ultima_vez} /><Text size="xs" c="dimmed">desde <Data valor={c.primeira_vez} /></Text></Stack> },
              { titulo: "", celula: (c) => gerir && !c.sumiu_em && c.situacao !== "gerenciada" ? (
                <AcoesDaLinha rotulo="Ações da conta" itens={[
                  ...(c.tipo !== "grupo" && c.tipo !== "papel" ? [{ texto: "Trazer para o cofre", aoClicar: () => { setTrazendo(c); setTexto(`${c.login} em ${c.recurso}`); } }] : []),
                  ...(c.situacao === "ignorada" ? [{ texto: "Voltar para a fila", aoClicar: () => agir(`/api/descobertas/${c.id}/reabrir`, {}) }]
                    : [{ texto: "Ignorar com motivo", aoClicar: () => setIgnorando(c) }]),
                ]} />
              ) : null },
            ]} />
          )}
        </Painel>
        <Painel titulo="Varreduras">
          {!dados ? <Carregando /> : (
            <Tabela linhas={dados.varreduras} chave={(v) => v.recurso_id} vazio="Nenhum recurso para varrer: grave a credencial de um servidor, banco ou cluster no catálogo." colunas={[
              { titulo: "Recurso", celula: (v) => <Stack gap={2}><Text size="sm">{v.nome}</Text><Text size="xs" c="dimmed">{PROTOCOLOS[v.protocolo]}</Text></Stack> },
              { titulo: "Última", celula: (v) => (v.feita_em ? <Data valor={v.feita_em} /> : <Text size="xs" c="dimmed">{v.estado === "pendente" ? "na fila" : "nunca"}</Text>) },
              { titulo: "Resultado", celula: (v) => v.estado === "falhou"
                ? <Text size="xs" c="red.4">{v.erro}</Text>
                : <Text size="sm">{v.encontradas === null ? "-" : `${v.encontradas} ${v.encontradas === 1 ? "conta" : "contas"}`}</Text> },
              { titulo: "", celula: (v) => gerir ? <Button size="xs" variant="light" disabled={v.estado === "pendente"} onClick={() => varrer(v)}>Varrer agora</Button> : null },
            ]} />
          )}
        </Painel>
      </Stack>
      <Modal opened={!!ignorando} onClose={fechar} title={`Ignorar ${ignorando?.nome ?? ""}`}>
        <Stack>
          <Text size="sm">A conta fica fora do cofre de propósito. O motivo e quem decidiu vão para a auditoria, e as próximas varreduras respeitam a decisão.</Text>
          <Textarea label="Motivo" placeholder="conta de emergência guardada no envelope lacrado" value={texto} onChange={(e) => setTexto(e.currentTarget.value)} autosize minRows={2} />
          {erro && <Alert color="red" variant="light" p="xs"><Text size="sm">{erro}</Text></Alert>}
          <Group justify="flex-end">
            <Button variant="subtle" color="gray" onClick={fechar}>Cancelar</Button>
            <Button variant="filled" disabled={texto.trim().length < 3} onClick={() => agir(`/api/descobertas/${ignorando!.id}/ignorar`, { motivo: texto })}>Ignorar</Button>
          </Group>
        </Stack>
      </Modal>
      <Modal opened={!!trazendo} onClose={fechar} title={`Trazer ${trazendo?.nome ?? ""} para o cofre`}>
        <Stack>
          <Text size="sm">A conta vira um recurso do catálogo, no mesmo destino. Depois grave a senha dela no cofre: a partir daí o Den a troca e o acesso passa pelo bastion.</Text>
          <TextInput label="Nome do recurso" value={texto} onChange={(e) => setTexto(e.currentTarget.value)} />
          {erro && <Alert color="red" variant="light" p="xs"><Text size="sm">{erro}</Text></Alert>}
          <Group justify="flex-end">
            <Button variant="subtle" color="gray" onClick={fechar}>Cancelar</Button>
            <Button variant="filled" disabled={!texto.trim()} onClick={() => agir(`/api/descobertas/${trazendo!.id}/gerenciar`, { nome: texto },
              `${trazendo!.nome} agora é um recurso do catálogo. Falta gravar a senha dela em Recursos e direitos.`)}>Trazer para o cofre</Button>
          </Group>
        </Stack>
      </Modal>
    </>
  );
}
