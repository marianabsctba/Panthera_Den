import { SimpleGrid, Stack, Table, Text } from "@mantine/core";

import { useDados } from "../api";
import { Cabecalho, Carregando, Numero, Painel, Vazio } from "../componentes";
import { ESTADOS, TIPOS, numero } from "../formato";
import { ir } from "../rota";

interface Dados {
  identidades: { tipo: string; estado: string; total: number }[];
  pedidos_pendentes: number;
  acessos_vigentes: number;
  privilegiados_vigentes: number;
  acessos_sem_prazo: number;
  agentes_vencendo: number;
  sem_responsavel_ativo: number;
  entregas_atrasadas: number;
  senhas_sem_troca: number;
  privilegiadas_fora_do_cofre: number;
  senhas_retiradas: number;
  retiradas_pendentes: number;
  alertas_de_sessao: number;
  elevacoes_pendentes: number;
  estacoes_sem_contato: number;
  sudo_recusado: number;
}

function detalheDoSudo(d: Dados) {
  const partes = [
    d.elevacoes_pendentes ? `${d.elevacoes_pendentes} ${d.elevacoes_pendentes === 1 ? "elevação esperando" : "elevações esperando"}` : "",
    d.estacoes_sem_contato ? `${d.estacoes_sem_contato} ${d.estacoes_sem_contato === 1 ? "máquina sem contato" : "máquinas sem contato"}` : "",
  ].filter(Boolean);
  return partes.length ? partes.join(", ") : "nas máquinas com agente, 24 h";
}

const abrir = (tela: string) => {
  ir(`/${tela}`);
  window.dispatchEvent(new PopStateEvent("popstate"));
};

export function Panorama() {
  const { dados, erro } = useDados<Dados>("/api/panorama");
  if (!dados) return <><Cabecalho titulo="Panorama" ajuda="O estado dos acessos da organização agora." /><Carregando erro={erro} /></>;
  const porTipo = ["pessoa", "maquina", "agente"].map((t) => ({
    tipo: t, linhas: dados.identidades.filter((i) => i.tipo === t),
  }));
  return (
    <Stack>
      <Cabecalho titulo="Panorama" ajuda="O estado dos acessos da organização agora. Cada número abre o que ele conta." />
      <SimpleGrid cols={{ base: 2, md: 4 }}>
        <Numero rotulo="Pedidos esperando decisão" valor={dados.pedidos_pendentes} aoClicar={() => abrir("acessos")} />
        <Numero rotulo="Acessos vigentes" valor={dados.acessos_vigentes} aoClicar={() => abrir("acessos")} />
        <Numero rotulo="Privilegiados agora" valor={dados.privilegiados_vigentes} destaque={dados.privilegiados_vigentes ? "#ff9f43" : undefined} aoClicar={() => abrir("acessos")} />
        <Numero rotulo="Acessos sem prazo" valor={dados.acessos_sem_prazo} detalhe="entram na revisão periódica" aoClicar={() => abrir("acessos")} />
        <Numero rotulo="Agentes vencendo em 7 dias" valor={dados.agentes_vencendo} aoClicar={() => abrir("identidades")} />
        <Numero rotulo="Sem responsável ativo" valor={dados.sem_responsavel_ativo} detalhe="máquinas e agentes" destaque={dados.sem_responsavel_ativo ? "#ff5a52" : undefined} aoClicar={() => abrir("identidades")} />
        <Numero rotulo="Senhas que não trocaram" valor={dados.senhas_sem_troca} detalhe="a última troca falhou" destaque={dados.senhas_sem_troca ? "#ff5a52" : undefined} aoClicar={() => abrir("catalogo")} />
        <Numero rotulo="Privilegiadas fora do cofre" valor={dados.privilegiadas_fora_do_cofre} detalhe="achadas nos servidores, bancos e clusters" destaque={dados.privilegiadas_fora_do_cofre ? "#ff5a52" : undefined} aoClicar={() => abrir("descobertas")} />
        <Numero rotulo="Senhas retiradas agora" valor={dados.senhas_retiradas} detalhe={dados.retiradas_pendentes ? `${dados.retiradas_pendentes} esperando decisão` : "com controle duplo"} destaque={dados.senhas_retiradas ? "#ff9f43" : undefined} aoClicar={() => abrir("retiradas")} />
        <Numero rotulo="Alertas de sessão" valor={dados.alertas_de_sessao} detalhe="altos e críticos, últimas 24 h" destaque={dados.alertas_de_sessao ? "#ff5a52" : undefined} aoClicar={() => abrir("analise")} />
        <Numero rotulo="Sudo recusado" valor={dados.sudo_recusado} detalhe={detalheDoSudo(dados)}
          destaque={dados.estacoes_sem_contato ? "#ff5a52" : dados.elevacoes_pendentes ? "#ff9f43" : undefined} aoClicar={() => abrir("elevacao")} />
        <Numero rotulo="Entregas atrasadas" valor={dados.entregas_atrasadas} detalhe="ao motor de autorização" destaque={dados.entregas_atrasadas ? "#ff5a52" : undefined} />
      </SimpleGrid>
      <Painel titulo="Identidades">
        {dados.identidades.length === 0 ? <Vazio>Nenhuma identidade ainda.</Vazio> : (
          <Table>
            <Table.Thead><Table.Tr><Table.Th>Tipo</Table.Th><Table.Th>Estado</Table.Th><Table.Th ta="right">Total</Table.Th></Table.Tr></Table.Thead>
            <Table.Tbody>
              {porTipo.flatMap(({ tipo, linhas }) => linhas.map((l) => (
                <Table.Tr key={`${tipo}-${l.estado}`} className="linha-clicavel" onClick={() => abrir("identidades")}>
                  <Table.Td>{TIPOS[tipo]}</Table.Td>
                  <Table.Td><Text size="sm">{ESTADOS[l.estado] ?? l.estado}</Text></Table.Td>
                  <Table.Td ta="right" className="numero">{numero(l.total)}</Table.Td>
                </Table.Tr>
              )))}
            </Table.Tbody>
          </Table>
        )}
      </Painel>
    </Stack>
  );
}
