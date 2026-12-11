import { Alert, Button, Code, Text, Tooltip } from "@mantine/core";
import { IconLink } from "@tabler/icons-react";
import { useState } from "react";

import { ler, useDados } from "../api";
import { Cabecalho, Carregando, Data, Painel, Tabela } from "../componentes";

interface Registro { posicao: number; ocorrido_em: string; ator: string; acao: string; alvo_tipo: string | null; alvo_id: string | null; dados: Record<string, unknown>; origem: string | null; hash: string }
interface Conferencia { inteira: boolean; registros: number; falha: { posicao: number; motivo: string } | null }

const ACOES: Record<string, string> = {
  "sessao.aberta": "Entrou na console", "identidade.criada": "Criou identidade", "identidade.estado": "Mudou o estado da identidade",
  "recurso.criado": "Criou recurso", "direito.criado": "Criou direito", "pedido.criado": "Pediu acesso", "pedido.aprovado": "Aprovou pedido",
  "pedido.negado": "Negou pedido", "acesso.concedido": "Acesso concedido", "acesso.revogado": "Acesso revogado", "acesso.vencido": "Acesso venceu",
  "organizacao.criada": "Criou organização", "instalacao.criada": "Instalação criada",
  "chave.criada": "Criou chave de API", "chave.revogada": "Revogou chave de API", "sessao.encerrada": "Derrubou sessão no servidor", "gravacao.assistida": "Assistiu gravação de sessão",
  "papel.criado": "Criou papel", "papel.atribuido": "Atribuiu papel", "papel.removido": "Tirou papel", "papel.direito_incluido": "Incluiu direito no papel",
  "papel.direito_retirado": "Tirou direito do papel", "identidade.movida": "Mudou de área", "segregacao.criada": "Criou regra de segregação",
  "segregacao.apagada": "Apagou regra de segregação", "campanha.aberta": "Abriu revisão de acesso", "campanha.encerrada": "Encerrou revisão de acesso",
  "revisao.manter": "Manteve acesso na revisão", "revisao.revogar": "Tirou acesso na revisão",
  "credencial.trocada": "Trocou a senha do servidor", "credencial.troca_falhou": "Troca de senha falhou", "rotacao.pedida": "Pediu troca de senha",
  "rotacao.regra": "Mudou a regra de troca de senha", "gravacao.arquivada": "Arquivou gravação de sessão",
  "conformidade.exportada": "Exportou o relatório de conformidade", "credencial.gravada": "Gravou senha de servidor no cofre", "credencial.apagada": "Apagou senha de servidor do cofre",
};

export function Auditoria() {
  const { dados, erro } = useDados<{ itens: Registro[] }>("/api/auditoria");
  const [conferencia, setConferencia] = useState<Conferencia | null>(null);
  const [conferindo, setConferindo] = useState(false);
  const conferir = () => {
    setConferindo(true);
    ler<Conferencia>("/api/auditoria/conferir").then(setConferencia).finally(() => setConferindo(false));
  };
  return (
    <>
      <Cabecalho titulo="Auditoria" ajuda="Tudo o que mudou, por quem e de onde. Só acrescenta: cada registro leva o resumo do anterior, então alterar um quebra a cadeia.">
        <Button leftSection={<IconLink size={14} />} loading={conferindo} onClick={conferir}>Conferir a cadeia</Button>
      </Cabecalho>
      {conferencia && (conferencia.inteira
        ? <Alert color="green" variant="light" mb="md" p="xs"><Text size="sm">Cadeia inteira: {conferencia.registros} registros conferidos.</Text></Alert>
        : <Alert color="red" variant="filled" mb="md" p="xs"><Text size="sm">A cadeia quebra na posição {conferencia.falha?.posicao}: {conferencia.falha?.motivo}.</Text></Alert>)}
      <Painel>
        {!dados ? <Carregando erro={erro} /> : (
          <Tabela linhas={dados.itens} chave={(r) => r.posicao} vazio="Nada registrado ainda." colunas={[
            { titulo: "#", alinhar: "right", celula: (r) => <span className="numero">{r.posicao}</span> },
            { titulo: "Quando", celula: (r) => <Data valor={r.ocorrido_em} /> },
            { titulo: "Quem", celula: (r) => <Text size="sm">{r.ator}</Text> },
            { titulo: "O quê", celula: (r) => <Text size="sm">{ACOES[r.acao] ?? r.acao}</Text> },
            { titulo: "Detalhe", celula: (r) => <Code className="mono" style={{ whiteSpace: "pre-wrap" }}>{JSON.stringify(r.dados)}</Code> },
            { titulo: "Origem", celula: (r) => <Text size="xs" className="mono">{r.origem ?? "-"}</Text> },
            { titulo: "Elo", celula: (r) => <Tooltip label={r.hash}><span className="elo mono">{r.hash}</span></Tooltip> },
          ]} />
        )}
      </Painel>
    </>
  );
}
