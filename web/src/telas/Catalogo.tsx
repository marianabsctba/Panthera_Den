import { Alert, Badge, Button, Code, Drawer, Group, Modal, NumberInput, PasswordInput, SegmentedControl, Select, Stack, Switch, Table, Text, TextInput } from "@mantine/core";
import { useState } from "react";

import { detalhe, enviar, pedir, useDados, useEu, usePode } from "../api";
import { Cabecalho, Carregando, Data, Estado, Painel, Privilegiado, Tabela, Vazio } from "../componentes";
import { PROTOCOLOS, TIPOS_DE_RECURSO, comandoDeEntrada } from "../formato";

export interface Direito { id: string; recurso_id: string; nome: string; privilegiado: boolean; exige_aprovacao: boolean; horas_maximas: number | null; vigentes: number }
export interface Recurso { id: string; tipo: string; nome: string; criado_em: string; alvo_host: string | null; alvo_porta: number | null; alvo_usuario: string | null; alvo_autenticacao: string;
  alvo_protocolo: string | null; alvo_banco: string | null; credencial_gravada_em: string | null;
  credencial_trocada_em: string | null; rotacao_dias: number | null; rotacionar_apos_uso: boolean; ultima_troca: string | null; erro_da_ultima_troca: string | null;
  direitos: Direito[] }

function NovoRecurso({ aberto, aoFechar, aoCriar }: { aberto: boolean; aoFechar: () => void; aoCriar: () => void }) {
  const [tipo, setTipo] = useState("aplicacao");
  const [nome, setNome] = useState("");
  const [bastion, setBastion] = useState(false);
  const [host, setHost] = useState("");
  const [porta, setPorta] = useState<number | string>(22);
  const [usuario, setUsuario] = useState("");
  const [autenticacao, setAutenticacao] = useState("chave");
  const [protocolo, setProtocolo] = useState("postgres");
  const [nomeDoBanco, setNomeDoBanco] = useState("");
  const [conferir, setConferir] = useState(true);
  const [diasDeRotacao, setDiasDeRotacao] = useState<number | string>(30);
  const [erro, setErro] = useState<string | null>(null);
  const comBastion = (tipo === "servidor" || tipo === "banco") && bastion;
  const mudarTipo = (v: string) => {
    setTipo(v);
    setPorta(v === "banco" ? (protocolo === "mysql" ? 3306 : 5432) : 22);
  };
  const mudarProtocolo = (v: string) => {
    setProtocolo(v);
    setPorta(v === "mysql" ? 3306 : 5432);
  };
  const criar = async () => {
    setErro(null);
    const ehBanco = tipo === "banco";
    const alvo = comBastion
      ? { alvo_host: host.trim(), alvo_porta: Number(porta), alvo_usuario: usuario.trim(), alvo_autenticacao: ehBanco ? "senha" : autenticacao,
          alvo_protocolo: ehBanco ? protocolo : "ssh", alvo_banco: ehBanco && nomeDoBanco.trim() ? nomeDoBanco.trim() : null, alvo_conferir_certificado: !ehBanco || conferir,
          rotacao_dias: Number(diasDeRotacao) || null } : {};
    const r = await enviar("/api/recursos", { tipo, nome, ...alvo });
    if (!r.ok) {
      setErro(await detalhe(r));
      return;
    }
    setNome("");
    aoCriar();
  };
  return (
    <Modal opened={aberto} onClose={aoFechar} title="Novo recurso">
      <Stack>
        <Select label="Tipo" value={tipo} onChange={(v) => mudarTipo(v ?? "aplicacao")} allowDeselect={false} data={Object.entries(TIPOS_DE_RECURSO).map(([value, label]) => ({ value, label }))} />
        <TextInput label="Nome" placeholder="ERP, banco de vendas, conta da nuvem" value={nome} onChange={(e) => setNome(e.currentTarget.value)} required />
        {(tipo === "servidor" || tipo === "banco") && (
          <>
            <Switch label="Acesso pelo bastion" checked={bastion} onChange={(e) => setBastion(e.currentTarget.checked)}
              description={tipo === "banco" ? "Cada consulta gravada, com a senha no cofre, liberado só pelo tempo aprovado" : "SSH com sessão gravada, liberado só pelo tempo aprovado"} />
            {bastion && tipo === "banco" && (
              <Group grow align="flex-end">
                <SegmentedControl value={protocolo} onChange={mudarProtocolo} data={[{ value: "postgres", label: "PostgreSQL" }, { value: "mysql", label: "MySQL" }]} />
                <TextInput label="Banco" placeholder="vendas" value={nomeDoBanco} onChange={(e) => setNomeDoBanco(e.currentTarget.value)} />
              </Group>
            )}
            {bastion && (
              <Group grow align="flex-start">
                <TextInput label="Endereço" placeholder="10.0.0.12" value={host} onChange={(e) => setHost(e.currentTarget.value)} required />
                <NumberInput label="Porta" min={1} max={65535} value={porta} onChange={setPorta} />
                <TextInput label="Usuário" placeholder={tipo === "banco" ? "dba" : "admin"} value={usuario} onChange={(e) => setUsuario(e.currentTarget.value)} required />
              </Group>
            )}
            {bastion && tipo === "banco" && (
              <Stack gap={4}>
                <Text size="xs" c="dimmed">A senha do banco fica no cofre e o bastion a busca na hora de entrar. Ninguém a vê de volta, e o Den a troca sozinho, com a própria conta, sem precisar de administrador.</Text>
                <NumberInput label="Trocar a senha a cada (dias)" description="Além disso, ela é trocada depois de cada uso." min={1} max={365}
                  value={diasDeRotacao} onChange={setDiasDeRotacao} />
                <Switch label="Conferir o certificado do banco" checked={conferir} onChange={(e) => setConferir(e.currentTarget.checked)}
                  description={conferir ? "O bastion só fala com o banco se o certificado dele for de uma autoridade conhecida." : "Desligado: a conexão é cifrada, mas sem saber se é mesmo o banco. Use só com certificado próprio."} />
              </Stack>
            )}
            {bastion && tipo === "servidor" && (
              <Stack gap={4}>
                <Text size="sm" fw={500}>Como o bastion entra</Text>
                <SegmentedControl value={autenticacao} onChange={setAutenticacao}
                  data={[{ value: "chave", label: "Chave do bastion" }, { value: "senha", label: "Senha no cofre" }]} />
                <Text size="xs" c="dimmed">{autenticacao === "chave"
                  ? "O servidor aceita a chave pública do bastion. Nenhuma senha circula."
                  : "A senha fica no cofre e o bastion a busca na hora de entrar. Ninguém a vê de volta, e o Den a troca sozinho."}</Text>
                {autenticacao === "senha" && (
                  <NumberInput label="Trocar a senha a cada (dias)" description="Além disso, ela é trocada depois de cada uso." min={1} max={365}
                    value={diasDeRotacao} onChange={setDiasDeRotacao} />
                )}
              </Stack>
            )}
          </>
        )}
        {erro && <Alert color="red" variant="light" p="xs"><Text size="sm">{erro}</Text></Alert>}
        <Group justify="flex-end">
          <Button variant="subtle" color="gray" onClick={aoFechar}>Cancelar</Button>
          <Button variant="filled" onClick={criar}>Criar</Button>
        </Group>
      </Stack>
    </Modal>
  );
}

function NovoDireito({ recurso, aoFechar, aoCriar }: { recurso: Recurso | null; aoFechar: () => void; aoCriar: () => void }) {
  const [nome, setNome] = useState("");
  const [privilegiado, setPrivilegiado] = useState(false);
  const [aprovacao, setAprovacao] = useState(true);
  const [horas, setHoras] = useState<number | string>(8);
  const [erro, setErro] = useState<string | null>(null);
  const criar = async () => {
    setErro(null);
    const r = await enviar(`/api/recursos/${recurso!.id}/direitos`, { nome, privilegiado, exige_aprovacao: privilegiado || aprovacao, horas_maximas: Number(horas) || null });
    if (!r.ok) {
      setErro(await detalhe(r));
      return;
    }
    setNome("");
    aoCriar();
  };
  return (
    <Modal opened={!!recurso} onClose={aoFechar} title={`Novo direito em ${recurso?.nome ?? ""}`}>
      <Stack>
        <TextInput label="Nome" placeholder="leitura, administrador" value={nome} onChange={(e) => setNome(e.currentTarget.value)} required />
        <Switch label="Privilegiado" description="Sempre com aprovação e no máximo 12 horas" checked={privilegiado} onChange={(e) => { setPrivilegiado(e.currentTarget.checked); if (e.currentTarget.checked) setHoras((h) => Math.min(Number(h) || 8, 12)); }} />
        <Switch label="Exige aprovação" checked={privilegiado || aprovacao} disabled={privilegiado} onChange={(e) => setAprovacao(e.currentTarget.checked)} />
        <NumberInput label="Duração máxima em horas" description={privilegiado ? undefined : "Vazio para sem prazo"} min={1} max={privilegiado ? 12 : 9600} value={horas} onChange={setHoras} />
        {erro && <Alert color="red" variant="light" p="xs"><Text size="sm">{erro}</Text></Alert>}
        <Group justify="flex-end">
          <Button variant="subtle" color="gray" onClick={aoFechar}>Cancelar</Button>
          <Button variant="filled" onClick={criar}>Criar</Button>
        </Group>
      </Stack>
    </Modal>
  );
}

interface Troca { id: string; motivo: string; estado: string; pedida_por: string; pedida_em: string; feita_em: string | null; tentativas: number; erro: string | null }
const MOTIVOS_DA_TROCA: Record<string, string> = { manual: "Pedida na hora", apos_uso: "Depois do uso", prazo: "Prazo" };

/** O estado da senha do servidor no cofre e o que o Den faz com ela: quando trocou, a regra, e a troca na hora. */
function SenhaDoServidor({ recurso, gerir, aoGravar, aoMudar }: { recurso: Recurso; gerir: boolean; aoGravar: () => void; aoMudar: () => void }) {
  const [historico, setHistorico] = useState(false);
  const [regra, setRegra] = useState(false);
  const [dias, setDias] = useState<number | string>(recurso.rotacao_dias ?? "");
  const [aposUso, setAposUso] = useState(recurso.rotacionar_apos_uso);
  const [aviso, setAviso] = useState<string | null>(null);
  const trocas = useDados<Troca[]>(historico ? `/api/recursos/${recurso.id}/rotacoes` : null);
  const ultima = recurso.credencial_trocada_em ?? recurso.credencial_gravada_em;
  const trocarAgora = async () => {
    const r = await enviar(`/api/recursos/${recurso.id}/trocar-senha`);
    setAviso(r.ok ? "Troca na fila: em alguns segundos a senha nova está no cofre." : await detalhe(r));
    setTimeout(aoMudar, 8000);
  };
  const salvarRegra = async () => {
    await pedir(`/api/recursos/${recurso.id}/rotacao`, { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ dias: Number(dias) || null, apos_uso: aposUso }) });
    setRegra(false);
    aoMudar();
  };
  if (!recurso.credencial_gravada_em) {
    return (
      <Group gap="xs" mb="xs">
        <Text size="xs" c="orange.4">◆ A senha ainda não foi gravada no cofre: ninguém entra até ela existir.</Text>
        {gerir && <Button size="xs" variant="subtle" onClick={aoGravar}>Gravar senha</Button>}
      </Group>
    );
  }
  return (
    <Stack gap={4} mb="xs">
      <Group gap="xs">
        <Text size="xs" c="dimmed">
          Senha no cofre, {recurso.credencial_trocada_em ? "trocada" : "gravada"} em <Data valor={ultima} />.{" "}
          {recurso.rotacao_dias ? `Troca a cada ${recurso.rotacao_dias} dias` : "Sem troca por prazo"}{recurso.rotacionar_apos_uso ? " e depois de cada uso." : "."}
        </Text>
        {recurso.ultima_troca === "falhou" && <Text size="xs" c="red.4">◆ A última troca falhou: {recurso.erro_da_ultima_troca}</Text>}
        {recurso.ultima_troca === "pendente" && <Text size="xs" c="yellow.4">● Troca na fila</Text>}
      </Group>
      <Group gap={4}>
        {gerir && <Button size="compact-xs" variant="subtle" onClick={trocarAgora}>Trocar agora</Button>}
        {gerir && <Button size="compact-xs" variant="subtle" color="gray" onClick={() => setRegra(true)}>Regra de troca</Button>}
        <Button size="compact-xs" variant="subtle" color="gray" onClick={() => setHistorico(true)}>Histórico</Button>
        {gerir && <Button size="compact-xs" variant="subtle" color="gray" onClick={aoGravar}>Gravar outra senha</Button>}
      </Group>
      {aviso && <Text size="xs" c="dimmed">{aviso}</Text>}
      <Modal opened={regra} onClose={() => setRegra(false)} title={`Troca da senha de ${recurso.nome}`}>
        <Stack>
          <NumberInput label="Trocar a cada (dias)" description="Vazio para não trocar por prazo" min={1} max={365} value={dias} onChange={setDias} />
          <Switch label="Trocar depois de cada uso" description="Quando a janela de acesso fecha e ninguém mais tem o acesso" checked={aposUso} onChange={(e) => setAposUso(e.currentTarget.checked)} />
          <Group justify="flex-end">
            <Button variant="subtle" color="gray" onClick={() => setRegra(false)}>Cancelar</Button>
            <Button variant="filled" onClick={salvarRegra}>Salvar</Button>
          </Group>
        </Stack>
      </Modal>
      <Drawer opened={historico} onClose={() => setHistorico(false)} title={`Trocas da senha de ${recurso.nome}`}>
        {!trocas.dados ? <Carregando erro={trocas.erro} /> : (
          <Tabela linhas={trocas.dados} chave={(t) => t.id} vazio="Nenhuma troca ainda." colunas={[
            { titulo: "Quando", celula: (t) => <Data valor={t.feita_em ?? t.pedida_em} /> },
            { titulo: "Por quê", celula: (t) => <Text size="sm">{MOTIVOS_DA_TROCA[t.motivo]}</Text> },
            { titulo: "Quem pediu", celula: (t) => <Text size="sm">{t.pedida_por}</Text> },
            { titulo: "Estado", celula: (t) => <Estado tipo={t.estado === "feita" ? "vigente" : t.estado === "falhou" ? "negado" : "pendente"}>
              {t.estado === "feita" ? "Trocada" : t.estado === "falhou" ? `Falhou: ${t.erro ?? ""}` : `Na fila${t.tentativas ? ` (${t.tentativas} tentativas)` : ""}`}</Estado> },
          ]} />
        )}
      </Drawer>
    </Stack>
  );
}

/** A senha vai do formulário direto para o cofre: o campo se apaga ao gravar e a tela nunca a recebe de volta. */
function SenhaNoCofre({ recurso, aoFechar, aoGravar }: { recurso: Recurso | null; aoFechar: () => void; aoGravar: () => void }) {
  const [senha, setSenha] = useState("");
  const [erro, setErro] = useState<string | null>(null);
  const fechar = () => { setSenha(""); setErro(null); aoFechar(); };
  const gravar = async () => {
    setErro(null);
    const r = await pedir(`/api/recursos/${recurso!.id}/credencial`, { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ senha }) });
    setSenha("");
    if (!r.ok) {
      setErro(await detalhe(r));
      return;
    }
    aoGravar();
  };
  return (
    <Modal opened={!!recurso} onClose={fechar} title={`Senha de ${recurso?.alvo_usuario ?? ""} em ${recurso?.nome ?? ""}`}>
      <Stack>
        <Text size="sm">A senha vai para o cofre. Quem tiver o acesso aprovado entra pelo bastion sem conhecê-la.</Text>
        <PasswordInput label={recurso?.tipo === "banco" ? "Senha do banco" : "Senha do servidor"} value={senha} onChange={(e) => setSenha(e.currentTarget.value)} autoComplete="new-password" required />
        {erro && <Alert color="red" variant="light" p="xs"><Text size="sm">{erro}</Text></Alert>}
        <Group justify="flex-end">
          <Button variant="subtle" color="gray" onClick={fechar}>Cancelar</Button>
          <Button variant="filled" disabled={!senha} onClick={gravar}>Gravar no cofre</Button>
        </Group>
      </Stack>
    </Modal>
  );
}

export function Catalogo() {
  const eu = useEu();
  const pode = usePode();
  const [criando, setCriando] = useState(false);
  const [noRecurso, setNoRecurso] = useState<Recurso | null>(null);
  const [noCofre, setNoCofre] = useState<Recurso | null>(null);
  const { dados, erro, recarregar } = useDados<Recurso[]>("/api/recursos");
  const gerir = pode("gerir_catalogo");
  return (
    <>
      <Cabecalho titulo="Recursos e direitos" ajuda="O que se pode pedir. Cada recurso tem os seus direitos, com prazo máximo e regra de aprovação.">
        {gerir && <Button variant="filled" onClick={() => setCriando(true)}>Novo recurso</Button>}
      </Cabecalho>
      {!dados ? <Carregando erro={erro} /> : dados.length === 0 ? <Painel><Vazio>Nenhum recurso cadastrado.</Vazio></Painel> : (
        <Stack>
          {dados.map((r) => (
            <Painel key={r.id} titulo={r.nome} acao={<Group gap="xs"><Badge variant="light" color="gray" tt="none">{TIPOS_DE_RECURSO[r.tipo]}</Badge>{r.alvo_host && <Badge variant="outline" color="pink" tt="none">bastion · {PROTOCOLOS[r.alvo_protocolo ?? "ssh"]}</Badge>}{gerir && <Button size="xs" onClick={() => setNoRecurso(r)}>Novo direito</Button>}</Group>}>
              {r.alvo_autenticacao === "senha" && <SenhaDoServidor recurso={r} gerir={gerir} aoGravar={() => setNoCofre(r)} aoMudar={recarregar} />}
              {r.alvo_host && (
                <Text size="xs" c="dimmed" mb="sm">
                  Com o acesso liberado, entre com <Code className="mono">{comandoDeEntrada(r.alvo_protocolo, eu.email, r.id, r.alvo_banco)}</Code>
                  {r.alvo_protocolo === "mysql" && " (o bilhete sai em Meus servidores)"}
                </Text>
              )}
              {r.direitos.length === 0 ? <Text size="sm" c="dimmed">Nenhum direito ainda.</Text> : (
                <Table>
                  <Table.Thead><Table.Tr><Table.Th>Direito</Table.Th><Table.Th>Aprovação</Table.Th><Table.Th>Prazo máximo</Table.Th><Table.Th ta="right">Vigentes</Table.Th></Table.Tr></Table.Thead>
                  <Table.Tbody>
                    {r.direitos.map((d) => (
                      <Table.Tr key={d.id}>
                        <Table.Td><Group gap={6}><Text size="sm">{d.nome}</Text>{d.privilegiado && <Privilegiado />}</Group></Table.Td>
                        <Table.Td><Text size="sm">{d.exige_aprovacao ? "Exige" : "Automática"}</Text></Table.Td>
                        <Table.Td><Text size="sm">{d.horas_maximas ? `${d.horas_maximas} h` : "sem prazo"}</Text></Table.Td>
                        <Table.Td ta="right" className="numero">{d.vigentes}</Table.Td>
                      </Table.Tr>
                    ))}
                  </Table.Tbody>
                </Table>
              )}
            </Painel>
          ))}
        </Stack>
      )}
      <NovoRecurso aberto={criando} aoFechar={() => setCriando(false)} aoCriar={() => { setCriando(false); recarregar(); }} />
      <NovoDireito recurso={noRecurso} aoFechar={() => setNoRecurso(null)} aoCriar={() => { setNoRecurso(null); recarregar(); }} />
      <SenhaNoCofre recurso={noCofre} aoFechar={() => setNoCofre(null)} aoGravar={() => { setNoCofre(null); recarregar(); }} />
    </>
  );
}
