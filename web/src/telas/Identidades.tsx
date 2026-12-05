import { Alert, Button, Group, Modal, NumberInput, SegmentedControl, Select, Stack, TagsInput, Text, TextInput, Textarea } from "@mantine/core";
import { useEffect, useState } from "react";

import { detalhe, enviar, pedir, useDados, useEu, usePode } from "../api";
import { AcoesDaLinha, Busca, Cabecalho, Carregando, Data, Estado, Painel, SegredoUmaVez, Tabela } from "../componentes";
import { ESTADOS, PERFIS, TIPOS, falta } from "../formato";

export interface Identidade {
  id: string; tipo: string; nome: string; email: string | null; externo_id: string | null; perfil: string; estado: string;
  expira_em: string | null; finalidade: string | null; criada_em: string; dono_id: string | null; dono: string | null;
  estado_do_dono: string | null; acessos: number; departamento: string | null; cargo: string | null; gestor_id: string | null; gestor: string | null;
  contas_linux: string[];
}

/** As contas Linux da pessoa: o EPM não deixa ela aprovar pedido de elevação que veio de uma conta dela. */
function ContasLinux({ alvo, aoFechar }: { alvo: Identidade | null; aoFechar: (mudou: boolean) => void }) {
  const [contas, setContas] = useState<string[]>([]);
  const [erro, setErro] = useState<string | null>(null);
  const [de, setDe] = useState<string | null>(null);
  if (alvo && de !== alvo.id) {
    setDe(alvo.id);
    setContas(alvo.contas_linux ?? []);
    setErro(null);
  }
  const gravar = async () => {
    const r = await pedir(`/api/identidades/${alvo!.id}/contas-linux`, { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ contas }) });
    if (!r.ok) return setErro(await detalhe(r));
    setDe(null);
    aoFechar(true);
  };
  return (
    <Modal opened={!!alvo} onClose={() => { setDe(null); aoFechar(false); }} title={`Contas Linux de ${alvo?.nome ?? ""}`}>
      <Stack>
        <Text size="sm">As contas desta pessoa nas máquinas com o agente do Den. Pedido de elevação que vier de uma delas, ela não aprova: outra pessoa decide.</Text>
        <TagsInput label="Contas" placeholder="ana, ana.souza" className="mono" value={contas} onChange={setContas} />
        {erro && <Alert color="red" variant="light" p="xs"><Text size="sm">{erro}</Text></Alert>}
        <Group justify="flex-end">
          <Button variant="subtle" color="gray" onClick={() => { setDe(null); aoFechar(false); }}>Cancelar</Button>
          <Button variant="filled" onClick={gravar}>Gravar</Button>
        </Group>
      </Stack>
    </Modal>
  );
}

function NovaIdentidade({ aberta, aoFechar, aoCriar }: { aberta: boolean; aoFechar: () => void; aoCriar: (senha: string | null, vinculo: string | null) => void }) {
  const [tipo, setTipo] = useState("pessoa");
  const [nome, setNome] = useState("");
  const [email, setEmail] = useState("");
  const [externo, setExterno] = useState("");
  const [perfil, setPerfil] = useState("membro");
  const [dono, setDono] = useState<string | null>(null);
  const [finalidade, setFinalidade] = useState("");
  const [dias, setDias] = useState<number | string>(30);
  const [departamento, setDepartamento] = useState("");
  const [cargo, setCargo] = useState("");
  const [gestor, setGestor] = useState<string | null>(null);
  const [erro, setErro] = useState<string | null>(null);
  const [enviando, setEnviando] = useState(false);
  const pessoas = useDados<{ itens: Identidade[] }>(aberta ? "/api/identidades?tipo=pessoa" : null);

  const criar = async () => {
    setErro(null);
    setEnviando(true);
    const corpo = tipo === "pessoa"
      ? { tipo, nome, email, perfil, departamento: departamento.trim() || null, cargo: cargo.trim() || null, gestor_id: gestor }
      : { tipo, nome, dono_id: dono, externo_id: externo || null, finalidade: finalidade || null, dias_de_validade: Number(dias) || null };
    const r = await enviar("/api/identidades", corpo).finally(() => setEnviando(false));
    if (!r.ok) {
      setErro(await detalhe(r));
      return;
    }
    const criada = await r.json();
    setNome(""); setEmail(""); setExterno(""); setFinalidade(""); setDepartamento(""); setCargo(""); setGestor(null);
    aoCriar(criada.senha_temporaria ?? null, criada.codigo_de_vinculo ?? null);
  };

  return (
    <Modal opened={aberta} onClose={aoFechar} title="Nova identidade">
      <Stack>
        <SegmentedControl fullWidth value={tipo} onChange={setTipo} data={[{ value: "pessoa", label: "Pessoa" }, { value: "maquina", label: "Máquina" }, { value: "agente", label: "Agente de IA" }]} />
        <TextInput label="Nome" value={nome} onChange={(e) => setNome(e.currentTarget.value)} required />
        {tipo === "pessoa" ? (
          <>
            <TextInput label="E-mail" description="O mesmo do provedor de identidade" value={email} onChange={(e) => setEmail(e.currentTarget.value)} required />
            <Select label="Perfil" value={perfil} onChange={(v) => setPerfil(v ?? "membro")} allowDeselect={false}
              data={Object.entries(PERFIS).map(([value, label]) => ({ value, label }))} />
            <Group grow>
              <TextInput label="Área" description="Dá os papéis automáticos da área" value={departamento} onChange={(e) => setDepartamento(e.currentTarget.value)} />
              <TextInput label="Cargo" value={cargo} onChange={(e) => setCargo(e.currentTarget.value)} />
            </Group>
            <Select label="Gestor" description="Revisa os acessos desta pessoa" searchable clearable value={gestor} onChange={setGestor}
              data={(pessoas.dados?.itens ?? []).filter((p) => p.estado === "ativa").map((p) => ({ value: p.id, label: p.nome }))} />
          </>
        ) : (
          <>
            <Select label="Responsável" description="Quem responde por esta identidade" searchable required value={dono} onChange={setDono}
              data={(pessoas.dados?.itens ?? []).filter((p) => p.estado === "ativa").map((p) => ({ value: p.id, label: `${p.nome} (${p.email})` }))} />
            <TextInput label="Identificador" description={tipo === "maquina" ? "SPIFFE ID ou client_id" : "client_id do agente"} value={externo} onChange={(e) => setExterno(e.currentTarget.value)} />
            <Textarea label="Finalidade" description={tipo === "agente" ? "O que o agente faz, e para quem" : undefined} required={tipo === "agente"} value={finalidade} onChange={(e) => setFinalidade(e.currentTarget.value)} />
            <NumberInput label="Validade em dias" description={tipo === "agente" ? "No máximo 90. Renove quando vencer." : "Vazio para sem prazo"} min={1} max={tipo === "agente" ? 90 : 400} value={dias} onChange={setDias} />
          </>
        )}
        {erro && <Alert color="red" variant="light" p="xs"><Text size="sm">{erro}</Text></Alert>}
        <Group justify="flex-end">
          <Button variant="subtle" color="gray" onClick={aoFechar}>Cancelar</Button>
          <Button variant="filled" loading={enviando} onClick={criar}>Criar</Button>
        </Group>
      </Stack>
    </Modal>
  );
}

function MudarDeArea({ alvo, aoFechar, aoMudar }: { alvo: Identidade | null; aoFechar: () => void; aoMudar: () => void }) {
  const [departamento, setDepartamento] = useState("");
  const [cargo, setCargo] = useState("");
  const [gestor, setGestor] = useState<string | null>(null);
  const [erro, setErro] = useState<string | null>(null);
  const pessoas = useDados<{ itens: Identidade[] }>(alvo ? "/api/identidades?tipo=pessoa" : null);
  useEffect(() => {
    setDepartamento(alvo?.departamento ?? "");
    setCargo(alvo?.cargo ?? "");
    setGestor(alvo?.gestor_id ?? null);
    setErro(null);
  }, [alvo]);
  const mover = async () => {
    setErro(null);
    const r = await enviar(`/api/identidades/${alvo!.id}/mover`, { departamento: departamento.trim() || null, cargo: cargo.trim() || null, gestor_id: gestor });
    if (!r.ok) {
      setErro(await detalhe(r));
      return;
    }
    aoMudar();
  };
  return (
    <Modal opened={!!alvo} onClose={aoFechar} title={`Mudar ${alvo?.nome ?? ""} de área`}>
      <Stack>
        <Text size="sm">Os papéis automáticos da área antiga saem, com os acessos que vieram deles, e os da área nova entram.</Text>
        <Group grow>
          <TextInput label="Área" value={departamento} onChange={(e) => setDepartamento(e.currentTarget.value)} />
          <TextInput label="Cargo" value={cargo} onChange={(e) => setCargo(e.currentTarget.value)} />
        </Group>
        <Select label="Gestor" searchable clearable value={gestor} onChange={setGestor}
          data={(pessoas.dados?.itens ?? []).filter((p) => p.estado === "ativa" && p.id !== alvo?.id).map((p) => ({ value: p.id, label: p.nome }))} />
        {erro && <Alert color="red" variant="light" p="xs"><Text size="sm">{erro}</Text></Alert>}
        <Group justify="flex-end">
          <Button variant="subtle" color="gray" onClick={aoFechar}>Cancelar</Button>
          <Button variant="filled" onClick={mover}>Mudar</Button>
        </Group>
      </Stack>
    </Modal>
  );
}

function MudarEstado({ alvo, estado, aoFechar, aoMudar }: { alvo: Identidade | null; estado: string; aoFechar: () => void; aoMudar: () => void }) {
  const [motivo, setMotivo] = useState("");
  const [erro, setErro] = useState<string | null>(null);
  const confirmar = async () => {
    setErro(null);
    const r = await enviar(`/api/identidades/${alvo!.id}/estado`, { estado, motivo });
    if (!r.ok) {
      setErro(await detalhe(r));
      return;
    }
    setMotivo("");
    aoMudar();
  };
  const titulo = estado === "ativa" ? "Reativar" : estado === "suspensa" ? "Suspender" : "Desligar";
  return (
    <Modal opened={!!alvo} onClose={aoFechar} title={`${titulo} ${alvo?.nome ?? ""}`}>
      <Stack>
        {estado !== "ativa" && <Text size="sm">Todos os acessos vigentes saem na hora{alvo?.tipo === "pessoa" ? ", e os agentes de IA de que ela é responsável ficam suspensos" : ""}.</Text>}
        {estado === "desligada" && <Text size="sm" c="red.4">Identidade desligada não volta.</Text>}
        <Textarea label="Motivo" value={motivo} onChange={(e) => setMotivo(e.currentTarget.value)} required />
        {erro && <Alert color="red" variant="light" p="xs"><Text size="sm">{erro}</Text></Alert>}
        <Group justify="flex-end">
          <Button variant="subtle" color="gray" onClick={aoFechar}>Cancelar</Button>
          <Button variant="filled" color={estado === "ativa" ? undefined : "red"} onClick={confirmar}>{titulo}</Button>
        </Group>
      </Stack>
    </Modal>
  );
}

export function Identidades() {
  const eu = useEu();
  const pode = usePode();
  const [tipo, setTipo] = useState("");
  const [busca, setBusca] = useState("");
  const [criando, setCriando] = useState(false);
  const [mudanca, setMudanca] = useState<{ alvo: Identidade; estado: string } | null>(null);
  const [movendo, setMovendo] = useState<Identidade | null>(null);
  const [contas, setContas] = useState<Identidade | null>(null);
  const [senha, setSenha] = useState<string | null>(null);
  const [vinculo, setVinculo] = useState<string | null>(null);
  const rota = `/api/identidades?tipo=${tipo}&busca=${encodeURIComponent(busca)}`;
  const { dados, erro, recarregar } = useDados<{ itens: Identidade[]; proxima: string | null }>(rota);
  const gerir = pode("gerir_identidades");

  return (
    <>
      <Cabecalho titulo="Identidades" ajuda="Pessoas, máquinas e agentes de IA. Máquina e agente sempre têm uma pessoa responsável, e agente sempre tem prazo.">
        <SegmentedControl size="xs" value={tipo} onChange={setTipo} data={[{ value: "", label: "Todas" }, { value: "pessoa", label: "Pessoas" }, { value: "maquina", label: "Máquinas" }, { value: "agente", label: "Agentes" }]} />
        <Busca valor={busca} aoMudar={setBusca} dica="Nome, e-mail ou identificador" />
        {gerir && <Button variant="filled" onClick={() => setCriando(true)}>Nova identidade</Button>}
      </Cabecalho>
      <Painel>
        {!dados ? <Carregando erro={erro} /> : (
          <Tabela linhas={dados.itens} chave={(i) => i.id} vazio="Nenhuma identidade encontrada." colunas={[
            { titulo: "Nome", celula: (i) => <><Text size="sm">{i.nome}</Text><Text size="xs" c="dimmed" className="mono">{i.email ?? i.externo_id ?? ""}</Text></> },
            { titulo: "Tipo", celula: (i) => <Text size="sm">{TIPOS[i.tipo]}</Text> },
            { titulo: "Perfil ou responsável", celula: (i) => i.tipo === "pessoa"
              ? <><Text size="sm">{PERFIS[i.perfil]}</Text>{(i.departamento || i.cargo) && <Text size="xs" c="dimmed">{[i.cargo, i.departamento].filter(Boolean).join(" · ")}</Text>}</>
              : <Text size="sm" c={i.estado_do_dono !== "ativa" ? "red.4" : undefined}>{i.dono}{i.estado_do_dono !== "ativa" ? " (não está ativa)" : ""}</Text> },
            { titulo: "Estado", celula: (i) => <Estado tipo={i.estado}>{ESTADOS[i.estado]}</Estado> },
            { titulo: "Vence", celula: (i) => <Text size="sm" c="dimmed">{i.expira_em ? falta(i.expira_em) : "sem prazo"}</Text> },
            { titulo: "Acessos", alinhar: "right", celula: (i) => <span className="numero">{i.acessos}</span> },
            { titulo: "Criada", celula: (i) => <Data valor={i.criada_em} /> },
            { titulo: "", celula: (i) => gerir && i.id !== eu.identidade_id && i.estado !== "desligada" ? (
              <AcoesDaLinha rotulo={`Ações de ${i.nome}`} itens={[
                ...(i.tipo === "pessoa" && i.estado === "ativa" ? [{ texto: "Mudar de área", aoClicar: () => setMovendo(i) },
                  { texto: "Contas Linux", aoClicar: () => setContas(i) }] : []),
                ...(i.estado === "ativa" ? [{ texto: "Suspender", aoClicar: () => setMudanca({ alvo: i, estado: "suspensa" }) }]
                  : [{ texto: "Reativar", aoClicar: () => setMudanca({ alvo: i, estado: "ativa" }) }]),
                { texto: "Desligar", perigo: true, aoClicar: () => setMudanca({ alvo: i, estado: "desligada" }) },
              ]} />
            ) : null },
          ]} />
        )}
        {dados?.proxima && <Text size="xs" c="dimmed" mt="sm">Mostrando as primeiras 100. Refine a busca para ver as outras.</Text>}
      </Painel>
      <NovaIdentidade aberta={criando} aoFechar={() => setCriando(false)} aoCriar={(s, v) => { setCriando(false); setSenha(s); setVinculo(v); recarregar(); }} />
      <SegredoUmaVez titulo="Código de vínculo" segredo={vinculo} aoFechar={() => setVinculo(null)}
        explicacao="Esta pessoa já tinha conta no provedor, de antes deste cadastro. Entregue o código a ela por um canal seguro: ela entra com a conta dela e digita o código para ligar a conta a esta organização. Vale por 7 dias e cinco tentativas, e não aparece de novo." />
      <SegredoUmaVez titulo="Conta criada" segredo={senha} aoFechar={() => setSenha(null)}
        explicacao="Entregue esta senha temporária à pessoa por um canal seguro. Na primeira entrada ela cria uma senha nova e cadastra o autenticador. A senha não aparece de novo." />
      <ContasLinux alvo={contas} aoFechar={(mudou) => { setContas(null); if (mudou) recarregar(); }} />
      <MudarDeArea alvo={movendo} aoFechar={() => setMovendo(null)} aoMudar={() => { setMovendo(null); recarregar(); }} />
      <MudarEstado alvo={mudanca?.alvo ?? null} estado={mudanca?.estado ?? "suspensa"} aoFechar={() => setMudanca(null)} aoMudar={() => { setMudanca(null); recarregar(); }} />
    </>
  );
}
