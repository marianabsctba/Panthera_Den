import { Alert, Badge, Button, Code, CopyButton, Group, Modal, NumberInput, SegmentedControl, Select, Stack, Switch, TagsInput, Text, TextInput, Textarea } from "@mantine/core";
import { useEffect, useState } from "react";

import { detalhe, enviar, pedir, useDados, usePode } from "../api";
import { AcoesDaLinha, Cabecalho, Carregando, Data, Estado, Painel, Tabela } from "../componentes";
import { falta, numero } from "../formato";

interface Politica { modo: string; excecoes: string[]; minutos_padrao: number; mudada_por: string | null; mudada_em: string | null }
interface Estacao {
  id: string; nome: string; plataforma: string; sistema: string | null; versao_do_agente: string | null; modo: string | null; modo_efetivo: string; contato_em: string | null;
  em_contato: boolean; administradores: string[]; removidos: string[]; erro: string | null; negados_24h: number;
}
interface Regra { id: string; nome: string; comando: string; usuarios: string[]; estacoes: string; acao: string; subprocessos: boolean; ativa: boolean; abre_shell: boolean }
interface Pedido {
  id: string; estacao: string; usuario: string; pessoa: string | null; da_root: boolean; comando: string; motivo: string; estado: string; pedido_em: string; decidido_por: string | null;
  motivo_da_decisao: string | null; minutos: number | null; valido_ate: string | null; encerrado_por: string | null; usos: number;
}
interface Evento { id: number; ocorrido_em: string; estacao: string; usuario: string; comando: string; resultado: string; origem: string | null; motivo: string | null; por: string | null }
interface Chave { id: string; nome: string; inicio: string; usos: number; expira_em: string; criada_por: string }
interface Dados { politica: Politica; estacoes: Estacao[]; regras: Regra[]; pedidos: Pedido[]; eventos: Evento[]; chaves: Chave[] }

const ESTADOS: Record<string, [string, string]> = {
  pendente: ["pendente", "Esperando decisão"], aprovado: ["vigente", "Valendo"], negado: ["negado", "Negado"], vencido: ["vencida", "Venceu sem resposta"],
  encerrado: ["revogada", "Encerrado"], cancelado: ["cancelado", "Cancelado"],
};
const ORIGENS: Record<string, string> = { regra: "regra", pedido: "pedido aprovado", excecao: "conta de exceção", fora: "sudo de fora do Den" };
const MODOS = [{ value: "observar", label: "Observar" }, { value: "aplicar", label: "Aplicar" }];
const conta = (item: string) => item.split(":")[0];
// O sudo explica a recusa em inglês: o Den guarda como veio e mostra em português.
const RECUSAS: Record<string, string> = {
  "a password is required": "nenhuma regra libera (o sudo pediria senha)",
  "command not allowed": "comando não permitido",
  "user NOT in sudoers": "conta sem sudo nesta máquina",
  "user NOT authorized on host": "conta sem sudo nesta máquina",
  "incorrect password attempt": "senha errada",
};
const recusa = (motivo: string | null) => (motivo ? RECUSAS[motivo] ?? motivo : "");

/** Instalar o agente: a chave aparece uma vez, já dentro do comando de instalação. */
function Instalar({ aberto, aoFechar, chaves, recarregar }: { aberto: boolean; aoFechar: () => void; chaves: Chave[]; recarregar: () => void }) {
  const [nome, setNome] = useState("");
  const [dias, setDias] = useState<number | string>(7);
  const [chave, setChave] = useState<string | null>(null);
  const [erro, setErro] = useState<string | null>(null);
  const [plataforma, setPlataforma] = useState("linux");
  useEffect(() => { if (!aberto) { setChave(null); setNome(""); setErro(null); } }, [aberto]);
  const endereco = window.location.origin;
  const comando = !chave ? "" : plataforma === "windows"
    ? `Invoke-WebRequest ${endereco}/api/v1/epm/agente.ps1 -UseBasicParsing -OutFile den-agente.ps1; powershell -ExecutionPolicy Bypass -File .\\den-agente.ps1 instalar -Endereco ${endereco} -Chave ${chave}`
    : `sudo mkdir -p /usr/local/sbin && sudo curl -fsSL ${endereco}/api/v1/epm/agente -o /usr/local/sbin/den-agente && sudo python3 /usr/local/sbin/den-agente instalar --den ${endereco} --chave ${chave}`;
  const criar = async () => {
    const r = await enviar("/api/epm/chaves", { nome, dias: Number(dias) });
    if (!r.ok) return setErro(await detalhe(r));
    setChave((await r.json()).chave);
    recarregar();
  };
  const revogar = async (c: Chave) => {
    await enviar(`/api/epm/chaves/${c.id}/revogar`);
    recarregar();
  };
  return (
    <Modal opened={aberto} onClose={aoFechar} title="Instalar o agente" size="xl" closeOnClickOutside={!chave}>
      <Stack>
        <Text size="sm">O agente se registra com uma chave de instalação, que serve para quantas máquinas forem até vencer, e depois fica com uma credencial só dele.</Text>
        <SegmentedControl value={plataforma} onChange={setPlataforma} data={[{ value: "linux", label: "Linux" }, { value: "macos", label: "macOS" }, { value: "windows", label: "Windows" }]} />
        <Text size="xs" c="dimmed">{plataforma === "linux"
          ? "Python 3.9 ou mais novo e um sudo que grave o log em JSON (o do Debian 13 e o do Ubuntu 24.04, por exemplo). O agente escreve o sudo a partir das regras daqui."
          : plataforma === "macos"
            ? "O mesmo agente do Linux, com o grupo admin, o launchd e o sudo do macOS (precisa do Python 3 das ferramentas de linha de comando). Ainda sem teste numa máquina macOS de verdade."
            : "Windows 10, 11 ou Server 2016 em diante, com o PowerShell que já vem nele. O agente tira do grupo Administradores quem não é exceção, e cada conta roda o que a regra libera com o den-elevar, como administrador, sem janela (para instalar, mexer em serviço, rodar uma ferramenta)."}</Text>
        {!chave ? (
          <>
            <Group grow align="flex-end">
              <TextInput label="Nome da chave" placeholder="servidores de produção" value={nome} onChange={(e) => setNome(e.currentTarget.value)} />
              <NumberInput label="Vale por quantos dias" min={1} max={90} value={dias} onChange={setDias} />
            </Group>
            {erro && <Alert color="red" variant="light" p="xs"><Text size="sm">{erro}</Text></Alert>}
            <Group justify="flex-end"><Button variant="filled" disabled={!nome.trim()} onClick={criar}>Criar chave</Button></Group>
          </>
        ) : (
          <>
            <Text size="sm">{plataforma === "windows" ? "Rode no PowerShell como administrador, em cada máquina." : "Rode como root em cada máquina."} A chave aparece só agora: guarde junto com a imagem ou a automação que instala as máquinas.</Text>
            <Group gap="xs" wrap="nowrap" align="flex-start">
              <Code block className="mono" style={{ flex: 1, whiteSpace: "pre-wrap", wordBreak: "break-all" }}>{comando}</Code>
              <CopyButton value={comando}>{({ copied, copy }) => <Button variant={copied ? "default" : "filled"} onClick={copy}>{copied ? "Copiado" : "Copiar"}</Button>}</CopyButton>
            </Group>
            <Text size="xs" c="dimmed">Se o Den usa um certificado de autoridade própria, acrescente {plataforma === "windows" ? "-Autoridade" : "--ca"} com o caminho dele. A máquina começa no modo da organização.</Text>
          </>
        )}
        {chaves.length > 0 && (
          <Tabela linhas={chaves} chave={(c) => c.id} vazio="" colunas={[
            { titulo: "Chave ativa", celula: (c) => <Stack gap={2}><Text size="sm">{c.nome}</Text><Text size="xs" c="dimmed" className="mono">{c.inicio}…</Text></Stack> },
            { titulo: "Máquinas", celula: (c) => <Text size="sm">{numero(c.usos)}</Text> },
            { titulo: "Vence", celula: (c) => <Text size="sm">em {falta(c.expira_em)}</Text> },
            { titulo: "", celula: (c) => <AcoesDaLinha rotulo="Ações da chave" itens={[{ texto: "Revogar", perigo: true, aoClicar: () => revogar(c) }]} /> },
          ]} />
        )}
      </Stack>
    </Modal>
  );
}

function NovaRegra({ aberto, aoFechar, aoCriar }: { aberto: boolean; aoFechar: () => void; aoCriar: (aviso: string | null) => void }) {
  const [campos, setCampos] = useState({ nome: "", comando: "", estacoes: "*", acao: "elevar" });
  const [usuarios, setUsuarios] = useState<string[]>([]);
  const [subprocessos, setSubprocessos] = useState(false);
  const [erro, setErro] = useState<string | null>(null);
  const campo = (nome: keyof typeof campos) => ({ value: campos[nome], onChange: (e: React.ChangeEvent<HTMLInputElement>) => setCampos({ ...campos, [nome]: e.currentTarget.value }) });
  const criar = async () => {
    setErro(null);
    const r = await enviar("/api/epm/regras", { ...campos, usuarios, subprocessos });
    if (!r.ok) return setErro(await detalhe(r));
    const criada = await r.json();
    setCampos({ nome: "", comando: "", estacoes: "*", acao: "elevar" });
    setUsuarios([]);
    setSubprocessos(false);
    aoCriar(criada.aviso);
  };
  return (
    <Modal opened={aberto} onClose={aoFechar} title="Nova regra de elevação" size="lg">
      <Stack>
        <SegmentedControl value={campos.acao} onChange={(v) => setCampos({ ...campos, acao: v })}
          data={[{ value: "elevar", label: "Elevar sem pedir" }, { value: "negar", label: "Proibir (nem pedido aceita)" }]} />
        <TextInput label="Nome" placeholder="reiniciar o nginx" {...campo("nome")} />
        <TextInput label="Comando" className="mono" placeholder="/usr/bin/systemctl restart nginx"
          description="Caminho completo do programa (no Windows, o .exe: C:\Windows\System32\sc.exe stop Spooler). Sem argumentos, vale só sem argumentos; * serve onde qualquer valor serve. A regra vale nas máquinas do mesmo sistema." {...campo("comando")} />
        <TagsInput label="Para quem" placeholder="conta (joao ou EMPRESA\joao), %grupo ou *" value={usuarios} onChange={setUsuarios} />
        <TextInput label="Em quais máquinas" description="O nome da máquina, ou parte dele com * (web-*, por exemplo)." {...campo("estacoes")} />
        {campos.acao === "elevar" && (
          <Switch label="O comando precisa abrir outros programas" description="Desligado, o sudo impede o comando de rodar outro programa (o editor que abre um shell, por exemplo)."
            checked={subprocessos} onChange={(e) => setSubprocessos(e.currentTarget.checked)} />
        )}
        {erro && <Alert color="red" variant="light" p="xs"><Text size="sm">{erro}</Text></Alert>}
        <Group justify="flex-end">
          <Button variant="subtle" color="gray" onClick={aoFechar}>Cancelar</Button>
          <Button variant="filled" disabled={!campos.nome.trim() || !campos.comando.trim() || !usuarios.length} onClick={criar}>Criar</Button>
        </Group>
      </Stack>
    </Modal>
  );
}

export function Elevacao() {
  const pode = usePode();
  const { dados, erro, recarregar } = useDados<Dados>("/api/epm");
  const [aviso, setAviso] = useState<{ cor: string; texto: string } | null>(null);
  const [instalando, setInstalando] = useState(false);
  const [criandoRegra, setCriandoRegra] = useState(false);
  const [aprovando, setAprovando] = useState<Pedido | null>(null);
  const [minutos, setMinutos] = useState<number | string>(30);
  const [negando, setNegando] = useState<Pedido | null>(null);
  const [motivoDaNegacao, setMotivoDaNegacao] = useState("");
  const [desligando, setDesligando] = useState<Estacao | null>(null);
  const [politica, setPolitica] = useState<{ modo: string; excecoes: string[]; minutos_padrao: number | string } | null>(null);

  useEffect(() => {
    if (dados) setPolitica({ modo: dados.politica.modo, excecoes: dados.politica.excecoes, minutos_padrao: dados.politica.minutos_padrao });
  }, [dados]);
  // As máquinas dão notícia a cada poucos segundos: a tela acompanha sozinha.
  useEffect(() => {
    const relogio = setInterval(recarregar, 15000);
    return () => clearInterval(relogio);
  }, [recarregar]);

  const agir = async (rota: string, corpo: object = {}, sucesso?: string, metodo = "POST") => {
    const r = metodo === "POST" ? await enviar(rota, corpo)
      : await pedir(rota, { method: metodo, headers: { "Content-Type": "application/json" }, body: JSON.stringify(corpo) });
    if (!r.ok) {
      setAviso({ cor: "red", texto: await detalhe(r) });
      return null;
    }
    if (sucesso) setAviso({ cor: "pink", texto: sucesso });
    recarregar();
    return r.json();
  };

  if (!dados || !politica) return <><Cabecalho titulo="Privilégio nas máquinas" ajuda="EPM: o sudo de cada máquina sob a regra do Den." /><Carregando erro={erro} /></>;
  const pendentes = dados.pedidos.filter((p) => p.estado === "pendente");
  const decididos = dados.pedidos.filter((p) => p.estado !== "pendente");
  const gerir = pode("gerir_catalogo");
  const mudou = politica.modo !== dados.politica.modo || Number(politica.minutos_padrao) !== dados.politica.minutos_padrao
    || politica.excecoes.join() !== dados.politica.excecoes.join();

  return (
    <>
      <Cabecalho titulo="Privilégio nas máquinas" ajuda="O agente do Den roda em cada máquina Linux, macOS e Windows: tira o sudo (ou o grupo Administradores) permanente de quem não precisa, deixa valer só as regras de elevação daqui e manda ao Den cada uso, permitido ou negado. O que a regra não cobre a pessoa pede pela própria máquina, com o den-elevar, e alguém aprova aqui, só para aquele comando e por tempo contado.">
        {gerir && <Button variant="default" onClick={() => setInstalando(true)}>Instalar o agente</Button>}
        {gerir && <Button variant="filled" onClick={() => setCriandoRegra(true)}>Nova regra</Button>}
      </Cabecalho>
      <Stack>
        {aviso && <Alert color={aviso.cor} variant="light" p="xs" withCloseButton onClose={() => setAviso(null)}><Text size="sm">{aviso.texto}</Text></Alert>}

        {pode("decidir_pedidos") && pendentes.length > 0 && (
          <Painel titulo="Esperando a sua decisão">
            <Tabela linhas={pendentes} chave={(p) => p.id} vazio="" colunas={[
              { titulo: "Quem", celula: (p) => <Stack gap={2}><Text size="sm" className="mono">{p.usuario}</Text>
                <Text size="xs" c="dimmed">{p.pessoa ? `${p.pessoa}, ` : ""}em {p.estacao}</Text></Stack> },
              { titulo: "Comando", celula: (p) => <Stack gap={2}><Text size="sm" className="mono" style={{ wordBreak: "break-all" }}>{p.comando}</Text>
                {p.da_root && <Badge size="sm" variant="outline" color="orange" tt="none">◆ dá root na prática</Badge>}</Stack> },
              { titulo: "Motivo", celula: (p) => <Text size="sm">{p.motivo}</Text> },
              { titulo: "Pedido", celula: (p) => <Data valor={p.pedido_em} /> },
              { titulo: "", celula: (p) => (
                <Group gap="xs" wrap="nowrap">
                  <Button size="xs" variant="subtle" color="gray" onClick={() => setNegando(p)}>Negar</Button>
                  <Button size="xs" variant="filled" onClick={() => { setMinutos(dados.politica.minutos_padrao); setAprovando(p); }}>Aprovar</Button>
                </Group>
              ) },
            ]} />
          </Painel>
        )}

        <Painel titulo="Máquinas">
          <Tabela linhas={dados.estacoes} chave={(e) => e.id} vazio="Nenhuma máquina com o agente ainda. Comece por Instalar o agente." colunas={[
            { titulo: "Máquina", celula: (e) => <Stack gap={2}><Text size="sm">{e.nome}</Text><Text size="xs" c="dimmed">{e.sistema ?? ({ linux: "Linux", macos: "macOS", windows: "Windows" } as Record<string, string>)[e.plataforma] ?? e.plataforma}{e.versao_do_agente ? `, agente ${e.versao_do_agente}` : ""}</Text></Stack> },
            { titulo: "Contato", celula: (e) => e.em_contato ? <Text size="xs" c="green.4" style={{ whiteSpace: "nowrap" }}>● em contato</Text>
              : <Stack gap={2}><Text size="xs" c="orange.4" style={{ whiteSpace: "nowrap" }}>◆ sem contato</Text><Data valor={e.contato_em} /></Stack> },
            { titulo: "Modo", celula: (e) => gerir ? (
              <Select size="xs" w={190} allowDeselect={false} value={e.modo ?? "organizacao"} aria-label={`Modo de ${e.nome}`}
                onChange={(v) => agir(`/api/epm/estacoes/${e.id}`, { modo: v === "organizacao" ? null : v }, undefined, "PUT")}
                data={[{ value: "organizacao", label: `O da organização (${dados.politica.modo})` }, ...MODOS]} />
            ) : <Text size="sm">{e.modo_efetivo}</Text> },
            { titulo: "Sudo permanente", celula: (e) => (
              <Stack gap={4}>
                {e.administradores.length === 0 ? <Text size="xs" c="dimmed">ninguém além do root</Text> : (
                  <Group gap={4}>{e.administradores.map((a) => <Badge key={a} size="sm" variant="light" color={dados.politica.excecoes.includes(conta(a)) ? "gray" : "orange"} tt="none" className="mono">{a}</Badge>)}</Group>
                )}
                {e.removidos.length > 0 && <Text size="xs" c="dimmed">tirado de {e.removidos.map(conta).join(", ")}</Text>}
                {e.erro && <Text size="xs" c="red.4">◆ {e.erro}</Text>}
              </Stack>
            ) },
            { titulo: "Recusas 24 h", alinhar: "right", celula: (e) => <Text size="sm" c={e.negados_24h ? "red.4" : undefined}>{numero(e.negados_24h)}</Text> },
            { titulo: "", celula: (e) => gerir ? <AcoesDaLinha rotulo="Ações da máquina" itens={[{ texto: "Desligar do Den", perigo: true, aoClicar: () => setDesligando(e) }]} /> : null },
          ]} />
        </Painel>

        <Painel titulo="Política da organização">
          <Stack gap="sm">
            <Text size="sm">No modo <b>observar</b>, o agente só conta quem tem sudo permanente e o que foi usado. No modo <b>aplicar</b>, tira dos grupos sudo, wheel e admin (no Windows, do Administradores) quem não é exceção, e a elevação passa a valer só pelas regras e pelos pedidos aprovados. O Administrator embutido e os grupos do domínio ficam. Comece observando, e passe para aplicar quando as regras cobrirem o dia a dia.</Text>
            <Group align="flex-end" wrap="wrap">
              <SegmentedControl value={politica.modo} onChange={(v) => setPolitica({ ...politica, modo: v })} data={MODOS} disabled={!gerir} />
              <TagsInput w={320} label="Contas de exceção" description="mantêm o sudo de sempre (emergência, automação)" value={politica.excecoes}
                onChange={(v) => setPolitica({ ...politica, excecoes: v })} disabled={!gerir} />
              <NumberInput w={180} label="Minutos por elevação" description="o padrão ao aprovar" min={5} max={480} value={politica.minutos_padrao}
                onChange={(v) => setPolitica({ ...politica, minutos_padrao: v })} disabled={!gerir} />
              {gerir && <Button variant="filled" disabled={!mudou} onClick={() => agir("/api/epm/politica", { ...politica, minutos_padrao: Number(politica.minutos_padrao) },
                politica.modo === "aplicar" ? "Política gravada. Na próxima volta, cada agente tira o sudo permanente de quem não é exceção." : "Política gravada.", "PUT")}>Gravar</Button>}
            </Group>
          </Stack>
        </Painel>

        <Painel titulo="Regras de elevação">
          <Tabela linhas={dados.regras} chave={(r) => r.id} vazio="Nenhuma regra ainda: sem regra, toda elevação passa por pedido." colunas={[
            { titulo: "Regra", celula: (r) => <Stack gap={2}><Text size="sm" c={r.ativa ? undefined : "dimmed"}>{r.nome}</Text>
              <Group gap={4}>{r.acao === "negar" ? <Estado tipo="negado">proíbe</Estado> : <Estado tipo="aprovado">eleva sem pedir</Estado>}
                {r.abre_shell && r.acao === "elevar" && <Badge size="sm" variant="outline" color="orange" tt="none">◆ abre shell</Badge>}
                {r.subprocessos && <Badge size="sm" variant="light" color="gray" tt="none">abre outros programas</Badge>}</Group></Stack> },
            { titulo: "Comando", celula: (r) => <Text size="sm" className="mono" style={{ wordBreak: "break-all" }}>{r.comando}</Text> },
            { titulo: "Para quem", celula: (r) => <Text size="sm" className="mono">{r.usuarios.join(", ")}</Text> },
            { titulo: "Onde", celula: (r) => <Text size="sm" className="mono" style={{ whiteSpace: "nowrap" }}>{r.estacoes === "*" ? "todas" : r.estacoes}</Text> },
            { titulo: "Ligada", celula: (r) => <Switch checked={r.ativa} disabled={!gerir} aria-label={`Ligar ${r.nome}`} onChange={(e) => agir(`/api/epm/regras/${r.id}/ligar`, { ativa: e.currentTarget.checked })} /> },
            { titulo: "", celula: (r) => gerir ? <AcoesDaLinha rotulo="Ações da regra" itens={[{ texto: "Apagar", perigo: true,
              aoClicar: () => agir(`/api/epm/regras/${r.id}`, {}, `Regra ${r.nome} apagada.`, "DELETE") }]} /> : null },
          ]} />
        </Painel>

        <Painel titulo="Elevações pedidas">
          <Tabela linhas={decididos} chave={(p) => p.id} vazio="Nenhum pedido decidido ainda." colunas={[
            { titulo: "Quem", celula: (p) => <Stack gap={2}><Text size="sm" className="mono">{p.usuario}</Text><Text size="xs" c="dimmed">em {p.estacao}</Text></Stack> },
            { titulo: "Comando", celula: (p) => <Stack gap={2}><Text size="sm" className="mono" style={{ wordBreak: "break-all" }}>{p.comando}</Text><Text size="xs" c="dimmed">{p.motivo}</Text></Stack> },
            { titulo: "Situação", celula: (p) => (
              <Stack gap={2}>
                <Estado tipo={ESTADOS[p.estado][0]}>{ESTADOS[p.estado][1]}</Estado>
                {p.estado === "aprovado" && <Text size="xs" c="dimmed">por mais {falta(p.valido_ate)}</Text>}
                {p.decidido_por && <Text size="xs" c="dimmed">{p.estado === "negado" ? "negado" : "aprovado"} por {p.decidido_por}{p.motivo_da_decisao ? `: ${p.motivo_da_decisao}` : ""}</Text>}
                {p.encerrado_por && p.estado === "encerrado" && <Text size="xs" c="dimmed">encerrado por {p.encerrado_por}</Text>}
              </Stack>
            ) },
            { titulo: "Usos", alinhar: "right", celula: (p) => <Text size="sm">{p.usos ? `${p.usos}×` : "-"}</Text> },
            { titulo: "Pedido", celula: (p) => <Data valor={p.pedido_em} /> },
            { titulo: "", celula: (p) => p.estado === "aprovado" && pode("revogar_acessos")
              ? <AcoesDaLinha rotulo="Ações da elevação" itens={[{ texto: "Encerrar agora", perigo: true, aoClicar: () => agir(`/api/epm/pedidos/${p.id}/encerrar`, {}, `A elevação de ${p.usuario} sai do sudo de ${p.estacao} na próxima volta do agente.`) }]} />
              : null },
          ]} />
        </Painel>

        <Painel titulo="Uso do sudo">
          <Tabela linhas={dados.eventos} chave={(e) => e.id} vazio="Nenhum uso do sudo ainda." colunas={[
            { titulo: "Quando", celula: (e) => <Data valor={e.ocorrido_em} /> },
            { titulo: "Quem", celula: (e) => <Stack gap={2}><Text size="sm" className="mono">{e.usuario}</Text><Text size="xs" c="dimmed">em {e.estacao}</Text></Stack> },
            { titulo: "Comando", celula: (e) => <Text size="sm" className="mono" style={{ wordBreak: "break-all" }}>{e.comando}</Text> },
            { titulo: "Resultado", celula: (e) => (
              <Stack gap={2}>
                {e.resultado === "permitido" ? <Estado tipo="aprovado">permitido</Estado> : <Estado tipo="negado">recusado</Estado>}
                <Text size="xs" c="dimmed">{e.resultado === "permitido" ? (e.por && e.origem === "regra" ? `regra ${e.por}` : ORIGENS[e.origem ?? ""] ?? "") : recusa(e.motivo)}</Text>
              </Stack>
            ) },
          ]} />
        </Painel>
      </Stack>

      <Instalar aberto={instalando} aoFechar={() => setInstalando(false)} chaves={dados.chaves} recarregar={recarregar} />
      <NovaRegra aberto={criandoRegra} aoFechar={() => setCriandoRegra(false)} aoCriar={(avisoDaRegra) => {
        setCriandoRegra(false);
        setAviso(avisoDaRegra ? { cor: "orange", texto: `Regra criada. ${avisoDaRegra}` } : { cor: "pink", texto: "Regra criada. Os agentes escrevem no sudo na próxima volta." });
        recarregar();
      }} />
      <Modal opened={!!aprovando} onClose={() => setAprovando(null)} title="Aprovar a elevação">
        {aprovando && (
          <Stack>
            <Text size="sm"><b className="mono">{aprovando.usuario}</b> roda como root, em {aprovando.estacao}, só este comando:</Text>
            <Code block className="mono">{aprovando.comando}</Code>
            <NumberInput label="Por quantos minutos" min={5} max={480} value={minutos} onChange={setMinutos} />
            <Group justify="flex-end">
              <Button variant="subtle" color="gray" onClick={() => setAprovando(null)}>Cancelar</Button>
              <Button variant="filled" onClick={async () => {
                await agir(`/api/epm/pedidos/${aprovando.id}/decidir`, { aprovar: true, minutos: Number(minutos) }, `Aprovado por ${minutos} minutos. A pessoa roda pelo den-elevar.`);
                setAprovando(null);
              }}>Aprovar</Button>
            </Group>
          </Stack>
        )}
      </Modal>
      <Modal opened={!!negando} onClose={() => setNegando(null)} title="Negar a elevação">
        <Stack>
          <Textarea label="Motivo" description="A pessoa vê na própria máquina." value={motivoDaNegacao} onChange={(e) => setMotivoDaNegacao(e.currentTarget.value)} autosize minRows={2} />
          <Group justify="flex-end">
            <Button variant="subtle" color="gray" onClick={() => setNegando(null)}>Cancelar</Button>
            <Button variant="filled" color="red" disabled={motivoDaNegacao.trim().length < 3} onClick={async () => {
              await agir(`/api/epm/pedidos/${negando!.id}/decidir`, { aprovar: false, motivo: motivoDaNegacao });
              setNegando(null);
              setMotivoDaNegacao("");
            }}>Negar</Button>
          </Group>
        </Stack>
      </Modal>
      <Modal opened={!!desligando} onClose={() => setDesligando(null)} title="Desligar a máquina do Den">
        {desligando && (
          <Stack>
            <Text size="sm">Na próxima volta, o agente em <b>{desligando.nome}</b> devolve o sudo de quem ele tirou{desligando.removidos.length ? ` (${desligando.removidos.map(conta).join(", ")})` : ""}, apaga a regra do Den do sudo e para. As elevações abertas desta máquina se encerram.</Text>
            <Group justify="flex-end">
              <Button variant="subtle" color="gray" onClick={() => setDesligando(null)}>Cancelar</Button>
              <Button variant="filled" color="red" onClick={async () => {
                await agir(`/api/epm/estacoes/${desligando.id}/desligar`, {}, `${desligando.nome} foi desligada do Den.`);
                setDesligando(null);
              }}>Desligar</Button>
            </Group>
          </Stack>
        )}
      </Modal>
    </>
  );
}
