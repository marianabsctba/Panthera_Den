import { Alert, Badge, Button, Code, Drawer, Group, Modal, NumberInput, PasswordInput, SegmentedControl, Select, Stack, Switch, Table, Text, TextInput, Textarea } from "@mantine/core";
import { useState } from "react";

import { detalhe, enviar, pedir, useDados, useEu, usePode } from "../api";
import { Cabecalho, Carregando, Data, Estado, Painel, Privilegiado, Tabela, Vazio } from "../componentes";
import { PROTOCOLOS, TIPOS_DE_RECURSO, comandoDeEntrada } from "../formato";

export interface Direito { id: string; recurso_id: string; nome: string; privilegiado: boolean; exige_aprovacao: boolean; horas_maximas: number | null; vigentes: number }
export interface Recurso { id: string; tipo: string; nome: string; criado_em: string; alvo_host: string | null; alvo_porta: number | null; alvo_usuario: string | null; alvo_autenticacao: string;
  alvo_protocolo: string | null; alvo_banco: string | null; alvo_porta_winrm: number | null; alvo_nuvem_conta: string | null; alvo_nuvem_papel: string | null; alvo_credencial: string; impressao_da_chave: string | null; rotaciona: boolean; credencial_gravada_em: string | null;
  credencial_trocada_em: string | null; rotacao_dias: number | null; rotacionar_apos_uso: boolean; ultima_troca: string | null; erro_da_ultima_troca: string | null;
  direitos: Direito[] }

// O que pode ficar atrás do bastion, por tipo de recurso, e a porta de costume de cada protocolo.
const PROTOCOLOS_DO_TIPO: Record<string, string[]> = { servidor: ["ssh", "rdp"], banco: ["postgres", "mysql", "sqlserver", "oracle"], cluster: ["kubernetes"], diretorio: ["ad"], nuvem: ["aws"], aplicacao: ["web"], rede: ["ios"] };
const PORTA_PADRAO: Record<string, number> = { ssh: 22, rdp: 3389, postgres: 5432, mysql: 3306, kubernetes: 6443, ad: 636, aws: 443, web: 443, sqlserver: 1433, oracle: 1521, ios: 22 };
const ROTACIONAVEIS = ["ssh", "postgres", "mysql", "ad", "aws", "sqlserver", "oracle", "ios"];

function NovoRecurso({ aberto, aoFechar, aoCriar }: { aberto: boolean; aoFechar: () => void; aoCriar: () => void }) {
  const [tipo, setTipo] = useState("aplicacao");
  const [nome, setNome] = useState("");
  const [bastion, setBastion] = useState(false);
  const [host, setHost] = useState("");
  const [porta, setPorta] = useState<number | string>(22);
  const [usuario, setUsuario] = useState("");
  const [autenticacao, setAutenticacao] = useState("chave");
  const [protocolo, setProtocolo] = useState("ssh");
  const [nomeDoBanco, setNomeDoBanco] = useState("");
  const [conferir, setConferir] = useState(true);
  const [winrm, setWinrm] = useState<number | string>("");
  const [conta, setConta] = useState("");
  const [papel, setPapel] = useState("");
  const [url, setUrl] = useState("");
  const [diasDeRotacao, setDiasDeRotacao] = useState<number | string>(30);
  const [erro, setErro] = useState<string | null>(null);
  const protocolos = PROTOCOLOS_DO_TIPO[tipo] ?? [];
  // Conta do AD não passa pelo bastion: o Den guarda a senha, troca e retira; o formulário pede sempre o controlador.
  const diretorio = tipo === "diretorio";
  // Conta da AWS também não passa pelo bastion: a chave do usuário do IAM fica no cofre, e quem tem o acesso recebe sessão temporária do papel.
  const nuvem = tipo === "nuvem";
  const foraDoBastion = diretorio || nuvem;
  const comBastion = protocolos.length > 0 && (bastion || foraDoBastion);
  // Só o SSH entra com a chave do bastion; o resto sempre com a credencial do cofre.
  const pelaChave = protocolo === "ssh" && autenticacao === "chave";
  // Aplicação web: o endereço dela diz onde o bastion vai buscar; o login fica no cofre.
  const web = protocolo === "web";
  // Windows: com a porta do WinRM, o Den troca a senha da conta e descobre as contas da máquina.
  const comWinrm = protocolo === "rdp" && Number(winrm) > 0;
  const rotaciona = ROTACIONAVEIS.includes(protocolo) || comWinrm;
  const mudarProtocolo = (v: string) => {
    setProtocolo(v);
    setPorta(PORTA_PADRAO[v]);
  };
  const mudarTipo = (v: string) => {
    setTipo(v);
    mudarProtocolo(PROTOCOLOS_DO_TIPO[v]?.[0] ?? "ssh");
    if (v === "nuvem") setHost("amazonaws.com");
  };
  const criar = async () => {
    setErro(null);
    const alvo = comBastion
      ? { alvo_host: host.trim(), alvo_porta: Number(porta), alvo_usuario: usuario.trim(), alvo_autenticacao: pelaChave ? "chave" : "senha",
          alvo_credencial: protocolo === "ssh" && autenticacao === "chave_ssh" ? "chave_ssh" : "senha",
          alvo_protocolo: protocolo, alvo_banco: tipo === "banco" && nomeDoBanco.trim() ? nomeDoBanco.trim() : null,
          alvo_conferir_certificado: protocolo === "ssh" || protocolo === "ios" || conferir, rotacao_dias: Number(diasDeRotacao) || null,
          alvo_porta_winrm: comWinrm ? Number(winrm) : null } : {};
    if (comBastion && web) Object.assign(alvo, { alvo_url: url.trim(), alvo_host: null, alvo_porta: null, rotacao_dias: null });
    if (foraDoBastion) Object.assign(alvo, { alvo_autenticacao: "senha" });
    if (nuvem) Object.assign(alvo, { alvo_nuvem_conta: conta.trim(), alvo_nuvem_papel: papel.trim() || null });
    const r = await enviar("/api/recursos", { tipo, nome, ...alvo });
    if (!r.ok) {
      setErro(await detalhe(r));
      return;
    }
    setNome("");
    aoCriar();
  };
  const descricao: Record<string, string> = {
    servidor: "SSH ou área de trabalho remota, com a sessão gravada, liberado só pelo tempo aprovado",
    banco: "Cada consulta gravada, com a senha no cofre, liberado só pelo tempo aprovado",
    cluster: "kubectl com certificado só da pessoa, cada chamada à API gravada, liberado só pelo tempo aprovado",
    aplicacao: "A aplicação web abre pelo bastion já com o login do cofre, só para quem tem o acesso e pelo tempo aprovado",
    rede: "SSH no console do equipamento pelo bastion, com a sessão gravada e a senha local no cofre",
  };
  const doDiretorio = "A senha da conta fica no cofre. O Den a troca sozinho pela própria conta, por LDAPS (sem administrador do domínio), a cada tantos dias e depois de cada retirada, e descobre as contas privilegiadas do domínio.";
  const daNuvem = "A chave de acesso de um usuário do IAM fica no cofre, e o Den a troca sozinho pela própria chave. Com um papel, quem tem o acesso aprovado recebe credenciais temporárias dele (até 1 hora, com o e-mail no CloudTrail), negadas quando o acesso cai. O Den também lista quem é administrador na conta.";
  const credencial: Record<string, string> = {
    rdp: "A senha do Windows fica no cofre e o bastion entra com ela: quem acessa não a conhece. Com a porta do WinRM, o Den a troca sozinho pela própria conta e descobre as contas privilegiadas da máquina.",
    kubernetes: "O token da conta de serviço fica no cofre e o bastion fala com o cluster usando ele. Cada pessoa recebe um certificado próprio, revogado quando o acesso cai.",
    postgres: "A senha do banco fica no cofre e o bastion a busca na hora de entrar. Ninguém a vê de volta, e o Den a troca sozinho, com a própria conta, sem precisar de administrador.",
    sqlserver: "Fora do bastion (ele não fala o protocolo do SQL Server): a senha do login fica no cofre, sai em Retirada de senha com controle duplo, e o Den a troca sozinho pela própria conta (ALTER LOGIN com a senha antiga) e lista quem tem papel de administração do servidor.",
    oracle: "Fora do bastion (ele não fala o protocolo do Oracle): a senha da conta fica no cofre, sai em Retirada de senha com controle duplo, e o Den a troca sozinho no próprio login e lista quem tem DBA ou privilégio ANY. Em Banco, o serviço (por exemplo FREEPDB1).",
    web: "Login Basic da aplicação: a senha fica no cofre, e o bastion a põe em cada pedido de quem tem o acesso. Ninguém a vê. Troca manual, gravando a senha nova aqui.",
    ios: "Conta local do Cisco IOS / IOS-XE com privilege 15: a senha fica no cofre e o bastion entra com ela. O Den a troca sozinho (username ... secret e write memory) e lista as contas locais e o enable secret.",
  };
  return (
    <Modal opened={aberto} onClose={aoFechar} title="Novo recurso">
      <Stack>
        <Select label="Tipo" value={tipo} onChange={(v) => mudarTipo(v ?? "aplicacao")} allowDeselect={false} data={Object.entries(TIPOS_DE_RECURSO).map(([value, label]) => ({ value, label }))} />
        <TextInput label="Nome" placeholder="ERP, banco de vendas, cluster de produção" value={nome} onChange={(e) => setNome(e.currentTarget.value)} required />
        {protocolos.length > 0 && (
          <>
            {foraDoBastion ? <Text size="xs" c="dimmed">{nuvem ? daNuvem : doDiretorio}</Text>
              : <Switch label="Acesso pelo bastion" checked={bastion} onChange={(e) => setBastion(e.currentTarget.checked)} description={descricao[tipo]} />}
            {bastion && protocolos.length > 1 && (
              <SegmentedControl value={protocolo} onChange={mudarProtocolo} data={protocolos.map((p) => ({ value: p, label: PROTOCOLOS[p] }))} />
            )}
            {comBastion && tipo === "banco" && (
              <TextInput label={protocolo === "oracle" ? "Serviço" : "Banco"} placeholder={protocolo === "oracle" ? "FREEPDB1" : "vendas"} value={nomeDoBanco}
                onChange={(e) => setNomeDoBanco(e.currentTarget.value)} required={protocolo === "oracle"} />
            )}
            {comBastion && web && (
              <Group grow align="flex-start">
                <TextInput label="Endereço da aplicação" placeholder="https://painel.interno:8443" value={url} onChange={(e) => setUrl(e.currentTarget.value)} required />
                <TextInput label="Usuário" placeholder="operador" value={usuario} onChange={(e) => setUsuario(e.currentTarget.value)} required />
              </Group>
            )}
            {comBastion && !web && (
              <Group grow align="flex-start">
                <TextInput label={diretorio ? "Controlador de domínio" : nuvem ? "Endereço da API" : "Endereço"} description={nuvem ? "amazonaws.com para a AWS" : undefined}
                  placeholder={diretorio ? "dc01.empresa.local" : tipo === "cluster" ? "api.cluster.interno" : "10.0.0.12"} value={host} onChange={(e) => setHost(e.currentTarget.value)} required />
                <NumberInput label="Porta" min={1} max={65535} value={porta} onChange={setPorta} />
                <TextInput label={tipo === "cluster" ? "Conta de serviço" : diretorio ? "Conta" : nuvem ? "Usuário do IAM" : "Usuário"} placeholder={{ banco: "dba", cluster: "den-admin", diretorio: "svc-backup", nuvem: "den-integracao" }[tipo] ?? "admin"}
                  value={usuario} onChange={(e) => setUsuario(e.currentTarget.value)} required />
              </Group>
            )}
            {nuvem && (
              <Group grow align="flex-start">
                <TextInput label="Conta da AWS" placeholder="123456789012" value={conta} onChange={(e) => setConta(e.currentTarget.value)} required />
                <TextInput label="Papel emprestado (opcional)" placeholder="arn:aws:iam::123456789012:role/admin" value={papel} onChange={(e) => setPapel(e.currentTarget.value)}
                  description="Confia no usuário do Den (sts:AssumeRole e sts:SetSourceIdentity)" />
              </Group>
            )}
            {bastion && protocolo === "ssh" && (
              <Stack gap={4}>
                <Text size="sm" fw={500}>Como o bastion entra</Text>
                <SegmentedControl value={autenticacao} onChange={setAutenticacao}
                  data={[{ value: "chave", label: "Chave do bastion" }, { value: "senha", label: "Senha no cofre" }, { value: "chave_ssh", label: "Chave da conta no cofre" }]} />
                <Text size="xs" c="dimmed">{{
                  chave: "O servidor aceita a chave pública do bastion. Nenhuma senha circula.",
                  senha: "A senha fica no cofre e o bastion a busca na hora de entrar. Ninguém a vê de volta, e o Den a troca sozinho.",
                  chave_ssh: "A chave privada da conta fica no cofre e o bastion entra com ela. O Den troca a chave no authorized_keys da conta (põe a nova, confere, tira a antiga) por prazo e depois de cada uso.",
                }[autenticacao]}</Text>
              </Stack>
            )}
            {bastion && !diretorio && protocolo !== "ssh" && <Text size="xs" c="dimmed">{credencial[protocolo] ?? credencial.postgres}</Text>}
            {bastion && protocolo === "rdp" && (
              <NumberInput label="Porta do WinRM (HTTPS)" placeholder="5986" min={1} max={65535} value={winrm} onChange={setWinrm}
                description="Vazio: a senha fica no cofre e a troca é manual. Com a porta, o Den troca a senha e lista as contas da máquina." />
            )}
            {comBastion && !pelaChave && rotaciona && (
              <NumberInput label={nuvem ? "Trocar a chave a cada (dias)" : "Trocar a senha a cada (dias)"} description="Além disso, ela é trocada depois de cada uso." min={1} max={365}
                value={diasDeRotacao} onChange={setDiasDeRotacao} />
            )}
            {comBastion && protocolo !== "ssh" && protocolo !== "ios" && (
              <Switch label="Conferir o certificado do destino" checked={conferir} onChange={(e) => setConferir(e.currentTarget.checked)}
                description={conferir ? "O bastion só fala com o destino se o certificado dele for de uma autoridade conhecida." : "Desligado: a conexão é cifrada, mas sem saber se é mesmo o destino. Use só com certificado próprio."} />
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
  const rotaciona = recurso.rotaciona;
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
        {gerir && <Button size="xs" variant="subtle" onClick={aoGravar}>{recurso.alvo_credencial === "chave_ssh" ? "Gravar chave" : "Gravar senha"}</Button>}
      </Group>
    );
  }
  return (
    <Stack gap={4} mb="xs">
      <Group gap="xs">
        <Text size="xs" c="dimmed">
          {recurso.alvo_protocolo === "kubernetes" ? "Token" : recurso.alvo_protocolo === "aws" ? "Chave" : recurso.alvo_credencial === "chave_ssh" ? "Chave SSH" : "Senha"} no cofre, {recurso.credencial_trocada_em ? "trocada" : "gravada"} em <Data valor={ultima} />.{" "}
          {!rotaciona ? "Troca manual: troque no destino e grave a nova aqui."
            : <>{recurso.rotacao_dias ? `Troca a cada ${recurso.rotacao_dias} dias` : "Sem troca por prazo"}{recurso.rotacionar_apos_uso ? " e depois de cada uso." : "."}</>}
        </Text>
        {recurso.impressao_da_chave && <Text size="xs" c="dimmed" className="mono">{recurso.impressao_da_chave}</Text>}
        {recurso.ultima_troca === "falhou" && <Text size="xs" c="red.4">◆ A última troca falhou: {recurso.erro_da_ultima_troca}</Text>}
        {recurso.ultima_troca === "pendente" && <Text size="xs" c="yellow.4">● Troca na fila</Text>}
      </Group>
      <Group gap={4}>
        {gerir && rotaciona && <Button size="compact-xs" variant="subtle" onClick={trocarAgora}>Trocar agora</Button>}
        {gerir && rotaciona && <Button size="compact-xs" variant="subtle" color="gray" onClick={() => setRegra(true)}>Regra de troca</Button>}
        <Button size="compact-xs" variant="subtle" color="gray" onClick={() => setHistorico(true)}>Histórico</Button>
        {gerir && <Button size="compact-xs" variant="subtle" color="gray" onClick={aoGravar}>{recurso.alvo_credencial === "chave_ssh" ? "Gravar outra chave" : "Gravar outra senha"}</Button>}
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
  const [chave, setChave] = useState("");
  const [erro, setErro] = useState<string | null>(null);
  const aws = recurso?.alvo_protocolo === "aws";
  const chaveSsh = recurso?.alvo_credencial === "chave_ssh";
  const fechar = () => { setSenha(""); setChave(""); setErro(null); aoFechar(); };
  const gravar = async () => {
    setErro(null);
    const r = await pedir(`/api/recursos/${recurso!.id}/credencial`, { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(aws ? { senha, chave_de_acesso: chave.trim() } : { senha }) });
    setSenha("");
    setChave("");
    if (!r.ok) {
      setErro(await detalhe(r));
      return;
    }
    aoGravar();
  };
  return (
    <Modal opened={!!recurso} onClose={fechar} title={`Senha de ${recurso?.alvo_usuario ?? ""} em ${recurso?.nome ?? ""}`}>
      <Stack>
        <Text size="sm">{aws ? "A chave vai para o cofre. Quem tiver o acesso aprovado recebe só credenciais temporárias do papel."
          : "A senha vai para o cofre. Quem tiver o acesso aprovado entra pelo bastion sem conhecê-la."}</Text>
        {aws && <TextInput label="Chave de acesso" placeholder="AKIA..." value={chave} onChange={(e) => setChave(e.currentTarget.value)} autoComplete="off" required />}
        {chaveSsh
          ? <Textarea label="Chave privada da conta" description="OpenSSH ou PEM, sem frase: o cofre já a protege" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
              autosize minRows={6} maxRows={12} value={senha} onChange={(e) => setSenha(e.currentTarget.value)} autoComplete="off" spellCheck={false}
              styles={{ input: { fontFamily: "monospace", fontSize: 12 } }} required />
          : <PasswordInput label={{ banco: "Senha do banco", cluster: "Token da conta de serviço", nuvem: "Chave secreta", aplicacao: "Senha da aplicação", rede: "Senha do equipamento" }[recurso?.tipo ?? ""] ?? "Senha do servidor"} value={senha} onChange={(e) => setSenha(e.currentTarget.value)} autoComplete="new-password" required />}
        {erro && <Alert color="red" variant="light" p="xs"><Text size="sm">{erro}</Text></Alert>}
        <Group justify="flex-end">
          <Button variant="subtle" color="gray" onClick={fechar}>Cancelar</Button>
          <Button variant="filled" disabled={!senha || (aws && !chave)} onClick={gravar}>Gravar no cofre</Button>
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
            <Painel key={r.id} titulo={r.nome} acao={<Group gap="xs"><Badge variant="light" color="gray" tt="none">{TIPOS_DE_RECURSO[r.tipo]}</Badge>{r.alvo_host && <Badge variant="outline" color="pink" tt="none">{r.alvo_protocolo === "ad" ? "Active Directory" : ["sqlserver", "oracle"].includes(r.alvo_protocolo ?? "") ? `fora do bastion · ${PROTOCOLOS[r.alvo_protocolo!]}` : `bastion · ${PROTOCOLOS[r.alvo_protocolo ?? "ssh"]}`}</Badge>}{gerir && <Button size="xs" onClick={() => setNoRecurso(r)}>Novo direito</Button>}</Group>}>
              {r.alvo_autenticacao === "senha" && <SenhaDoServidor recurso={r} gerir={gerir} aoGravar={() => setNoCofre(r)} aoMudar={recarregar} />}
              {r.alvo_protocolo === "ad" && (
                <Text size="xs" c="dimmed" mb="sm">
                  Conta <span className="mono">{r.alvo_usuario}</span> no domínio de <span className="mono">{r.alvo_host}</span>. Com o acesso liberado, a senha sai em Retirada de senha, com controle duplo, e o Den a troca quando ela volta.
                </Text>
              )}
              {r.alvo_host && r.alvo_protocolo !== "ad" && (
                <Text size="xs" c="dimmed" mb="sm">
                  Com o acesso liberado, entre com <Code className="mono">{comandoDeEntrada(r.alvo_protocolo, eu.email, r.id, r.alvo_banco)}</Code>
                  {["mysql", "rdp", "kubernetes"].includes(r.alvo_protocolo ?? "") && " (o que você precisa para entrar sai em Meus servidores)"}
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
