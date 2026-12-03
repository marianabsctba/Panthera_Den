import { Alert, Badge, Button, Code, Group, Modal, NumberInput, PasswordInput, Select, Stack, Text, TextInput, Textarea } from "@mantine/core";
import { useState } from "react";

import { detalhe, enviar, pedir, useDados } from "../api";
import { AcoesDaLinha, Cabecalho, Carregando, Data, Estado, Painel, SegredoUmaVez, Tabela } from "../componentes";
import { ESTADOS, TIPOS, falta } from "../formato";

interface Credencial { id: string; nome: string; inicio: string; criada_em: string; expira_em: string | null; usada_em: string | null; criada_por: string }
interface Federacao { id: string; nome: string; emissor: string; publico: string; regras: Record<string, string>; criada_em: string; usada_em: string | null }
interface Maquina { id: string; tipo: string; nome: string; externo_id: string | null; estado: string; credenciais: Credencial[]; federacoes: Federacao[] }
interface Segredo { id: string; nome: string; credencial_gravada_em: string | null; direito_id: string | null; leitores: { nome: string; expira_em: string | null }[] }

const GITHUB = "https://token.actions.githubusercontent.com";

function exemplos(origem: string) {
  return {
    credencial: `curl -s -H "Authorization: Bearer $DEN_CREDENCIAL" ${origem}/api/v1/segredos/NOME`,
    github: `permissions:
  id-token: write
steps:
  - name: Segredos do Panthera Den
    run: |
      OIDC=$(curl -s -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=den" | jq -r .value)
      DEN=$(curl -s -X POST ${origem}/api/v1/maquinas/token -H 'Content-Type: application/json' -d "{\\"token\\": \\"$OIDC\\"}" | jq -r .token)
      VALOR=$(curl -s -H "Authorization: Bearer $DEN" ${origem}/api/v1/segredos/NOME | jq -r .valor)
      echo "::add-mask::$VALOR"
      echo "CHAVE=$VALOR" >> "$GITHUB_ENV"`,
  };
}

export function Aplicacoes() {
  const { dados, erro, recarregar } = useDados<{ maquinas: Maquina[]; segredos: Segredo[] }>("/api/maquinas");
  const [aviso, setAviso] = useState<{ cor: string; texto: string } | null>(null);
  const [novoSegredo, setNovoSegredo] = useState(false);
  const [nome, setNome] = useState("");
  const [valor, setValor] = useState("");
  const [gravando, setGravando] = useState<Segredo | null>(null);
  const [leitura, setLeitura] = useState<Segredo | null>(null);
  const [leitor, setLeitor] = useState<string | null>(null);
  const [horas, setHoras] = useState<number | string>("");
  const [credencialPara, setCredencialPara] = useState<Maquina | null>(null);
  const [dias, setDias] = useState<number | string>(90);
  const [mostrada, setMostrada] = useState<string | null>(null);
  const [federacaoPara, setFederacaoPara] = useState<Maquina | null>(null);
  const [emissor, setEmissor] = useState(GITHUB);
  const [publico, setPublico] = useState("den");
  const [regras, setRegras] = useState("repository=minha-org/meu-repo\nref=refs/heads/main");
  const [erroNoModal, setErroNoModal] = useState<string | null>(null);

  const fechar = () => {
    setNovoSegredo(false); setGravando(null); setLeitura(null); setCredencialPara(null); setFederacaoPara(null);
    setNome(""); setValor(""); setLeitor(null); setHoras(""); setErroNoModal(null);
  };
  const resposta = async (r: Response, sucesso?: string) => {
    if (!r.ok) {
      setErroNoModal(await detalhe(r));
      return null;
    }
    if (sucesso) setAviso({ cor: "pink", texto: sucesso });
    recarregar();
    return r.status === 204 ? {} : r.json();
  };
  const gravarValor = (id: string, v: string) => pedir(`/api/recursos/${id}/credencial`, { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ senha: v }) });

  const criarSegredo = async () => {
    const criado = await resposta(await enviar("/api/recursos", { tipo: "segredo", nome }));
    if (!criado) return;
    if (await resposta(await gravarValor(criado.id, valor), `Segredo ${nome} guardado no cofre. Agora dê leitura às máquinas que precisam dele.`)) fechar();
  };
  const trocarValor = async () => {
    if (await resposta(await gravarValor(gravando!.id, valor), `Valor novo de ${gravando!.nome} no cofre. As aplicações leem a versão nova na próxima leitura.`)) fechar();
  };
  const darLeitura = async () => {
    const maquina = dados!.maquinas.find((m) => m.id === leitor)!;
    if (await resposta(await enviar("/api/pedidos", { direito_id: leitura!.direito_id, identidade_id: leitor, motivo: `${maquina.nome} lê ${leitura!.nome}`,
      horas: Number(horas) || null }), `Pedido de leitura feito para ${maquina.nome}. Ele segue para aprovação, como qualquer acesso.`)) fechar();
  };
  const criarCredencial = async () => {
    const r = await resposta(await enviar(`/api/maquinas/${credencialPara!.id}/credenciais`, { nome: nome || "principal", dias: Number(dias) || null }));
    if (r) {
      fechar();
      setMostrada(r.credencial);
    }
  };
  const criarFederacao = async () => {
    const pares = Object.fromEntries(regras.split("\n").map((l) => l.split("=")).filter((p) => p.length >= 2 && p[0].trim())
      .map(([k, ...v]) => [k.trim(), v.join("=").trim()]));
    if (await resposta(await enviar(`/api/maquinas/${federacaoPara!.id}/federacoes`, { nome: nome || "CI", emissor, publico, regras: pares }),
      `Federação criada para ${federacaoPara!.nome}: o pipeline troca o token dele por um do Den, sem segredo guardado no CI.`)) fechar();
  };
  const revogar = async (rota: string, texto: string) => {
    const r = await enviar(rota);
    setAviso(r.ok ? { cor: "pink", texto } : { cor: "red", texto: await detalhe(r) });
    recarregar();
  };

  if (!dados) return <><Cabecalho titulo="Aplicações e CI/CD" ajuda="Segredos que as aplicações leem do cofre." /><Carregando erro={erro} /></>;
  const ex = exemplos(window.location.origin);
  return (
    <>
      <Cabecalho titulo="Aplicações e CI/CD" ajuda="Segredos que as aplicações e os pipelines leem do cofre, sem senha em arquivo nem em variável do CI. A máquina se apresenta com uma credencial própria ou pela federação do provedor de CI, e só lê o que tem acesso vigente para ler. Cada leitura fica na auditoria.">
        <Button variant="filled" onClick={() => setNovoSegredo(true)}>Novo segredo</Button>
      </Cabecalho>
      <Stack>
        {aviso && <Alert color={aviso.cor} variant="light" p="xs" withCloseButton onClose={() => setAviso(null)}><Text size="sm">{aviso.texto}</Text></Alert>}
        <Painel titulo="Segredos">
          <Tabela linhas={dados.segredos} chave={(s) => s.id} vazio="Nenhum segredo ainda." colunas={[
            { titulo: "Segredo", celula: (s) => <Text size="sm" className="mono">{s.nome}</Text> },
            { titulo: "Valor", celula: (s) => s.credencial_gravada_em ? <Text size="sm">no cofre desde <Data valor={s.credencial_gravada_em} /></Text> : <Text size="xs" c="orange.4">◆ ainda sem valor</Text> },
            { titulo: "Quem lê", celula: (s) => s.leitores.length
              ? <Group gap={4}>{s.leitores.map((l) => <Badge key={l.nome} size="sm" variant="light" color="gray" tt="none">{l.nome}{l.expira_em ? ` · ${falta(l.expira_em)}` : ""}</Badge>)}</Group>
              : <Text size="xs" c="dimmed">ninguém</Text> },
            { titulo: "", celula: (s) => <AcoesDaLinha rotulo="Ações do segredo" itens={[
              { texto: "Dar leitura a uma máquina", aoClicar: () => setLeitura(s) },
              { texto: "Gravar valor novo", aoClicar: () => setGravando(s) },
            ]} /> },
          ]} />
        </Painel>
        <Painel titulo="Máquinas e agentes">
          <Tabela linhas={dados.maquinas} chave={(m) => m.id} vazio="Nenhuma máquina ainda. Cadastre em Pessoas, máquinas e agentes." colunas={[
            { titulo: "Quem", celula: (m) => <Stack gap={2}><Text size="sm">{m.nome}</Text><Text size="xs" c="dimmed">{TIPOS[m.tipo]}</Text></Stack> },
            { titulo: "Estado", celula: (m) => <Estado tipo={m.estado}>{ESTADOS[m.estado] ?? m.estado}</Estado> },
            { titulo: "Credenciais", celula: (m) => m.credenciais.length ? (
              <Stack gap={4}>{m.credenciais.map((c) => (
                <Group key={c.id} gap={6} wrap="nowrap">
                  <Code className="mono">{c.inicio}…</Code>
                  <Text size="xs" c="dimmed">{c.nome} · {c.usada_em ? <>usada <Data valor={c.usada_em} /></> : "nunca usada"}{c.expira_em ? ` · vence em ${falta(c.expira_em)}` : ""}</Text>
                  <Button size="compact-xs" variant="subtle" color="red" onClick={() => revogar(`/api/credenciais-de-maquina/${c.id}/revogar`, `Credencial ${c.nome} revogada.`)}>Revogar</Button>
                </Group>))}
              </Stack>) : <Text size="xs" c="dimmed">nenhuma</Text> },
            { titulo: "Federação", celula: (m) => m.federacoes.length ? (
              <Stack gap={4}>{m.federacoes.map((f) => (
                <Group key={f.id} gap={6} wrap="nowrap">
                  <Text size="xs">{f.nome}</Text>
                  <Text size="xs" c="dimmed" className="mono">{Object.entries(f.regras).map(([k, v]) => `${k}=${v}`).join(", ")}</Text>
                  <Button size="compact-xs" variant="subtle" color="red" onClick={() => revogar(`/api/federacoes/${f.id}/revogar`, `Federação ${f.nome} revogada.`)}>Revogar</Button>
                </Group>))}
              </Stack>) : <Text size="xs" c="dimmed">nenhuma</Text> },
            { titulo: "", celula: (m) => <AcoesDaLinha rotulo="Ações da máquina" itens={[
              { texto: "Nova credencial", aoClicar: () => setCredencialPara(m) },
              { texto: "Nova federação (CI/CD)", aoClicar: () => setFederacaoPara(m) },
            ]} /> },
          ]} />
        </Painel>
        <Painel titulo="Como a aplicação lê">
          <Stack gap="xs">
            <Text size="sm">Com credencial de máquina:</Text>
            <Code block className="mono">{ex.credencial}</Code>
            <Text size="sm">No GitHub Actions, pela federação (o token do GitHub vira um token de 15 minutos do Den):</Text>
            <Code block className="mono">{ex.github}</Code>
          </Stack>
        </Painel>
      </Stack>

      <Modal opened={novoSegredo} onClose={fechar} title="Novo segredo">
        <Stack>
          <TextInput label="Nome" description="Como a aplicação pede: letras, números, ponto, traço" placeholder="pagamentos.chave-da-api" value={nome} onChange={(e) => setNome(e.currentTarget.value)} />
          <PasswordInput label="Valor" value={valor} onChange={(e) => setValor(e.currentTarget.value)} autoComplete="new-password" />
          <Text size="xs" c="dimmed">O valor vai direto para o cofre e não volta para a tela.</Text>
          {erroNoModal && <Alert color="red" variant="light" p="xs"><Text size="sm">{erroNoModal}</Text></Alert>}
          <Group justify="flex-end"><Button variant="subtle" color="gray" onClick={fechar}>Cancelar</Button><Button variant="filled" disabled={!nome.trim() || !valor} onClick={criarSegredo}>Guardar</Button></Group>
        </Stack>
      </Modal>
      <Modal opened={!!gravando} onClose={fechar} title={`Valor novo de ${gravando?.nome ?? ""}`}>
        <Stack>
          <PasswordInput label="Valor" value={valor} onChange={(e) => setValor(e.currentTarget.value)} autoComplete="new-password" />
          {erroNoModal && <Alert color="red" variant="light" p="xs"><Text size="sm">{erroNoModal}</Text></Alert>}
          <Group justify="flex-end"><Button variant="subtle" color="gray" onClick={fechar}>Cancelar</Button><Button variant="filled" disabled={!valor} onClick={trocarValor}>Gravar</Button></Group>
        </Stack>
      </Modal>
      <Modal opened={!!leitura} onClose={fechar} title={`Leitura de ${leitura?.nome ?? ""}`}>
        <Stack>
          <Select label="Máquina ou agente" value={leitor} onChange={setLeitor} data={dados.maquinas.filter((m) => m.estado === "ativa").map((m) => ({ value: m.id, label: m.nome }))} />
          <NumberInput label="Por quantas horas" description="Vazio para sem prazo (entra na revisão periódica)" min={1} max={9600} value={horas} onChange={setHoras} />
          <Text size="xs" c="dimmed">Vira um pedido de acesso para a máquina, que passa pela aprovação como qualquer outro.</Text>
          {erroNoModal && <Alert color="red" variant="light" p="xs"><Text size="sm">{erroNoModal}</Text></Alert>}
          <Group justify="flex-end"><Button variant="subtle" color="gray" onClick={fechar}>Cancelar</Button><Button variant="filled" disabled={!leitor} onClick={darLeitura}>Pedir leitura</Button></Group>
        </Stack>
      </Modal>
      <Modal opened={!!credencialPara} onClose={fechar} title={`Credencial para ${credencialPara?.nome ?? ""}`}>
        <Stack>
          <TextInput label="Nome" placeholder="produção" value={nome} onChange={(e) => setNome(e.currentTarget.value)} />
          <NumberInput label="Vale por (dias)" description="Vazio para sem prazo" min={1} max={400} value={dias} onChange={setDias} />
          {erroNoModal && <Alert color="red" variant="light" p="xs"><Text size="sm">{erroNoModal}</Text></Alert>}
          <Group justify="flex-end"><Button variant="subtle" color="gray" onClick={fechar}>Cancelar</Button><Button variant="filled" onClick={criarCredencial}>Criar</Button></Group>
        </Stack>
      </Modal>
      <Modal opened={!!federacaoPara} onClose={fechar} title={`Federação para ${federacaoPara?.nome ?? ""}`} size="lg">
        <Stack>
          <TextInput label="Nome" placeholder="deploy da main" value={nome} onChange={(e) => setNome(e.currentTarget.value)} />
          <TextInput label="Emissor (OIDC)" description="GitHub Actions, GitLab (https://gitlab.com) ou outro provedor" value={emissor} onChange={(e) => setEmissor(e.currentTarget.value)} />
          <TextInput label="Público (audience)" description="O que o pipeline pede ao provedor ao gerar o token" value={publico} onChange={(e) => setPublico(e.currentTarget.value)} />
          <Textarea label="Regras" description="Uma por linha, informação=valor. Aceita * (ref=refs/heads/*). Todas precisam bater." value={regras} onChange={(e) => setRegras(e.currentTarget.value)} autosize minRows={3} className="mono" />
          {erroNoModal && <Alert color="red" variant="light" p="xs"><Text size="sm">{erroNoModal}</Text></Alert>}
          <Group justify="flex-end"><Button variant="subtle" color="gray" onClick={fechar}>Cancelar</Button><Button variant="filled" onClick={criarFederacao}>Criar</Button></Group>
        </Stack>
      </Modal>
      <SegredoUmaVez titulo="Credencial de máquina" segredo={mostrada} aoFechar={() => setMostrada(null)}
        explicacao="Guarde no cofre da aplicação (variável de ambiente do serviço, por exemplo). Ela aparece uma vez só: o Den guarda apenas o resumo." />
    </>
  );
}
