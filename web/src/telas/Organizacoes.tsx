import { Alert, Badge, Button, Group, Modal, Stack, TagsInput, Text, TextInput } from "@mantine/core";
import { useState } from "react";

import { detalhe, enviar, pedir, useDados } from "../api";
import { AcoesDaLinha, Cabecalho, Carregando, Data, Estado, Painel, SegredoUmaVez, Tabela } from "../componentes";

interface Organizacao { id: string; apelido: string; nome: string; celula: string; estado: string; criada_em: string; redes: string[] }

/** A chave SSH do bastion é uma só na célula: cada organização só entra por ela nas redes que a plataforma libera. */
function RedesDoBastion({ org, aoFechar }: { org: Organizacao | null; aoFechar: (mudou: boolean) => void }) {
  const [redes, setRedes] = useState<string[]>([]);
  const [erro, setErro] = useState<string | null>(null);
  const [aberta, setAberta] = useState<string | null>(null);
  if (org && aberta !== org.id) {
    setAberta(org.id);
    setRedes(org.redes);
    setErro(null);
  }
  const gravar = async () => {
    const r = await pedir(`/api/organizacoes/${org!.id}/redes`, { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ redes }) });
    if (!r.ok) return setErro(await detalhe(r));
    setAberta(null);
    aoFechar(true);
  };
  return (
    <Modal opened={!!org} onClose={() => { setAberta(null); aoFechar(false); }} title={`Redes do bastion: ${org?.nome ?? ""}`}>
      <Stack>
        <Text size="sm">O bastion entra nos servidores SSH com uma chave só, a mesma para todas as organizações. Libere aqui as redes dos servidores desta organização: fora delas, ela só cadastra servidor com a senha no cofre.</Text>
        <TagsInput label="Redes" placeholder="10.20.0.0/16 ou 192.168.1.15" className="mono" value={redes} onChange={setRedes} />
        {erro && <Alert color="red" variant="light" p="xs"><Text size="sm">{erro}</Text></Alert>}
        <Group justify="flex-end">
          <Button variant="subtle" color="gray" onClick={() => { setAberta(null); aoFechar(false); }}>Cancelar</Button>
          <Button variant="filled" onClick={gravar}>Gravar</Button>
        </Group>
      </Stack>
    </Modal>
  );
}

function NovaOrganizacao({ aberta, aoFechar, aoCriar }: { aberta: boolean; aoFechar: () => void; aoCriar: (senha: string | null, vinculo: string | null) => void }) {
  const [nome, setNome] = useState("");
  const [apelido, setApelido] = useState("");
  const [pessoa, setPessoa] = useState("");
  const [email, setEmail] = useState("");
  const [erro, setErro] = useState<string | null>(null);
  const criar = async () => {
    setErro(null);
    const r = await enviar("/api/organizacoes", { nome, apelido, administrador_nome: pessoa, administrador_email: email });
    if (!r.ok) {
      setErro(await detalhe(r));
      return;
    }
    const criada = await r.json();
    setNome(""); setApelido(""); setPessoa(""); setEmail("");
    aoCriar(criada.senha_temporaria ?? null, criada.codigo_de_vinculo ?? null);
  };
  return (
    <Modal opened={aberta} onClose={aoFechar} title="Nova organização">
      <Stack>
        <TextInput label="Nome" value={nome} onChange={(e) => setNome(e.currentTarget.value)} required />
        <TextInput label="Apelido" description="Letras minúsculas, números e hífen. Vai no endereço de entrada." value={apelido} onChange={(e) => setApelido(e.currentTarget.value.toLowerCase())} required />
        <TextInput label="Pessoa administradora" value={pessoa} onChange={(e) => setPessoa(e.currentTarget.value)} required />
        <TextInput label="E-mail dela" description="O mesmo da conta no provedor de identidade" value={email} onChange={(e) => setEmail(e.currentTarget.value)} required />
        {erro && <Alert color="red" variant="light" p="xs"><Text size="sm">{erro}</Text></Alert>}
        <Group justify="flex-end">
          <Button variant="subtle" color="gray" onClick={aoFechar}>Cancelar</Button>
          <Button variant="filled" onClick={criar}>Criar</Button>
        </Group>
      </Stack>
    </Modal>
  );
}

export function Organizacoes() {
  const [criando, setCriando] = useState(false);
  const [senha, setSenha] = useState<string | null>(null);
  const [vinculo, setVinculo] = useState<string | null>(null);
  const [redes, setRedes] = useState<Organizacao | null>(null);
  const { dados, erro, recarregar } = useDados<Organizacao[]>("/api/organizacoes");
  return (
    <>
      <Cabecalho titulo="Organizações" ajuda="Cada organização fica isolada no banco e mora numa célula. Só quem administra a instalação vê esta tela.">
        <Button variant="filled" onClick={() => setCriando(true)}>Nova organização</Button>
      </Cabecalho>
      <Painel>
        {!dados ? <Carregando erro={erro} /> : (
          <Tabela linhas={dados} chave={(o) => o.id} vazio="Nenhuma organização." colunas={[
            { titulo: "Nome", celula: (o) => <Text size="sm">{o.nome}</Text> },
            { titulo: "Apelido", celula: (o) => <Text size="sm" className="mono">{o.apelido}</Text> },
            { titulo: "Célula", celula: (o) => <Text size="sm" className="mono">{o.celula}</Text> },
            { titulo: "Estado", celula: (o) => <Estado tipo={o.estado}>{o.estado === "ativa" ? "Ativa" : "Suspensa"}</Estado> },
            { titulo: "Redes do bastion", celula: (o) => o.redes.length ? <Group gap={4}>{o.redes.map((r) => <Badge key={r} size="sm" variant="light" color="gray" tt="none" className="mono">{r}</Badge>)}</Group>
              : <Text size="xs" c="dimmed">nenhuma: só servidor com senha no cofre</Text> },
            { titulo: "Criada", celula: (o) => <Data valor={o.criada_em} /> },
            { titulo: "", celula: (o) => <AcoesDaLinha rotulo="Ações da organização" itens={[{ texto: "Redes do bastion", aoClicar: () => setRedes(o) }]} /> },
          ]} />
        )}
      </Painel>
      <NovaOrganizacao aberta={criando} aoFechar={() => setCriando(false)} aoCriar={(s, v) => { setCriando(false); setSenha(s); setVinculo(v); recarregar(); }} />
      <RedesDoBastion org={redes} aoFechar={(mudou) => { setRedes(null); if (mudou) recarregar(); }} />
      <SegredoUmaVez titulo="Código de vínculo" segredo={vinculo} aoFechar={() => setVinculo(null)}
        explicacao="A pessoa administradora já tinha conta no provedor. Entregue o código a ela por um canal seguro: ela entra com a conta dela e digita o código para ligar a conta à nova organização. Vale por 7 dias e cinco tentativas." />
      <SegredoUmaVez titulo="Organização criada" segredo={senha} aoFechar={() => setSenha(null)}
        explicacao="Esta é a senha temporária da pessoa administradora. Entregue por um canal seguro: ela não aparece de novo." />
    </>
  );
}
