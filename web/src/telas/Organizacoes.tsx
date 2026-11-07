import { Alert, Button, Group, Modal, Stack, Text, TextInput } from "@mantine/core";
import { useState } from "react";

import { detalhe, enviar, useDados } from "../api";
import { Cabecalho, Carregando, Data, Estado, Painel, SegredoUmaVez, Tabela } from "../componentes";

interface Organizacao { id: string; apelido: string; nome: string; celula: string; estado: string; criada_em: string }

function NovaOrganizacao({ aberta, aoFechar, aoCriar }: { aberta: boolean; aoFechar: () => void; aoCriar: (senha: string | null) => void }) {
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
    aoCriar(criada.senha_temporaria ?? null);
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
            { titulo: "Criada", celula: (o) => <Data valor={o.criada_em} /> },
          ]} />
        )}
      </Painel>
      <NovaOrganizacao aberta={criando} aoFechar={() => setCriando(false)} aoCriar={(s) => { setCriando(false); setSenha(s); recarregar(); }} />
      <SegredoUmaVez titulo="Organização criada" segredo={senha} aoFechar={() => setSenha(null)}
        explicacao="Esta é a senha temporária da pessoa administradora. Entregue por um canal seguro: ela não aparece de novo." />
    </>
  );
}
