import { Alert, Anchor, Button, Card, Center, Collapse, Image, Stack, Text, TextInput, Title } from "@mantine/core";
import { useState } from "react";

import { detalhe, enviar } from "./api";
import { consulta, trocar } from "./rota";

/** O provedor volta para a tela com o motivo da recusa no endereço: mostra uma vez e limpa. */
function motivoDaVolta() {
  const motivo = new URLSearchParams(consulta()).get("entrada");
  if (motivo) trocar(window.location.pathname);
  return motivo;
}

export function Moldura({ children }: { children: React.ReactNode }) {
  return (
    <Center h="100%" p="md" style={{ background: "radial-gradient(circle at 50% 0%, #2a0a1d 0%, var(--mantine-color-dark-8) 55%)" }}>
      <Card w={360} p="xl">
        <Stack gap="md">
          <Stack gap={6} align="center">
            <Image src="/estatico/pantera.webp" alt="" w={64} h={64} radius="md" />
            <Title order={1}>Panthera Den</Title>
          </Stack>
          {children}
          <div className="assinatura assinatura-centro">Powered by<b>Mariana BS</b></div>
        </Stack>
      </Card>
    </Center>
  );
}

/** A conta da pessoa já existia antes do cadastro nesta organização: ela liga a conta com o código que a
 * administração lhe entregou. Sem o código, ter a senha da conta não basta. */
function Vincular() {
  const [codigo, setCodigo] = useState("");
  const [erro, setErro] = useState<string | null>(null);
  const confirmar = async () => {
    setErro(null);
    const r = await enviar("/api/entrar/vincular", { codigo });
    if (r.ok) window.location.assign("/");
    else setErro(await detalhe(r));
  };
  return (
    <Moldura>
      <Text size="sm">A sua conta já existia antes de você entrar nesta organização. Para ligar a conta a ela, digite o código de vínculo que a administração da organização te passou.</Text>
      <TextInput label="Código de vínculo" placeholder="XXXX-XXXX-XXXX-XXXX" className="mono" value={codigo} autoFocus
        onChange={(e) => setCodigo(e.currentTarget.value.toUpperCase())} onKeyDown={(e) => { if (e.key === "Enter") confirmar(); }} />
      {erro && <Alert color="red" variant="light" p="xs"><Text size="sm">{erro}</Text></Alert>}
      <Button variant="filled" fullWidth disabled={codigo.replace(/[^A-Z0-9]/g, "").length < 16} onClick={confirmar}>Confirmar</Button>
    </Moldura>
  );
}

/** A senha, o autenticador e a passkey ficam no provedor de identidade: a console nunca vê nenhum deles. */
export function Entrada() {
  const [vincular] = useState(() => new URLSearchParams(consulta()).get("vincular") === "1");
  const [motivo] = useState(motivoDaVolta);
  const [outra, setOutra] = useState(false);
  const [apelido, setApelido] = useState("");
  if (vincular) return <Vincular />;
  const entrar = () => {
    const org = apelido.trim().toLowerCase();
    window.location.assign(org ? `/api/entrar?organizacao=${encodeURIComponent(org)}` : "/api/entrar");
  };
  return (
    <Moldura>
      {motivo && <Alert color="red" variant="light" p="xs"><Text size="sm">{motivo}</Text></Alert>}
      <Button variant="filled" fullWidth onClick={entrar}>Entrar</Button>
      <Anchor component="button" type="button" size="xs" c="dimmed" ta="center" onClick={() => setOutra((v) => !v)}>
        Entrar em uma organização específica
      </Anchor>
      <Collapse expanded={outra}>
        <TextInput label="Apelido da organização" placeholder="minha-empresa" value={apelido} onChange={(e) => setApelido(e.currentTarget.value)}
          onKeyDown={(e) => { if (e.key === "Enter") entrar(); }} />
      </Collapse>
    </Moldura>
  );
}
