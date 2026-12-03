import { Alert, Badge, Button, Group, Modal, NumberInput, PasswordInput, SegmentedControl, Select, Stack, Switch, Text, TextInput } from "@mantine/core";
import { useState } from "react";

import { detalhe, enviar, pedir, useDados } from "../api";
import { Cabecalho, Carregando, Data, Painel, SegredoUmaVez, Tabela } from "../componentes";
import { numero } from "../formato";

interface Integracao {
  id: string; tipo: string; nome: string; config: Record<string, string | number | boolean>; ativa: boolean; posicao: number; atraso: number;
  falhas: number; ultimo_erro: string | null; ultimo_envio_em: string | null;
}

const TIPOS: Record<string, string> = { siem_syslog: "SIEM por syslog", siem_http: "SIEM por HTTP", webhook: "Webhook", jira: "Jira", servicenow: "ServiceNow" };
const POLITICAS = [
  { value: "nunca", label: "Não exigir" }, { value: "privilegiado", label: "Exigir no privilegiado" }, { value: "sempre", label: "Exigir sempre" },
];

function destino(i: Integracao) {
  return i.tipo === "siem_syslog" ? `${i.config.host}:${i.config.porta}${i.config.tls ? " (TLS)" : ""}` : String(i.config.endereco ?? "");
}

export function Integracoes() {
  const { dados, erro, recarregar } = useDados<{ integracoes: Integracao[]; chamado_obrigatorio: string }>("/api/integracoes");
  const [criando, setCriando] = useState(false);
  const [tipo, setTipo] = useState("siem_http");
  const [campos, setCampos] = useState<Record<string, string>>({ formato: "json", tabela: "change_request" });
  const [tls, setTls] = useState(true);
  const [desdeOComeco, setDesdeOComeco] = useState(false);
  const [erroNoModal, setErroNoModal] = useState<string | null>(null);
  const [segredoDoWebhook, setSegredoDoWebhook] = useState<string | null>(null);
  const [aviso, setAviso] = useState<{ cor: string; texto: string } | null>(null);
  const [chamadoDeTeste, setChamadoDeTeste] = useState("");
  const campo = (nome: string) => ({ value: campos[nome] ?? "", onChange: (e: React.ChangeEvent<HTMLInputElement>) => setCampos({ ...campos, [nome]: e.currentTarget.value }) });

  const criar = async () => {
    setErroNoModal(null);
    const config = tipo === "siem_syslog" ? { host: campos.host, porta: campos.porta, tls }
      : { endereco: campos.endereco, usuario: campos.usuario, formato: campos.formato, tabela: campos.tabela };
    const r = await enviar("/api/integracoes", { tipo, nome: campos.nome, config, segredo: campos.segredo || null, desde_o_comeco: desdeOComeco });
    if (!r.ok) {
      setErroNoModal(await detalhe(r));
      return;
    }
    const criada = await r.json();
    setCriando(false);
    setCampos({ formato: "json", tabela: "change_request" });
    if (criada.segredo) setSegredoDoWebhook(criada.segredo);
    recarregar();
  };
  const ligar = async (i: Integracao, ativa: boolean) => {
    const r = await enviar(`/api/integracoes/${i.id}/ligar`, { ativa });
    if (!r.ok) setAviso({ cor: "red", texto: await detalhe(r) });
    recarregar();
  };
  const mudarPolitica = async (valor: string) => {
    const r = await pedir("/api/integracoes/politica", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ chamado_obrigatorio: valor }) });
    setAviso(r.ok ? { cor: "pink", texto: valor === "nunca" ? "O chamado deixa de ser exigido nos pedidos." : "A partir de agora o Den confere o chamado no ITSM antes de aceitar o pedido." }
      : { cor: "red", texto: await detalhe(r) });
    recarregar();
  };
  const testar = async () => {
    const r = await enviar("/api/integracoes/testar-chamado", { chamado: chamadoDeTeste });
    if (!r.ok) {
      setAviso({ cor: "red", texto: await detalhe(r) });
      return;
    }
    const c = await r.json();
    setAviso({ cor: c.existe && c.aberto ? "pink" : "orange", texto: !c.existe ? `${chamadoDeTeste} não existe no ITSM.`
      : `${chamadoDeTeste}: ${c.titulo ?? ""} (${c.situacao}). ${c.aberto ? "Aberto: serve para pedir acesso." : "Fechado: não serve para pedir acesso."}` });
  };

  if (!dados) return <><Cabecalho titulo="Integrações" ajuda="SIEM, webhook e ITSM." /><Carregando erro={erro} /></>;
  const temItsm = dados.integracoes.some((i) => ["jira", "servicenow"].includes(i.tipo) && i.ativa);
  return (
    <>
      <Cabecalho titulo="Integrações" ajuda="A trilha de auditoria vai para o SIEM da organização, na ordem e sem perder nada, com o resumo de cada evento para conferir a cadeia. O Jira ou o ServiceNow confere o chamado de cada pedido e recebe, no próprio chamado, o que aconteceu com aquele acesso.">
        <Button variant="filled" onClick={() => setCriando(true)}>Nova integração</Button>
      </Cabecalho>
      <Stack>
        {aviso && <Alert color={aviso.cor} variant="light" p="xs" withCloseButton onClose={() => setAviso(null)}><Text size="sm">{aviso.texto}</Text></Alert>}
        <Painel titulo="Integrações">
          <Tabela linhas={dados.integracoes} chave={(i) => i.id} vazio="Nenhuma integração ainda." colunas={[
            { titulo: "Integração", celula: (i) => <Stack gap={2}><Text size="sm">{i.nome}</Text><Text size="xs" c="dimmed">{TIPOS[i.tipo]}</Text></Stack> },
            { titulo: "Destino", celula: (i) => <Text size="xs" className="mono" style={{ wordBreak: "break-all" }}>{destino(i)}</Text> },
            { titulo: "Entrega", celula: (i) => (
              <Stack gap={2}>
                {!i.ativa ? <Text size="xs" c="dimmed">desligada: os eventos esperam até ligar de novo</Text>
                  : i.ultimo_erro ? <Text size="xs" c="red.4">◆ {i.ultimo_erro}</Text>
                  : <Text size="xs">{i.ultimo_envio_em ? <>em dia, última <Data valor={i.ultimo_envio_em} /></> : "esperando o primeiro evento"}</Text>}
                {/* Uns poucos eventos esperando são o normal entre uma volta e outra; fila de verdade é com falha ou acumulada. */}
                {i.ativa && (i.falhas > 0 || i.atraso >= 50) && (
                  <Badge size="sm" variant="light" color={i.falhas ? "red" : "yellow"} tt="none">{numero(i.atraso)} {i.atraso === 1 ? "evento" : "eventos"} na fila</Badge>
                )}
              </Stack>
            ) },
            { titulo: "Ligada", celula: (i) => <Switch checked={i.ativa} onChange={(e) => ligar(i, e.currentTarget.checked)} aria-label={`Ligar ${i.nome}`} /> },
          ]} />
        </Painel>
        <Painel titulo="Chamado nos pedidos">
          <Stack gap="sm">
            <Text size="sm">Com um Jira ou ServiceNow ligado, o Den confere o número do chamado de cada pedido: ele precisa existir e estar aberto. Sem resposta do ITSM, o pedido não passa.</Text>
            <SegmentedControl value={dados.chamado_obrigatorio} onChange={mudarPolitica} data={POLITICAS} disabled={!temItsm && dados.chamado_obrigatorio === "nunca"} />
            {temItsm && (
              <Group align="flex-end">
                <TextInput label="Testar um chamado" placeholder="CHG0012345 ou OPS-123" value={chamadoDeTeste} onChange={(e) => setChamadoDeTeste(e.currentTarget.value)} />
                <Button variant="light" disabled={!chamadoDeTeste.trim()} onClick={testar}>Conferir</Button>
              </Group>
            )}
          </Stack>
        </Painel>
      </Stack>

      <Modal opened={criando} onClose={() => setCriando(false)} title="Nova integração" size="lg">
        <Stack>
          <Select label="Tipo" value={tipo} allowDeselect={false} onChange={(v) => setTipo(v!)} data={Object.entries(TIPOS).map(([value, label]) => ({ value, label }))} />
          <TextInput label="Nome" placeholder={{ siem_syslog: "QRadar", siem_http: "Splunk", webhook: "Alertas no Teams", jira: "Jira da TI", servicenow: "ServiceNow" }[tipo]} {...campo("nome")} />
          {tipo === "siem_syslog" ? (
            <Group grow align="flex-start">
              <TextInput label="Endereço" placeholder="siem.interno" {...campo("host")} />
              <NumberInput label="Porta" min={1} max={65535} value={campos.porta ?? 6514} onChange={(v) => setCampos({ ...campos, porta: String(v) })} />
              <Switch label="TLS" checked={tls} onChange={(e) => setTls(e.currentTarget.checked)} mt={28} />
            </Group>
          ) : (
            <TextInput label="Endereço" placeholder={{ siem_http: "https://splunk:8088/services/collector/event", webhook: "https://exemplo.com/den", jira: "https://empresa.atlassian.net", servicenow: "https://empresa.service-now.com" }[tipo]} {...campo("endereco")} />
          )}
          {tipo === "siem_http" && <SegmentedControl value={campos.formato} onChange={(v) => setCampos({ ...campos, formato: v })} data={[{ value: "json", label: "JSON" }, { value: "splunk_hec", label: "Splunk (HEC)" }]} />}
          {(tipo === "jira" || tipo === "servicenow") && <TextInput label={tipo === "jira" ? "E-mail da conta" : "Usuário de integração"} {...campo("usuario")} />}
          {tipo === "servicenow" && <SegmentedControl value={campos.tabela} onChange={(v) => setCampos({ ...campos, tabela: v })} data={[{ value: "change_request", label: "Mudanças" }, { value: "incident", label: "Incidentes" }]} />}
          {tipo !== "siem_syslog" && tipo !== "webhook" && (
            <PasswordInput label={tipo === "jira" ? "Token de API" : tipo === "servicenow" ? "Senha" : "Token"} description="Vai para o cofre e não volta para a tela" autoComplete="new-password" {...campo("segredo")} />
          )}
          {tipo === "webhook" && <Text size="xs" c="dimmed">O Den gera o segredo da assinatura e mostra uma vez: quem recebe confere o cabeçalho X-Den-Assinatura (HMAC-SHA256 do corpo).</Text>}
          {["siem_syslog", "siem_http", "webhook"].includes(tipo) && <Switch label="Mandar também a trilha desde o começo" checked={desdeOComeco} onChange={(e) => setDesdeOComeco(e.currentTarget.checked)} />}
          {erroNoModal && <Alert color="red" variant="light" p="xs"><Text size="sm">{erroNoModal}</Text></Alert>}
          <Group justify="flex-end">
            <Button variant="subtle" color="gray" onClick={() => setCriando(false)}>Cancelar</Button>
            <Button variant="filled" disabled={!campos.nome?.trim()} onClick={criar}>Criar</Button>
          </Group>
        </Stack>
      </Modal>
      <SegredoUmaVez titulo="Segredo do webhook" segredo={segredoDoWebhook} aoFechar={() => setSegredoDoWebhook(null)}
        explicacao="Guarde no sistema que recebe o webhook, para conferir a assinatura de cada entrega. Ele aparece uma vez só." />
    </>
  );
}
