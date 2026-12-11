import { Alert, AppShell, Avatar, Box, Burger, Center, Group, Loader, Menu, ScrollArea, Text, UnstyledButton } from "@mantine/core";
import { useDisclosure } from "@mantine/hooks";
import {
  IconApi, IconAppWindow, IconBuildingSkyscraper, IconDeviceDesktopCog, IconDatabaseExport, IconChartHistogram, IconChecklist, IconChevronDown, IconDatabase, IconHierarchy2, IconKey, IconLockOpen, IconLogout, IconRadar2, IconAlertTriangle, IconPlugConnected, IconScale, IconServer2,
  IconCertificate, IconShieldLock, IconTerminal2, IconUsers,
} from "@tabler/icons-react";
import { Component, useEffect, useState, type ComponentType, type ReactNode } from "react";

import { ContextoEu, enviar, ler, type Eu } from "./api";
import { Entrada } from "./Entrada";
import { PERFIS } from "./formato";
import { caminho, ir as irPara } from "./rota";
import { Acessos } from "./telas/Acessos";
import { Analise } from "./telas/Analise";
import { Aplicacoes } from "./telas/Aplicacoes";
import { Auditoria } from "./telas/Auditoria";
import { Catalogo } from "./telas/Catalogo";
import { Conformidade } from "./telas/Conformidade";
import { Chaves } from "./telas/Chaves";
import { Descobertas } from "./telas/Descobertas";
import { Elevacao } from "./telas/Elevacao";
import { Identidades } from "./telas/Identidades";
import { Instalacao } from "./telas/Instalacao";
import { Integracoes } from "./telas/Integracoes";
import { Organizacoes } from "./telas/Organizacoes";
import { Panorama } from "./telas/Panorama";
import { Retiradas } from "./telas/Retiradas";
import { Papeis } from "./telas/Papeis";
import { Revisoes } from "./telas/Revisoes";
import { Segregacao } from "./telas/Segregacao";
import { Servidores } from "./telas/Servidores";
import { Sessoes } from "./telas/Sessoes";

interface Item { id: string; rotulo: string; icone: ComponentType<{ size?: number; stroke?: number }>; permissao?: string | string[]; soPlataforma?: boolean; tela: ComponentType }

const GRUPOS: { titulo: string; itens: Item[] }[] = [
  { titulo: "Visão", itens: [
    { id: "panorama", rotulo: "Panorama", icone: IconChartHistogram, permissao: "ver_catalogo", tela: Panorama },
  ] },
  { titulo: "Identidades", itens: [
    { id: "identidades", rotulo: "Pessoas, máquinas e agentes", icone: IconUsers, permissao: "ver_catalogo", tela: Identidades },
  ] },
  { titulo: "Acesso", itens: [
    { id: "servidores", rotulo: "Meus servidores", icone: IconServer2, permissao: "ver_catalogo", tela: Servidores },
    { id: "acessos", rotulo: "Pedidos e concessões", icone: IconKey, permissao: "ver_catalogo", tela: Acessos },
    { id: "retiradas", rotulo: "Retirada de senha", icone: IconLockOpen, permissao: "ver_catalogo", tela: Retiradas },
    { id: "catalogo", rotulo: "Recursos e direitos", icone: IconShieldLock, permissao: "ver_catalogo", tela: Catalogo },
    { id: "sessoes", rotulo: "Sessões nos servidores", icone: IconTerminal2, permissao: "ver_sessoes", tela: Sessoes },
    { id: "analise", rotulo: "Análise de sessão", icone: IconAlertTriangle, permissao: "ver_sessoes", tela: Analise },
    { id: "descobertas", rotulo: "Contas descobertas", icone: IconRadar2, permissao: "ver_auditoria", tela: Descobertas },
    { id: "elevacao", rotulo: "Privilégio nas máquinas", icone: IconDeviceDesktopCog, permissao: ["ver_sessoes", "decidir_pedidos"], tela: Elevacao },
  ] },
  { titulo: "Governança", itens: [
    { id: "revisoes", rotulo: "Revisões de acesso", icone: IconChecklist, permissao: "ver_catalogo", tela: Revisoes },
    { id: "papeis", rotulo: "Papéis", icone: IconHierarchy2, permissao: "ver_catalogo", tela: Papeis },
    { id: "segregacao", rotulo: "Segregação de funções", icone: IconScale, permissao: "ver_catalogo", tela: Segregacao },
    { id: "auditoria", rotulo: "Auditoria", icone: IconDatabase, permissao: "ver_auditoria", tela: Auditoria },
    { id: "conformidade", rotulo: "Conformidade", icone: IconCertificate, permissao: "ver_auditoria", tela: Conformidade },
  ] },
  { titulo: "Administrar", itens: [
    { id: "aplicacoes", rotulo: "Aplicações e CI/CD", icone: IconAppWindow, permissao: "gerir_chaves", tela: Aplicacoes },
    { id: "integracoes", rotulo: "Integrações", icone: IconPlugConnected, permissao: "gerir_chaves", tela: Integracoes },
    { id: "chaves", rotulo: "Chaves de API", icone: IconApi, permissao: "gerir_chaves", tela: Chaves },
    { id: "organizacoes", rotulo: "Organizações", icone: IconBuildingSkyscraper, soPlataforma: true, tela: Organizacoes },
    { id: "instalacao", rotulo: "Instalação", icone: IconDatabaseExport, soPlataforma: true, tela: Instalacao },
  ] },
];

const TELAS = GRUPOS.flatMap((g) => g.itens);

/** Um erro em uma tela não pode derrubar o menu nem as outras telas. */
class ProtecaoDaTela extends Component<{ children: ReactNode; chave: string }, { erro: boolean }> {
  state = { erro: false };

  static getDerivedStateFromError() {
    return { erro: true };
  }

  componentDidUpdate(anterior: { chave: string }) {
    if (anterior.chave !== this.props.chave && this.state.erro) this.setState({ erro: false });
  }

  render() {
    if (!this.state.erro) return this.props.children;
    return <Alert color="red" variant="light" title="Esta tela encontrou um erro">Recarregue a página. Se continuar, as outras telas seguem funcionando.</Alert>;
  }
}

const vistaDaUrl = () => caminho().split("/")[1] || "panorama";

export function Aplicacao() {
  const [eu, setEu] = useState<Eu | null>(null);
  const [fase, setFase] = useState<"carregando" | "entrada" | "dentro">("carregando");
  const [vista, setVista] = useState(vistaDaUrl);
  const [aberto, { toggle, close }] = useDisclosure();

  useEffect(() => {
    const semSessao = () => { setEu(null); setFase("entrada"); };
    const voltar = () => setVista(vistaDaUrl());
    window.addEventListener("den:sem-sessao", semSessao);
    window.addEventListener("popstate", voltar);
    ler<Eu>("/api/eu").then((d) => { setEu(d); setFase("dentro"); }).catch(() => {});
    return () => {
      window.removeEventListener("den:sem-sessao", semSessao);
      window.removeEventListener("popstate", voltar);
    };
  }, []);

  if (fase === "entrada") return <Entrada />;
  if (!eu) return <Center h="100%"><Loader color="gray" size="sm" /></Center>;

  const visivel = (i: Item) => (!i.permissao || [i.permissao].flat().some((p) => eu.permissoes.includes(p))) && (!i.soPlataforma || eu.plataforma);
  const atual = TELAS.find((i) => i.id === vista && visivel(i)) ?? TELAS.find(visivel);
  const Tela = atual?.tela;

  const ir = (i: Item) => {
    irPara(`/${i.id}`);
    setVista(i.id);
    close();
  };

  const sair = async () => {
    await enviar("/api/sair");
    setEu(null);
    setFase("entrada");
  };

  return (
    <ContextoEu.Provider value={eu}>
      <AppShell header={{ height: 48 }} navbar={{ width: 236, breakpoint: "sm", collapsed: { mobile: !aberto } }} padding="lg">
        <AppShell.Header className="barra-metal">
          <Group h="100%" px="md" justify="space-between" wrap="nowrap">
            <Group gap="sm" wrap="nowrap">
              <Burger opened={aberto} onClick={toggle} hiddenFrom="sm" size="sm" aria-label="Abrir o menu" />
              <Avatar src="/estatico/pantera.webp" size={24} radius="sm" alt="" />
              <Text fw={600} size="sm">Panthera Den</Text>
              <Text size="sm" visibleFrom="sm" style={{ opacity: 0.85 }}>{eu.organizacao}</Text>
            </Group>
            <Menu position="bottom-end" shadow="md">
              <Menu.Target>
                <UnstyledButton aria-label="Menu da conta">
                  <Group gap={6} wrap="nowrap">
                    <Avatar size={24} radius="xl" color="dark" variant="filled" name={eu.nome} />
                    <Text size="sm" visibleFrom="sm">{eu.nome}</Text>
                    <IconChevronDown size={14} />
                  </Group>
                </UnstyledButton>
              </Menu.Target>
              <Menu.Dropdown>
                <Menu.Label>{PERFIS[eu.perfil] ?? eu.perfil}{eu.plataforma ? ", plataforma" : ""}</Menu.Label>
                <Menu.Item fz="sm" leftSection={<IconLogout size={14} />} onClick={sair}>Sair</Menu.Item>
              </Menu.Dropdown>
            </Menu>
          </Group>
        </AppShell.Header>

        <AppShell.Navbar style={{ background: "var(--mantine-color-dark-7)", borderColor: "var(--den-borda)" }}>
          <ScrollArea style={{ flex: 1 }} px={8} pb={8} component="nav" aria-label="Seções">
            {GRUPOS.map((g) => {
              const itens = g.itens.filter(visivel);
              if (!itens.length) return null;
              return (
                <Box key={g.titulo}>
                  <div className="menu-grupo">{g.titulo}</div>
                  {itens.map((i) => {
                    const Icone = i.icone;
                    return (
                      <button key={i.id} type="button" className="menu-item" aria-current={atual?.id === i.id ? "page" : undefined} onClick={() => ir(i)}>
                        <Icone size={16} stroke={1.6} />
                        <span>{i.rotulo}</span>
                      </button>
                    );
                  })}
                </Box>
              );
            })}
          </ScrollArea>
          <div className="assinatura">Powered by<b>Mariana BS</b></div>
        </AppShell.Navbar>

        <AppShell.Main style={{ background: "var(--mantine-color-dark-8)" }}>
          <Box maw={1400} mx="auto">
            {Tela ? <ProtecaoDaTela chave={atual!.id}><Tela /></ProtecaoDaTela> : null}
          </Box>
        </AppShell.Main>
      </AppShell>
    </ContextoEu.Provider>
  );
}
