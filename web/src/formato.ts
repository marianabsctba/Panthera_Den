export const numero = (v: number | string | null | undefined) => (v === null || v === undefined ? "-" : Number(v).toLocaleString("pt-BR"));

export function quando(valor: string | null | undefined) {
  if (!valor) return "-";
  return new Date(valor).toLocaleString("pt-BR", { dateStyle: "short", timeStyle: "short" });
}

/** Quanto falta até um momento, do jeito que se fala. */
export function falta(valor: string | null | undefined) {
  if (!valor) return "sem prazo";
  const minutos = Math.round((new Date(valor).getTime() - Date.now()) / 60000);
  if (minutos <= 0) return "venceu";
  if (minutos < 60) return `${minutos} min`;
  const horas = Math.floor(minutos / 60);
  if (horas < 48) return `${horas} h`;
  return `${Math.round(horas / 24)} dias`;
}

export const TIPOS: Record<string, string> = { pessoa: "Pessoa", maquina: "Máquina", agente: "Agente de IA" };
export const PERFIS: Record<string, string> = { administrador: "Administração", aprovador: "Aprovação", auditor: "Auditoria", membro: "Membro" };
export const ESTADOS: Record<string, string> = { ativa: "Ativa", suspensa: "Suspensa", desligada: "Desligada" };
export const TIPOS_DE_RECURSO: Record<string, string> = { aplicacao: "Aplicação", servidor: "Servidor", banco: "Banco de dados", cluster: "Cluster Kubernetes", segredo: "Segredo de aplicação", diretorio: "Conta do Active Directory", nuvem: "Conta da AWS", rede: "Equipamento de rede" };

export const PROTOCOLOS: Record<string, string> = { ssh: "SSH", rdp: "Área de trabalho remota", postgres: "PostgreSQL", mysql: "MySQL", kubernetes: "Kubernetes", ad: "Active Directory", aws: "AWS", web: "Aplicação web", sqlserver: "SQL Server", oracle: "Oracle", ios: "Cisco IOS / IOS-XE" };
const PORTAS_DO_BASTION: Record<string, number> = { ssh: 2232, rdp: 13389, postgres: 55432, mysql: 33306, kubernetes: 6443 };

/** O comando para entrar pelo bastion. No SSH e no PostgreSQL a pessoa aprova a entrada na console; o MySQL e o RDP
 * entram por bilhete, e o kubectl pelo kubeconfig que a console entrega. */
export function comandoDeEntrada(protocolo: string | null, email: string, recursoId: string, banco?: string | null) {
  const host = window.location.hostname;
  const alvo = `${email}#den-${recursoId}`;
  if (protocolo === "postgres") return `psql "host=${host} port=${PORTAS_DO_BASTION.postgres} user=${alvo} dbname=${banco || "postgres"} sslmode=require"`;
  if (protocolo === "mysql") return `mysql -h ${host} -P ${PORTAS_DO_BASTION.mysql} --ssl-mode=REQUIRED -u <bilhete>${banco ? ` ${banco}` : ""}`;
  if (protocolo === "rdp") return `mstsc den-${recursoId.slice(0, 8)}.rdp   (arquivo com o bilhete, porta ${PORTAS_DO_BASTION.rdp})`;
  if (protocolo === "aws") return "aws sts get-caller-identity   (com as credenciais temporárias que o Den gera)";
  if (protocolo === "kubernetes") return `kubectl --kubeconfig den-${recursoId.slice(0, 8)}.yaml get pods`;
  if (protocolo === "web") return "Abrir em Meus servidores (a aplicação abre já com o login, pelo bastion)";
  if (protocolo === "sqlserver" || protocolo === "oracle") return "A senha sai em Retirada de senha, com controle duplo (fora do bastion)";
  return `ssh -p ${PORTAS_DO_BASTION.ssh} "${email}:den-${recursoId}"@${host}`;
}
