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
export const TIPOS_DE_RECURSO: Record<string, string> = { aplicacao: "Aplicação", servidor: "Servidor", banco: "Banco de dados", nuvem: "Nuvem", rede: "Rede" };
