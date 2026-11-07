import { createContext, useCallback, useContext, useEffect, useState } from "react";

export interface Eu {
  identidade_id: string;
  organizacao_id: string;
  organizacao: string;
  apelido: string;
  nome: string;
  email: string;
  perfil: string;
  plataforma: boolean;
  permissoes: string[];
}

export const ContextoEu = createContext<Eu | null>(null);
export const useEu = () => useContext(ContextoEu)!;

export function usePode() {
  const eu = useEu();
  // Esconder é só conforto: quem decide é a API, em cada rota.
  return (permissao: string) => eu.permissoes.includes(permissao);
}

export async function pedir(rota: string, opcoes?: RequestInit) {
  const r = await fetch(rota, { credentials: "same-origin", ...opcoes });
  if (r.status === 401) {
    window.dispatchEvent(new Event("den:sem-sessao"));
    throw new Error("sem sessão");
  }
  return r;
}

export async function ler<T>(rota: string): Promise<T> {
  const r = await pedir(rota);
  if (!r.ok) throw new Error(await detalhe(r));
  return r.json();
}

export async function enviar(rota: string, corpo?: unknown, cabecalhos?: Record<string, string>) {
  return pedir(rota, {
    method: "POST",
    headers: { ...(corpo === undefined ? {} : { "Content-Type": "application/json" }), ...cabecalhos },
    ...(corpo === undefined ? {} : { body: JSON.stringify(corpo) }),
  });
}

export async function detalhe(r: Response, padrao = "Não foi possível concluir. Tente de novo.") {
  const corpo = await r.json().catch(() => ({}));
  if (typeof corpo.detail === "string") return corpo.detail;
  // Erro de validação vem como lista: mostra o primeiro, que é o que a pessoa corrige primeiro.
  if (Array.isArray(corpo.detail) && corpo.detail[0]?.msg) return "Confira os campos do formulário.";
  return padrao;
}

export function useDados<T>(rota: string | null) {
  const [dados, setDados] = useState<T | null>(null);
  const [erro, setErro] = useState<string | null>(null);
  const [carregando, setCarregando] = useState(rota !== null);
  const [versao, setVersao] = useState(0);
  const recarregar = useCallback(() => setVersao((v) => v + 1), []);
  useEffect(() => {
    if (rota === null) return;
    let valendo = true;
    setCarregando(true);
    ler<T>(rota)
      .then((d) => { if (valendo) { setDados(d); setErro(null); } })
      .catch((e: Error) => { if (valendo) setErro(e.message); })
      .finally(() => { if (valendo) setCarregando(false); });
    return () => { valendo = false; };
  }, [rota, versao]);
  return { dados, erro, carregando, recarregar };
}
