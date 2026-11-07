export const caminho = () => window.location.pathname;

export const consulta = () => window.location.search.slice(1);

export function ir(destino: string) {
  window.history.pushState(null, "", destino);
}

export function trocar(destino: string) {
  window.history.replaceState(null, "", destino);
}
