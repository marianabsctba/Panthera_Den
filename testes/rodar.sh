#!/usr/bin/env bash
# Roda os testes contra a instalação local, com os serviços ligados: o propagador e o expirador fazem parte do que se testa.
#
#   sudo bash testes/rodar.sh testes/fase0/testar_base.py [outros testes]
#
# Só para máquina de teste: cada rodada cria organizações e contas novas. Os testes têm ambiente Python próprio,
# para o cliente SSH e o resto do que só eles usam não entrarem no ambiente dos serviços.
set -uo pipefail

RAIZ="$(cd "$(dirname "$0")/.." && pwd)"
AMBIENTE="${DEN_AMBIENTE_DE_TESTES:-/opt/panthera-den/venv-testes}"
[ -x "$AMBIENTE/bin/python" ] || python3.12 -m venv "$AMBIENTE"
"$AMBIENTE/bin/python" -m pip install -q -r "$RAIZ/testes/requirements.txt"

falhas=0
for teste in "$@"; do
  echo "== $teste"
  "$AMBIENTE/bin/python" -u -W ignore "$teste" || falhas=$((falhas + 1))
done
exit "$falhas"
