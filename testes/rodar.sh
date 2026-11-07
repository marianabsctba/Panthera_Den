#!/usr/bin/env bash
# Roda os testes contra a instalação local, com os serviços ligados: o propagador e o expirador fazem parte do que se testa.
#
#   sudo bash testes/rodar.sh testes/fase0/testar_base.py [outros testes]
#
# Só para máquina de teste: cada rodada cria organizações e contas novas.
set -uo pipefail

PY="${DEN_PYTHON:-/opt/panthera-den/venv/bin/python}"
falhas=0
for teste in "$@"; do
  echo "== $teste"
  "$PY" -u -W ignore "$teste" || falhas=$((falhas + 1))
done
exit "$falhas"
