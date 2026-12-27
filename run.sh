#!/bin/sh
set -eu
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ]; then
  python3 -m venv .venv
  .venv/bin/python -m pip install -r requirements.txt
fi
printf 'Open http://localhost:8766 (not 127.0.0.1). Ctrl+C to stop.\n'
exec .venv/bin/python -m auth_lab.app
