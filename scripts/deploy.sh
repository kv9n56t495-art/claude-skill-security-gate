#!/bin/zsh
# Deploy / update the Skill Security Gate from this source tree.
#
# HUMAN-ONLY: run this yourself in a terminal (Terminal.app / iTerm), not through Claude.
# Claude is deliberately blocked from changing ~/.skillgate and ~/.claude/settings.json.
#
#   1. runs the test-suite against the source tree
#   2. installs the package (non-editable) into ~/.skillgate/venv
#   3. links ~/.local/bin/skillgate
#   4. re-runs `skillgate integrate` (backs up settings.json + CLAUDE.md first,
#      installs the read-only hook copy, merges hooks + permission rules)
set -euo pipefail
cd "${0:A:h}/.."
SGH="$HOME/.skillgate"
UV="$HOME/.local/bin/uv"
export UV_PYTHON_INSTALL_DIR="$SGH/python"

[[ "$(uname -s)" == "Darwin" ]] || { echo "macOS only."; exit 1; }
[[ -x "$UV" ]] || { echo "uv not found. Run ./scripts/install_tools.sh first."; exit 1; }
[[ -t 0 ]] || { echo "Run this in an interactive terminal."; exit 1; }

if [[ ! -x .venv/bin/python ]]; then "$UV" venv -q --python 3.12 .venv; fi
VIRTUAL_ENV=.venv "$UV" pip install -q -e ".[test]"
.venv/bin/python -m pytest -q

if [[ ! -x "$SGH/venv/bin/python" ]]; then "$UV" venv -q --python 3.12 "$SGH/venv"; fi
VIRTUAL_ENV="$SGH/venv" "$UV" pip uninstall -q claude-skill-security-gate 2>/dev/null || true
VIRTUAL_ENV="$SGH/venv" "$UV" pip install -q --no-cache .
mkdir -p "$HOME/.local/bin"
ln -sf "$SGH/venv/bin/skillgate" "$HOME/.local/bin/skillgate"

"$SGH/venv/bin/skillgate" integrate
"$SGH/venv/bin/skillgate" status || true

case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *)
  echo; echo "NOTE: ~/.local/bin is not on your PATH. Add this line to ~/.zshrc:"
  echo '    export PATH="$HOME/.local/bin:$PATH"';;
esac
