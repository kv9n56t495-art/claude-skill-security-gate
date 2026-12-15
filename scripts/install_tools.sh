#!/bin/zsh
# Claude Skill Security Gate – install pinned, verified security tools WITHOUT admin rights.
#
# - uv and gitleaks: official GitHub release archives, SHA-256 verified against the
#   checksum files published with the release, installed to ~/.local/bin
# - Python 3.12 (python-build-standalone via uv) in ~/.skillgate/python
# - One isolated virtualenv per scanner in ~/.skillgate/tools/<name>
# Nothing is piped into a shell. Re-running is safe (idempotent).
set -euo pipefail

[[ "$(uname -s)" == "Darwin" ]] || { echo "macOS only."; exit 1; }

UV_VERSION=0.13.10
GITLEAKS_VERSION=8.30.1
CISCO_VERSION=2.3.2        # PyPI: cisco-ai-skill-scanner  (github.com/cisco-ai-defense/skill-scanner)
SKILLSPECTOR_VERSION=2.13.7 # PyPI: skillspector           (github.com/NVIDIA/skillspector)
SEMGREP_VERSION=1.187.0    # PyPI: semgrep                (github.com/semgrep/semgrep)

ARCH=$(uname -m)
[[ "$ARCH" == "arm64" ]] && UVA=aarch64-apple-darwin GLA=darwin_arm64 || { UVA=x86_64-apple-darwin; GLA=darwin_x64; }
SGH="$HOME/.skillgate"
BIN="$HOME/.local/bin"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$BIN" "$SGH/tools"
cd "$TMP"

if ! "$BIN/uv" --version 2>/dev/null | grep -q "$UV_VERSION"; then
  echo "==> uv $UV_VERSION"
  curl -fsSLO "https://github.com/astral-sh/uv/releases/download/$UV_VERSION/uv-$UVA.tar.gz"
  curl -fsSLO "https://github.com/astral-sh/uv/releases/download/$UV_VERSION/uv-$UVA.tar.gz.sha256"
  shasum -a 256 -c "uv-$UVA.tar.gz.sha256"
  tar -xzf "uv-$UVA.tar.gz"
  install -m 755 "uv-$UVA/uv" "uv-$UVA/uvx" "$BIN/"
fi

if ! "$BIN/gitleaks" version 2>/dev/null | grep -q "$GITLEAKS_VERSION"; then
  echo "==> gitleaks $GITLEAKS_VERSION"
  F="gitleaks_${GITLEAKS_VERSION}_${GLA}.tar.gz"
  curl -fsSLO "https://github.com/gitleaks/gitleaks/releases/download/v$GITLEAKS_VERSION/$F"
  curl -fsSLO "https://github.com/gitleaks/gitleaks/releases/download/v$GITLEAKS_VERSION/gitleaks_${GITLEAKS_VERSION}_checksums.txt"
  grep " $F\$" "gitleaks_${GITLEAKS_VERSION}_checksums.txt" | shasum -a 256 -c
  mkdir gl && tar -xzf "$F" -C gl && install -m 755 gl/gitleaks "$BIN/gitleaks"
fi

export UV_PYTHON_INSTALL_DIR="$SGH/python"
"$BIN/uv" python install 3.12

mkvenv() { # name, package spec
  if [[ ! -x "$SGH/tools/$1/bin/python" ]]; then "$BIN/uv" venv -q --python 3.12 "$SGH/tools/$1"; fi
  VIRTUAL_ENV="$SGH/tools/$1" "$BIN/uv" pip install -q "$2"
  echo "==> $2 installed in $SGH/tools/$1"
}
mkvenv cisco "cisco-ai-skill-scanner==$CISCO_VERSION"
mkvenv skillspector "skillspector==$SKILLSPECTOR_VERSION"
mkvenv semgrep "semgrep==$SEMGREP_VERSION"

echo
echo "Optional: ClamAV needs Homebrew (admin rights for /opt/homebrew). If you have Homebrew:"
echo "    brew install clamav && cp \$(brew --prefix)/etc/clamav/freshclam.conf.sample \$(brew --prefix)/etc/clamav/freshclam.conf"
echo "    sed -i '' 's/^Example/#Example/' \$(brew --prefix)/etc/clamav/freshclam.conf && freshclam"
echo "Done."
