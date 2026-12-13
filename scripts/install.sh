#!/usr/bin/env bash
set -euo pipefail

TARGET="antigravity"
BOOTSTRAP=0
PROFILE="standard"
ONNX_FLAG=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target) TARGET="$2"; shift 2 ;;
    --bootstrap-models) BOOTSTRAP=1; shift ;;
    --multilingual) BOOTSTRAP=1; PROFILE="multilingual"; shift ;;
    --onnx) ONNX_FLAG="--onnx"; shift ;;
    *) echo "Unknown arg: $1"; exit 2 ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python3 -m pip install --quiet PyYAML || python -m pip install --quiet PyYAML

case "$TARGET" in
  antigravity)
    DEST="$HOME/.gemini/config/plugins/skillguard"
    mkdir -p "$(dirname "$DEST")"
    rm -rf "$DEST"
    cp -R "$REPO_ROOT" "$DEST"
    echo "[OK] Installed Antigravity plugin -> $DEST"
    ;;
  claude)
    echo "[INFO] Run: claude plugin install \"$REPO_ROOT\""
    ;;
  gemini)
    echo "[INFO] Run: gemini extensions install \"$REPO_ROOT\""
    ;;
  cursor)
    echo "[INFO] Add skillguard_engine (cwd=$REPO_ROOT, args=[\"-B\",\"-m\",\"skillguard.mcp_server\"]) to ~/.cursor/mcp.json"
    ;;
  *)
    echo "Unsupported target: $TARGET" >&2; exit 2 ;;
esac

if [[ "$BOOTSTRAP" -eq 1 ]]; then
  python3 "$REPO_ROOT/scripts/bootstrap_models.py" --profile "$PROFILE" $ONNX_FLAG
fi
