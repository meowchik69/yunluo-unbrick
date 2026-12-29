#!/usr/bin/env bash
# Set up Python venv + fetch external bkerler/mtkclient dependency.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
python3 -m venv "$ROOT/.venv"
# shellcheck disable=SC1091
source "$ROOT/.venv/bin/activate"
python3 -m pip install --upgrade pip
python3 -m pip install -r "$ROOT/requirements.txt"
if [ ! -d "$ROOT/third_party/mtkclient/mtkclient" ]; then
  mkdir -p "$ROOT/third_party"
  git clone --depth 1 https://github.com/bkerler/mtkclient.git "$ROOT/third_party/mtkclient"
  # Tested against upstream commit f591dcf (Nov 2026); main should also work.
fi
echo
echo "Setup complete."
echo "Activate with: source $ROOT/.venv/bin/activate"
echo "Then copy/point to your yunluo_global_images_OS1.0.9.0.ULYMIXM_14.0 firmware directory."
