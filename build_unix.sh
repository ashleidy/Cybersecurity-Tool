#!/usr/bin/env bash
# Genera el ejecutable en Linux o macOS:  chmod +x build_unix.sh && ./build_unix.sh
set -e
cd "$(dirname "$0")"
[ -d venv ] || python3 -m venv venv
source venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt pyinstaller
python build_exe.py "$@"
