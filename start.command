#!/bin/bash
cd "$(dirname "$0")" || exit 1
[ -x venv/bin/python ] || python3 -m venv venv || exit 1
venv/bin/python -m pip install -q -r requirements.txt || { echo "Install failed. Check your internet."; exit 1; }
exec venv/bin/python run.py
