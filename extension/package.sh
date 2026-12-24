#!/bin/sh
# Builds the store upload package: only the files the extension needs (no tests, notes or scripts).
# Usage: sh extension/package.sh   ->  extension/dist/kryptik-quick-check-<version>.zip
set -e
cd "$(dirname "$0")"
V=$(sed -n 's/.*"version": "\([^"]*\)".*/\1/p' manifest.json | head -1)
mkdir -p dist
OUT="dist/kryptik-quick-check-$V.zip"
rm -f "$OUT"
zip -q -r "$OUT" manifest.json background.js config.js popup.html popup.css popup.js lib icons -x "*.DS_Store"
echo "Built $OUT"
unzip -l "$OUT" | tail -n +4 | head -30
