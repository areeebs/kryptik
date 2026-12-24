#!/bin/sh
# Builds the store upload package: only the files the extension needs (no tests, notes or scripts).
# Usage: sh extension/package.sh   ->  extension/dist/kryptik-quick-check-<version>.zip
set -e
cd "$(dirname "$0")"
# lib/payload.js is a copy of the site file docs/js/payload.js (one source of truth). Refresh it when the site file is present.
if [ -f ../docs/js/payload.js ]; then cp ../docs/js/payload.js lib/payload.js; fi
V=$(sed -n 's/.*"version": "\([^"]*\)".*/\1/p' manifest.json | head -1)
mkdir -p dist
OUT="dist/kryptik-quick-check-$V.zip"
rm -f "$OUT"
zip -q -r "$OUT" manifest.json background.js config.js popup.html popup.css popup.js lib icons -x "*.DS_Store"
echo "Built $OUT"
unzip -l "$OUT" | tail -n +4 | head -30
