#!/bin/sh
# Builds the verifier page into DIR (default web/dist): the page, pqqr
# compiled to WebAssembly, Go's wasm_exec.js, and jsQR from npm (pinned by
# package-lock.json). Serve DIR as static files. To pre-trust issuers, put an
# issuers.json beside index.html:
#   [{"vkey": "tickets.example.com/2026+...", "url": "https://...", "witnesses": [], "quorum": 0}]
set -eu
cd "$(dirname "$0")"
out=${1:-dist}
mkdir -p "$out"
GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o "$out/pqqr.wasm" ./wasm
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" "$out/"
npm ci --silent --no-audit --no-fund
cp node_modules/jsqr/dist/jsQR.js "$out/"
cp index.html app.js style.css sw.js manifest.json "$out/"
echo "built the verifier page in $out"
