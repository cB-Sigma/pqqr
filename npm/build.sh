#!/bin/sh
# Builds the npm package in place: pqqr compiled to WebAssembly, Go's
# wasm_exec.js, and the license files.
set -eu
cd "$(dirname "$0")"
GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o pqqr.wasm ../web/wasm
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" .
cp ../LICENSE .
cat > NOTICE <<NOTICE
pqqr, Apache-2.0, https://github.com/cB-Sigma/pqqr

pqqr.wasm is pqqr compiled with Go $(go env GOVERSION). It contains the Go
standard library and golang.org/x/mod (BSD-3-Clause, Copyright The Go
Authors) and rsc.io/qr (BSD-3-Clause, Copyright Russ Cox). wasm_exec.js is
from the Go distribution (BSD-3-Clause, Copyright The Go Authors).
NOTICE
echo "built the npm package: $(du -h pqqr.wasm | cut -f1) of WebAssembly"
