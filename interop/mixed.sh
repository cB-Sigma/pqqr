#!/bin/sh
# Go and Rust append to one log, with one key file: the Go command makes the
# log and issues, the Rust crate issues (rust/pqqr/examples/issue.rs), Go
# again; then the Go command verifies every code and audits the log.
#   interop/mixed.sh WORKDIR
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$1" && cd "$1"
go build -C "$root" -o "$PWD/pqqr" ./cmd/pqqr
(cd "$root/rust" && cargo build -q --release --example issue)
rs="$root/rust/target/release/examples/issue"
./pqqr init -origin mixed.example/log > init.txt
vkey=$(grep -o 'mixed.example/log+[^ ]*' init.txt | head -1)
./pqqr issue "go 1" "go 2" > codes.txt
"$rs" issuer.key log "rust 1" "rust 2" "rust 3" >> codes.txt
./pqqr issue "go 3" >> codes.txt
"$rs" issuer.key log $(seq -f "rust-batch-%g" 1 300) >> codes.txt
grep '^PQ1:' codes.txt | while IFS= read -r code; do
  ./pqqr verify -vkey "$vkey" -log log -cache cache "$code" > /dev/null
done
./pqqr audit -vkey "$vkey" -log log
echo "ok: $(grep -c '^PQ1:' codes.txt) codes from Go and Rust in one log, all verified by Go"
