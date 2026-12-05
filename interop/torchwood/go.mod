module github.com/cB-Sigma/pqqr/interop/torchwood

go 1.27.0

require (
	filippo.io/torchwood v0.10.0
	github.com/cB-Sigma/pqqr v0.0.0
	golang.org/x/mod v0.43.0
)

require (
	golang.org/x/crypto v0.56.0 // indirect
	golang.org/x/sync v0.22.0 // indirect
	rsc.io/qr v0.2.0 // indirect
)

replace github.com/cB-Sigma/pqqr => ../..
