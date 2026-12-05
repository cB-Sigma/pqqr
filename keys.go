package pqqr

import (
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
)

// Key files are PKCS#8 ML-DSA-44 private keys in PEM, with the key's name (a
// log's origin, or a witness's name) in a "Name" header.

// GenerateKeyFile makes a new ML-DSA-44 key named name and writes it to path,
// which must not exist, readable only by its owner.
func GenerateKeyFile(path, name string) (*Signer, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return nil, err
	}
	s, err := NewSigner(name, key)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	err = pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Headers: map[string]string{"Name": name}, Bytes: der})
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
		return nil, err
	}
	return s, nil
}

// LoadKeyFile reads a key file written by GenerateKeyFile.
func LoadKeyFile(path string) (*Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("pqqr: %s: not a PEM private key", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("pqqr: %s: %w", path, err)
	}
	key, ok := k.(*mldsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("pqqr: %s: not an ML-DSA-44 key", path)
	}
	name := block.Headers["Name"]
	if name == "" {
		return nil, errors.New("pqqr: " + path + ": no Name header")
	}
	return NewSigner(name, key)
}
