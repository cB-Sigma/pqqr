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

// GenerateKey makes a new ML-DSA-44 key named name, and returns it with its
// PEM encoding, the form of a key file.
func GenerateKey(name string) (*Signer, []byte, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return nil, nil, err
	}
	s, err := NewSigner(name, key)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return s, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Headers: map[string]string{"Name": name}, Bytes: der}), nil
}

// GenerateKeyFile makes a new ML-DSA-44 key named name and writes it to path,
// which must not exist, readable only by its owner.
func GenerateKeyFile(path, name string) (*Signer, error) {
	s, data, err := GenerateKey(name)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	_, err = f.Write(data)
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
	s, err := ParseKey(data)
	if err != nil {
		return nil, fmt.Errorf("%w (%s)", err, path)
	}
	return s, nil
}

// ParseKey reads a key in the PEM form GenerateKey returns.
func ParseKey(data []byte) (*Signer, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("pqqr: not a PEM private key")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("pqqr: %w", err)
	}
	key, ok := k.(*mldsa.PrivateKey)
	if !ok {
		return nil, errors.New("pqqr: not an ML-DSA-44 key")
	}
	name := block.Headers["Name"]
	if name == "" {
		return nil, errors.New("pqqr: the key has no Name header")
	}
	return NewSigner(name, key)
}
