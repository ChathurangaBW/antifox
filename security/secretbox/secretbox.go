// Package secretbox seals short credentials before they are stored in PostgreSQL.
// The per-instance key lives in a restricted file outside the database.
package secretbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	prefix         = "enc:v1:"
	keySize        = 32
	maxSecretLen   = 8 << 10
	evidencePrefix = "enc:evidence:v1:"
	maxEvidenceLen = 1 << 20
)

var evidenceAAD = []byte("antifox:offline-evidence:v1")

// SealEvidence encrypts bounded operator-supplied offline evidence with a
// different authenticated domain from credentials. It does not alter the
// existing short-credential limit or accept plaintext on readback.
func (b *Box) SealEvidence(plaintext []byte) (string, error) {
	if b == nil || len(plaintext) == 0 || len(plaintext) > maxEvidenceLen {
		return "", errors.New("invalid offline evidence or unavailable key")
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := b.aead.Seal(nonce, nonce, plaintext, evidenceAAD)
	return evidencePrefix + base64.RawURLEncoding.EncodeToString(sealed), nil
}

// OpenEvidence never treats a missing marker as plaintext; a wrong key or
// changed ciphertext fails closed.
func (b *Box) OpenEvidence(stored string) ([]byte, error) {
	if b == nil || !strings.HasPrefix(stored, evidencePrefix) ||
		len(stored) > len(evidencePrefix)+base64.RawURLEncoding.EncodedLen(maxEvidenceLen+28) {
		return nil, errors.New("invalid sealed offline evidence")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(stored, evidencePrefix))
	if err != nil || len(raw) < b.aead.NonceSize()+b.aead.Overhead() {
		return nil, errors.New("invalid sealed offline evidence")
	}
	plain, err := b.aead.Open(nil, raw[:b.aead.NonceSize()], raw[b.aead.NonceSize():], evidenceAAD)
	if err != nil || len(plain) == 0 || len(plain) > maxEvidenceLen {
		return nil, errors.New("offline evidence authentication failed")
	}
	return plain, nil
}

type Box struct {
	aead cipher.AEAD
}

// LoadOrCreate loads a key or atomically creates one. A present invalid key is
// never replaced: rotation must be deliberate or existing secrets become lost.
func LoadOrCreate(dir string) (*Box, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("secret directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create secret directory: %w", err)
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("secret directory must be a private directory")
	}
	path := filepath.Join(dir, "secret.key")
	key, err := readKey(path)
	if errors.Is(err, os.ErrNotExist) {
		key = make([]byte, keySize)
		if _, err = rand.Read(key); err != nil {
			return nil, fmt.Errorf("generate secret key: %w", err)
		}
		// Write to a private temporary file and link it into place. No reader
		// observes a half-written key; simultaneous startups cannot overwrite
		// each other's key.
		var file *os.File
		file, err = os.CreateTemp(dir, ".key-*")
		if err != nil {
			return nil, err
		}
		defer os.Remove(file.Name())
		if err = file.Chmod(0o600); err == nil {
			_, err = file.Write(key)
		}
		if err == nil {
			err = file.Sync()
		}
		closeErr := file.Close()
		if err == nil {
			err = closeErr
		}
		if err != nil {
			return nil, fmt.Errorf("write secret key: %w", err)
		}
		if err = os.Link(file.Name(), path); errors.Is(err, os.ErrExist) {
			key, err = readKey(path)
		}
	}
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead}, nil
}

func readKey(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("secret key must be a private regular file")
	}
	key, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(key) != keySize {
		return nil, fmt.Errorf("secret key must be exactly %d bytes", keySize)
	}
	return key, nil
}

// Seal always treats the input as plaintext, including a value that happens
// to start with the stored-value marker.
func (b *Box) Seal(plaintext string) (string, error) {
	if b == nil {
		return "", errors.New("secret key unavailable")
	}
	if plaintext == "" {
		return "", nil
	}
	if len(plaintext) > maxSecretLen {
		return "", errors.New("secret too large")
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ciphertext := b.aead.Seal(nonce, nonce, []byte(plaintext), nil)
	return prefix + base64.RawURLEncoding.EncodeToString(ciphertext), nil
}

// Open accepts pre-encryption plaintext rows. A sealed value with a wrong key,
// invalid encoding or changed bytes is an error, never a usable credential.
func (b *Box) Open(stored string) (string, error) {
	if !strings.HasPrefix(stored, prefix) {
		return stored, nil
	}
	if b == nil {
		return "", errors.New("secret key unavailable")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(stored, prefix))
	if err != nil || len(raw) < b.aead.NonceSize()+b.aead.Overhead() {
		return "", errors.New("invalid sealed secret")
	}
	plain, err := b.aead.Open(nil, raw[:b.aead.NonceSize()], raw[b.aead.NonceSize():], nil)
	if err != nil {
		return "", errors.New("secret authentication failed")
	}
	return string(plain), nil
}
