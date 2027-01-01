package database

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/latticeve/latticeve/internal/catalog"
)

const (
	encryptedTextSecretPrefix   = "enc:v1:"
	encryptedTextSecretV2Prefix = "enc:v2:"
)

var encryptedBlobV2Magic = []byte{'L', 'V', '2', 0}

func masterSecretKeys() ([]string, error) {
	var keys []string
	seen := make(map[string]struct{})
	add := func(raw string) {
		k := strings.TrimSpace(raw)
		if k == "" {
			return
		}
		if _, ok := seen[k]; ok {
			return
		}
		seen[k] = struct{}{}
		keys = append(keys, k)
	}
	if envKey := strings.TrimSpace(os.Getenv("LATTICEVE_SECRET_KEY")); envKey != "" {
		add(envKey)
	}
	if envKeys := strings.TrimSpace(os.Getenv("LATTICEVE_SECRET_KEYS")); envKeys != "" {
		for _, part := range strings.Split(envKeys, ",") {
			add(part)
		}
	}
	if len(keys) == 0 {
		return nil, catalog.ErrSecretKeyMissing
	}
	return keys, nil
}

func masterSecretKey() (string, error) {
	keys, err := masterSecretKeys()
	if err != nil {
		return "", err
	}
	return keys[0], nil
}

func legacyMasterKey(master string) [32]byte {
	return sha256.Sum256([]byte(master))
}

func deriveDomainKey(master, domain string) ([32]byte, error) {
	var out [32]byte
	derived, err := hkdf.Key(sha256.New, []byte(master), nil, "latticeve:"+domain, 32)
	if err != nil {
		return out, err
	}
	copy(out[:], derived)
	return out, nil
}

func encryptSecretAAD(key [32]byte, aad []byte, plaintext string) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, []byte(plaintext), aad), nil
}

func decryptSecretAAD(key [32]byte, aad []byte, blob []byte) (string, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(blob) < gcm.NonceSize() {
		return "", errors.New("encrypted secret is malformed")
	}
	nonce, ciphertext := blob[:gcm.NonceSize()], blob[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func encryptScopedBlob(domain, aad, plaintext string) ([]byte, error) {
	master, err := masterSecretKey()
	if err != nil {
		return nil, err
	}
	key, err := deriveDomainKey(master, domain)
	if err != nil {
		return nil, err
	}
	sealed, err := encryptSecretAAD(key, []byte(aad), plaintext)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(encryptedBlobV2Magic)+len(sealed))
	copy(out, encryptedBlobV2Magic)
	copy(out[len(encryptedBlobV2Magic):], sealed)
	return out, nil
}

func decryptScopedBlob(domain, aad string, blob []byte) (string, error) {
	keys, err := masterSecretKeys()
	if err != nil {
		return "", err
	}
	if bytes.HasPrefix(blob, encryptedBlobV2Magic) {
		var lastErr error
		for _, master := range keys {
			key, err := deriveDomainKey(master, domain)
			if err != nil {
				lastErr = err
				continue
			}
			plain, err := decryptSecretAAD(key, []byte(aad), blob[len(encryptedBlobV2Magic):])
			if err == nil {
				return plain, nil
			}
			lastErr = err
		}
		return "", lastErr
	}
	// Backwards-compatible read of legacy v1 blobs without domain/AAD.
	var lastErr error
	for _, master := range keys {
		plain, err := decryptSecretAAD(legacyMasterKey(master), nil, blob)
		if err == nil {
			return plain, nil
		}
		lastErr = err
	}
	return "", lastErr
}

func encryptScopedText(domain, aad, plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	master, err := masterSecretKey()
	if err != nil {
		return "", err
	}
	key, err := deriveDomainKey(master, domain)
	if err != nil {
		return "", err
	}
	blob, err := encryptSecretAAD(key, []byte(aad), plaintext)
	if err != nil {
		return "", err
	}
	return encryptedTextSecretV2Prefix + base64.StdEncoding.EncodeToString(blob), nil
}

func decryptScopedText(domain, aad, stored string, allowLegacyV1 bool) (string, error) {
	if stored == "" {
		return "", nil
	}
	if strings.HasPrefix(stored, encryptedTextSecretV2Prefix) {
		keys, err := masterSecretKeys()
		if err != nil {
			return "", err
		}
		blob, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, encryptedTextSecretV2Prefix))
		if err != nil {
			return "", errors.New("encrypted secret is malformed")
		}
		var lastErr error
		for _, master := range keys {
			key, err := deriveDomainKey(master, domain)
			if err != nil {
				lastErr = err
				continue
			}
			plain, err := decryptSecretAAD(key, []byte(aad), blob)
			if err == nil {
				return plain, nil
			}
			lastErr = err
		}
		return "", lastErr
	}
	if allowLegacyV1 && strings.HasPrefix(stored, encryptedTextSecretPrefix) {
		keys, err := masterSecretKeys()
		if err != nil {
			return "", err
		}
		blob, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, encryptedTextSecretPrefix))
		if err != nil {
			return "", errors.New("encrypted secret is malformed")
		}
		var lastErr error
		for _, master := range keys {
			plain, err := decryptSecretAAD(legacyMasterKey(master), nil, blob)
			if err == nil {
				return plain, nil
			}
			lastErr = err
		}
		return "", lastErr
	}
	if !allowLegacyV1 {
		return "", errors.New("encrypted secret is missing version prefix")
	}
	return stored, nil
}
