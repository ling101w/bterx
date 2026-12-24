package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	vaultKeyEnv      = "ARTEX_VAULT_KEY"
	vaultKeyFilename = ".bterx_vault.key"
	cipherPrefix     = "enc:v1:"
)

// Keyring encrypts and decrypts target identity credentials and mutator secrets
// at rest using AES-256-GCM so plaintext tokens never sit unencrypted in PG or disk.
type Keyring struct {
	key [32]byte
}

// NewKeyringFromBytes derives a 32-byte AES-256 key from arbitrary key material.
func NewKeyringFromBytes(raw []byte) (*Keyring, error) {
	if len(raw) == 0 {
		return nil, errors.New("vault key material is empty")
	}
	var kr Keyring
	if len(raw) == 32 {
		copy(kr.key[:], raw)
	} else {
		kr.key = sha256.Sum256(raw)
	}
	return &kr, nil
}

// LoadOrCreateKeyring resolves the host vault key from ARTEX_VAULT_KEY or a
// 0600 key file under dataDir (creating one atomically on first run).
func LoadOrCreateKeyring(dataDir string) (*Keyring, error) {
	if env := strings.TrimSpace(os.Getenv(vaultKeyEnv)); env != "" {
		if raw, err := base64.StdEncoding.DecodeString(env); err == nil && len(raw) >= 16 {
			return NewKeyringFromBytes(raw)
		}
		if raw, err := hex.DecodeString(env); err == nil && len(raw) >= 16 {
			return NewKeyringFromBytes(raw)
		}
		return NewKeyringFromBytes([]byte(env))
	}
	if strings.TrimSpace(dataDir) == "" {
		return nil, errors.New("dataDir is required when " + vaultKeyEnv + " is unset")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create vault key dir: %w", err)
	}
	keyPath := filepath.Join(dataDir, vaultKeyFilename)
	if raw, err := os.ReadFile(keyPath); err == nil {
		trimmed := strings.TrimSpace(string(raw))
		if dec, derr := hex.DecodeString(trimmed); derr == nil && len(dec) == 32 {
			return NewKeyringFromBytes(dec)
		}
		if len(trimmed) > 0 {
			return NewKeyringFromBytes([]byte(trimmed))
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read vault key: %w", err)
	}

	var keyBytes [32]byte
	if _, err := io.ReadFull(rand.Reader, keyBytes[:]); err != nil {
		return nil, fmt.Errorf("generate vault key: %w", err)
	}
	encoded := hex.EncodeToString(keyBytes[:]) + "\n"
	tmpPath := keyPath + ".tmp"
	if err := os.WriteFile(tmpPath, []byte(encoded), 0o600); err != nil {
		return nil, fmt.Errorf("write temp vault key: %w", err)
	}
	if err := os.Rename(tmpPath, keyPath); err != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("persist vault key: %w", err)
	}
	return NewKeyringFromBytes(keyBytes[:])
}

// Encrypt seals plaintext into an authenticated "enc:v1:<base64(nonce||ciphertext)>" string.
func (k *Keyring) Encrypt(plaintext []byte) (string, error) {
	if k == nil {
		return "", errors.New("vault keyring is nil")
	}
	block, err := aes.NewCipher(k.key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, plaintext, nil)
	return cipherPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// Decrypt opens a ciphertext produced by Encrypt.
func (k *Keyring) Decrypt(encoded string) ([]byte, error) {
	if k == nil {
		return nil, errors.New("vault keyring is nil")
	}
	if !strings.HasPrefix(encoded, cipherPrefix) {
		return nil, errors.New("invalid vault ciphertext prefix")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encoded, cipherPrefix))
	if err != nil {
		return nil, fmt.Errorf("decode vault ciphertext: %w", err)
	}
	block, err := aes.NewCipher(k.key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(raw) < ns {
		return nil, errors.New("truncated vault ciphertext")
	}
	plain, err := gcm.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt vault ciphertext: %w", err)
	}
	return plain, nil
}

// MaskDigest produces a deterministic non-reversible redacted placeholder so
// test/dry-run outputs can prove secret presence without exposing plaintext.
func MaskDigest(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return "[REDACTED:sha256:" + hex.EncodeToString(sum[:6]) + "]"
}

// RedactSensitiveText replaces all non-trivial secret values (>= 4 chars) in text
// with their deterministic redacted marker.
func RedactSensitiveText(text string, secrets []string) string {
	if text == "" || len(secrets) == 0 {
		return text
	}
	out := text
	for _, s := range secrets {
		s = strings.TrimSpace(s)
		if len(s) < 4 {
			continue
		}
		if strings.Contains(out, s) {
			out = strings.ReplaceAll(out, s, MaskDigest(s))
		}
	}
	return out
}

// IsSensitiveHeader reports whether a header name carries session or API credentials.
func IsSensitiveHeader(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "authorization", "proxy-authorization", "cookie", "cookie2", "set-cookie",
		"x-auth-token", "x-token", "x-api-key", "x-session-token", "x-access-token", "satoken":
		return true
	default:
		return false
	}
}
