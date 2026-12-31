package authn

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const (
	Argon2MemoryKiB  uint32 = 64 * 1024 // 64 MiB (OWASP recommended)
	Argon2Time       uint32 = 3
	Argon2Threads    uint8  = 1
	Argon2SaltBytes         = 16 // 128-bit unique random salt per password
	Argon2KeyBytes          = 32 // 256-bit derived key
	MinPasswordBytes        = 12
	MaxPasswordBytes        = 128
)

var (
	ErrInvalidPassword = errors.New("password must be 12-128 bytes without NUL characters")
	ErrInvalidUsername = errors.New("username must be 2-64 lowercase alphanumeric characters (., _, - allowed inside)")
)

// dummyPasswordHash is a fixed valid Argon2id PHC string used to equalize
// login response timing when a submitted username does not exist or is locked.
const dummyPasswordHash = "$argon2id$v=19$m=65536,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

// ValidatePassword checks basic length and encoding constraints before hashing.
func ValidatePassword(password string) error {
	if len(password) < MinPasswordBytes || len(password) > MaxPasswordBytes ||
		!utf8.ValidString(password) || strings.ContainsRune(password, '\x00') {
		return ErrInvalidPassword
	}
	return nil
}

// ValidateUsername normalizes and validates a local username.
func ValidateUsername(raw string) (string, error) {
	u := strings.ToLower(strings.TrimSpace(raw))
	if len(u) < 2 || len(u) > 64 || u == LocalAdminSubject {
		return "", ErrInvalidUsername
	}
	for i := 0; i < len(u); i++ {
		c := u[i]
		alnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		punct := c == '.' || c == '_' || c == '-'
		if i == 0 || i == len(u)-1 {
			if !alnum {
				return "", ErrInvalidUsername
			}
		} else if !alnum && !punct {
			return "", ErrInvalidUsername
		}
	}
	return u, nil
}

// HashPassword derives an Argon2id PHC hash with a fresh unique 16-byte salt.
func HashPassword(password string) (string, error) {
	if err := ValidatePassword(password); err != nil {
		return "", err
	}
	salt := make([]byte, Argon2SaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate password salt: %w", err)
	}
	key := argon2.IDKey([]byte(password), salt, Argon2Time, Argon2MemoryKiB, Argon2Threads, Argon2KeyBytes)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		Argon2MemoryKiB,
		Argon2Time,
		Argon2Threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

// VerifyPassword verifies a plaintext password against an Argon2id PHC string
// using constant-time comparison.
func VerifyPassword(password, encoded string) bool {
	if len(password) == 0 || len(password) > MaxPasswordBytes || strings.ContainsRune(password, '\x00') {
		return false
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false
	}
	var mem, timeCost uint32
	var threads uint8
	for _, kv := range strings.Split(parts[3], ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return false
		}
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return false
		}
		switch k {
		case "m":
			mem = uint32(n)
		case "t":
			timeCost = uint32(n)
		case "p":
			if n > 4 {
				return false
			}
			threads = uint8(n)
		default:
			return false
		}
	}
	if mem < 1024 || mem > 256*1024 || timeCost < 1 || timeCost > 10 || threads < 1 || threads > 4 {
		return false
	}
	salt, err := base64.RawStdEncoding.Strict().DecodeString(parts[4])
	if err != nil || len(salt) < 16 || len(salt) > 64 {
		return false
	}
	expected, err := base64.RawStdEncoding.Strict().DecodeString(parts[5])
	if err != nil || len(expected) < 16 || len(expected) > 64 {
		return false
	}
	actual := argon2.IDKey([]byte(password), salt, timeCost, mem, threads, uint32(len(expected)))
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

// DummyVerifyPassword performs an Argon2id computation against a fixed hash to
// prevent user-enumeration via login latency differences.
func DummyVerifyPassword(password string) {
	if len(password) == 0 || len(password) > MaxPasswordBytes {
		password = "dummy-constant-time-password"
	}
	_ = VerifyPassword(password, dummyPasswordHash)
}
