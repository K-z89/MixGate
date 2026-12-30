package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
)

const (
	argonMemory       uint32 = 64 * 1024
	argonIterations   uint32 = 3
	argonParallelism  uint8  = 2
	argonSaltLength          = 16
	argonKeyLength    uint32 = 32
	maxPasswordLength        = 8192
)

type Encryptor struct {
	key []byte
}

func NewEncryptor(key []byte) (*Encryptor, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("AES-256 key must be 32 bytes, got %d", len(key))
	}
	copied := make([]byte, 32)
	copy(copied, key)
	return &Encryptor{key: copied}, nil
}

func LoadOrCreateMasterKey(keyHex string, keyPath string) ([]byte, error) {
	if keyHex != "" {
		decoded, err := hex.DecodeString(strings.TrimSpace(keyHex))
		if err != nil || len(decoded) != 32 {
			return nil, errors.New("master key must be a 64-character hex string (32 bytes)")
		}
		return decoded, nil
	}
	if strings.TrimSpace(keyPath) == "" {
		return nil, errors.New("master key path is required")
	}
	for attempt := 0; attempt < 100; attempt++ {
		data, err := os.ReadFile(keyPath)
		if err == nil {
			decoded, decErr := hex.DecodeString(strings.TrimSpace(string(data)))
			if decErr == nil && len(decoded) == 32 {
				return decoded, nil
			}
			if len(strings.TrimSpace(string(data))) == 0 && attempt < 99 {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			return nil, fmt.Errorf("corrupt master key file at %s", keyPath)
		}
		if !os.IsNotExist(err) {
			return nil, fmt.Errorf("read master key: %w", err)
		}
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return nil, fmt.Errorf("generate master key: %w", err)
		}
		file, err := os.OpenFile(keyPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			if os.IsExist(err) {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			return nil, fmt.Errorf("persist master key: %w", err)
		}
		encoded := hex.EncodeToString(raw)
		if _, err := file.WriteString(encoded); err != nil {
			_ = file.Close()
			_ = os.Remove(keyPath)
			return nil, fmt.Errorf("persist master key: %w", err)
		}
		if err := file.Sync(); err != nil {
			_ = file.Close()
			_ = os.Remove(keyPath)
			return nil, fmt.Errorf("persist master key: %w", err)
		}
		if err := file.Close(); err != nil {
			_ = os.Remove(keyPath)
			return nil, fmt.Errorf("persist master key: %w", err)
		}
		return raw, nil
	}
	return nil, errors.New("master key file did not become readable")
}

func (e *Encryptor) DeriveKey(info string, salt []byte) ([]byte, error) {
	if e == nil || len(e.key) != 32 {
		return nil, errors.New("encryptor is not initialized")
	}
	reader := hkdf.New(sha256.New, e.key, salt, []byte(info))
	out := make([]byte, 32)
	if _, err := io.ReadFull(reader, out); err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	return out, nil
}

func (e *Encryptor) Encrypt(plaintext string) (string, error) {
	if e == nil || len(e.key) != 32 {
		return "", errors.New("encryptor is not initialized")
	}
	block, err := aes.NewCipher(e.key)
	if err != nil {
		return "", fmt.Errorf("init aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("init gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(sealed), nil
}

func (e *Encryptor) Decrypt(ciphertext string) (string, error) {
	if e == nil || len(e.key) != 32 {
		return "", errors.New("encryptor is not initialized")
	}
	if ciphertext == "" {
		return "", nil
	}
	raw, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", fmt.Errorf("decode ciphertext: %w", err)
	}
	block, err := aes.NewCipher(e.key)
	if err != nil {
		return "", fmt.Errorf("init aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("init gcm: %w", err)
	}
	nonceSize := gcm.NonceSize()
	if len(raw) < nonceSize {
		return "", errors.New("ciphertext too short")
	}
	nonce, payload := raw[:nonceSize], raw[nonceSize:]
	plain, err := gcm.Open(nil, nonce, payload, nil)
	if err != nil {
		return "", fmt.Errorf("decrypt ciphertext: %w", err)
	}
	return string(plain), nil
}

func HashPassword(password string) (string, error) {
	if len(password) < 8 {
		return "", errors.New("password must be at least 8 characters")
	}
	if len(password) > maxPasswordLength {
		return "", errors.New("password is too long")
	}
	salt := make([]byte, argonSaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}
	hash := argon2.IDKey([]byte(password), salt, argonIterations, argonMemory, argonParallelism, argonKeyLength)
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonIterations, argonParallelism, b64Salt, b64Hash), nil
}

func VerifyPassword(password string, encodedHash string) (bool, error) {
	if len(password) > maxPasswordLength {
		return false, errors.New("password is too long")
	}
	if len(encodedHash) > 512 {
		return false, errors.New("invalid argon2id hash format")
	}
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false, errors.New("invalid argon2id hash format")
	}
	if !strings.HasPrefix(parts[2], "v=") {
		return false, errors.New("invalid argon2 version")
	}
	version, err := strconv.Atoi(strings.TrimPrefix(parts[2], "v="))
	if err != nil || version != argon2.Version {
		return false, errors.New("unsupported argon2 version")
	}
	params := strings.Split(parts[3], ",")
	if len(params) != 3 {
		return false, errors.New("invalid argon2 params")
	}
	parseParam := func(raw string, prefix string) (uint64, error) {
		if !strings.HasPrefix(raw, prefix) {
			return 0, errors.New("invalid argon2 params")
		}
		return strconv.ParseUint(strings.TrimPrefix(raw, prefix), 10, 32)
	}
	memory64, err := parseParam(params[0], "m=")
	if err != nil {
		return false, errors.New("invalid argon2 memory")
	}
	iterations64, err := parseParam(params[1], "t=")
	if err != nil {
		return false, errors.New("invalid argon2 iterations")
	}
	parallelism64, err := parseParam(params[2], "p=")
	if err != nil {
		return false, errors.New("invalid argon2 parallelism")
	}
	if memory64 < 1024 || memory64 > 256*1024 || iterations64 < 1 || iterations64 > 10 || parallelism64 < 1 || parallelism64 > 16 {
		return false, errors.New("argon2 params out of allowed range")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 || len(salt) > 64 {
		return false, errors.New("invalid argon2 salt")
	}
	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expectedHash) < 16 || len(expectedHash) > 64 {
		return false, errors.New("invalid argon2 hash")
	}
	computed := argon2.IDKey([]byte(password), salt, uint32(iterations64), uint32(memory64), uint8(parallelism64), uint32(len(expectedHash)))
	return subtle.ConstantTimeCompare(computed, expectedHash) == 1, nil
}

func RandomTokenHex(numBytes int) (string, error) {
	if numBytes < 1 || numBytes > 1024 {
		return "", errors.New("random token size out of range")
	}
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

func RandomPassword(length int) (string, error) {
	const charset = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*"
	if length < 12 {
		length = 12
	}
	if length > 256 {
		return "", errors.New("random password length out of range")
	}
	max := big.NewInt(int64(len(charset)))
	out := make([]byte, length)
	for i := 0; i < length; i++ {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", fmt.Errorf("generate random password: %w", err)
		}
		out[i] = charset[n.Int64()]
	}
	return string(out), nil
}

func SHA256Hex(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
