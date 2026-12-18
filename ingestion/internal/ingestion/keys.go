package ingestion

import (
	"context"
	"crypto/aes"
	"errors"
	"fmt"

	josecipher "github.com/go-jose/go-jose/v4/cipher"
)

// WrappedKey holds a wrapped data encryption key and its wrapping metadata.
type WrappedKey struct {
	Algorithm  string
	KeyRef     string
	WrappedDEK []byte
}

// KeyWrapper wraps a raw data encryption key.
type KeyWrapper interface {
	Wrap(ctx context.Context, dek []byte) (WrappedKey, error)
}

// KeyUnwrapper unwraps a previously wrapped data encryption key.
type KeyUnwrapper interface {
	Unwrap(ctx context.Context, keyRef string, wrappedDEK []byte) ([]byte, error)
}

// LocalKeyProvider implements RFC 3394 AES-256 Key Wrap using a local 32-byte KEK.
type LocalKeyProvider struct {
	keyRef string
	kek    []byte
}

// NewLocalKeyProvider validates and copies the 32-byte KEK for local development key wrapping.
func NewLocalKeyProvider(keyRef string, kek []byte) (*LocalKeyProvider, error) {
	if keyRef == "" {
		return nil, errors.New("key reference must not be empty")
	}
	if len(kek) != 32 {
		return nil, fmt.Errorf("KEK must be 32 bytes, got %d", len(kek))
	}
	kekCopy := make([]byte, 32)
	copy(kekCopy, kek)
	return &LocalKeyProvider{
		keyRef: keyRef,
		kek:    kekCopy,
	}, nil
}

// Wrap encrypts the 32-byte DEK using RFC 3394 AES Key Wrap (A256KW).
func (p *LocalKeyProvider) Wrap(ctx context.Context, dek []byte) (WrappedKey, error) {
	if err := ctx.Err(); err != nil {
		return WrappedKey{}, err
	}
	if len(dek) != 32 {
		return WrappedKey{}, fmt.Errorf("DEK must be 32 bytes, got %d", len(dek))
	}
	block, err := aes.NewCipher(p.kek)
	if err != nil {
		return WrappedKey{}, fmt.Errorf("init KEK cipher: %w", err)
	}
	wrapped, err := josecipher.KeyWrap(block, dek)
	if err != nil {
		return WrappedKey{}, fmt.Errorf("wrap DEK: %w", err)
	}
	return WrappedKey{
		Algorithm:  WrapAlgorithmA256KW,
		KeyRef:     p.keyRef,
		WrappedDEK: wrapped,
	}, nil
}

// Unwrap decrypts a wrapped DEK after verifying keyRef and RFC 3394 integrity.
func (p *LocalKeyProvider) Unwrap(ctx context.Context, keyRef string, wrappedDEK []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if keyRef != p.keyRef {
		return nil, fmt.Errorf("unexpected key_ref %q", keyRef)
	}
	if len(wrappedDEK) == 0 || len(wrappedDEK)%8 != 0 {
		return nil, fmt.Errorf("invalid wrapped DEK length: %d", len(wrappedDEK))
	}
	block, err := aes.NewCipher(p.kek)
	if err != nil {
		return nil, fmt.Errorf("init KEK cipher: %w", err)
	}
	dek, err := josecipher.KeyUnwrap(block, wrappedDEK)
	if err != nil {
		return nil, fmt.Errorf("unwrap DEK: %w", err)
	}
	if len(dek) != 32 {
		clear(dek)
		return nil, fmt.Errorf("unwrapped DEK length %d, expected 32", len(dek))
	}
	return dek, nil
}
