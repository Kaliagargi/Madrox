package ingestion

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
)

const (
	dekSizeBytes   = 32
	nonceSizeBytes = 12
)

// ModelSealer encrypts opaque model bytes for prepared job storage.
type ModelSealer interface {
	SealModel(ctx context.Context, model []byte, jobID, artifactID string) ([]byte, Encryption, error)
}

// EnvelopeSealer seals model bytes with a fresh DEK using AES-256-GCM and wraps the DEK.
type EnvelopeSealer struct {
	wrapper KeyWrapper
	rand    io.Reader
}

// NewEnvelopeSealer constructs a sealer backed by the given KeyWrapper.
func NewEnvelopeSealer(wrapper KeyWrapper) (*EnvelopeSealer, error) {
	if wrapper == nil {
		return nil, errors.New("key wrapper is required")
	}
	return &EnvelopeSealer{
		wrapper: wrapper,
		rand:    rand.Reader,
	}, nil
}

// SealModel generates a fresh 32-byte DEK and 12-byte nonce, seals the model with AES-256-GCM,
// binds jobID and artifactID via AAD, and wraps the DEK.
func (s *EnvelopeSealer) SealModel(ctx context.Context, model []byte, jobID, artifactID string) ([]byte, Encryption, error) {
	if err := ctx.Err(); err != nil {
		return nil, Encryption{}, err
	}
	if !isValidUUID(jobID) || !isValidUUID(artifactID) {
		return nil, Encryption{}, errors.New("jobID and artifactID must be valid UUIDs")
	}

	dek := make([]byte, dekSizeBytes)
	defer clear(dek)
	if _, err := io.ReadFull(s.rand, dek); err != nil {
		return nil, Encryption{}, fmt.Errorf("generate DEK: %w", err)
	}

	nonce := make([]byte, nonceSizeBytes)
	if _, err := io.ReadFull(s.rand, nonce); err != nil {
		return nil, Encryption{}, fmt.Errorf("generate nonce: %w", err)
	}

	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, Encryption{}, fmt.Errorf("init AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, Encryption{}, fmt.Errorf("init AES-GCM: %w", err)
	}

	aad := buildPreparedJobAAD(jobID, artifactID)
	ciphertext := gcm.Seal(nil, nonce, model, aad)

	wrapped, err := s.wrapper.Wrap(ctx, dek)
	if err != nil {
		return nil, Encryption{}, fmt.Errorf("wrap DEK: %w", err)
	}

	return ciphertext, Encryption{
		Algorithm:     AlgorithmAES256GCM,
		WrapAlgorithm: wrapped.Algorithm,
		KeyRef:        wrapped.KeyRef,
		NonceB64:      base64.StdEncoding.EncodeToString(nonce),
		WrappedDEKB64: base64.StdEncoding.EncodeToString(wrapped.WrappedDEK),
	}, nil
}

func buildPreparedJobAAD(jobID, artifactID string) []byte {
	return []byte(AADDomainSeparator + "\n" + jobID + "\n" + artifactID)
}
