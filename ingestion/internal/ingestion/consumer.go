package ingestion

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const gcmTagSizeBytes = 16

// ReferenceConsumer reads and decrypts committed prepared jobs for integration verification.
type ReferenceConsumer struct {
	readyDir      string
	unwrapper     KeyUnwrapper
	maxModelBytes int64
}

// NewReferenceConsumer constructs a reference reader rooted at the ingestion store directory.
func NewReferenceConsumer(storeDir string, unwrapper KeyUnwrapper, maxModelBytes int64) (*ReferenceConsumer, error) {
	if storeDir == "" {
		return nil, errors.New("storeDir is required")
	}
	if unwrapper == nil {
		return nil, errors.New("key unwrapper is required")
	}
	if maxModelBytes <= 0 {
		return nil, errors.New("maxModelBytes must be positive")
	}
	return &ReferenceConsumer{
		readyDir:      filepath.Join(storeDir, "ready"),
		unwrapper:     unwrapper,
		maxModelBytes: maxModelBytes,
	}, nil
}

// ReadReceipt loads and parses <store>/ready/<jobID>/prepared-job.json.
func (c *ReferenceConsumer) ReadReceipt(jobID string) (PreparedJob, error) {
	if !isValidUUID(jobID) {
		return PreparedJob{}, fmt.Errorf("invalid job_id %q", jobID)
	}
	receiptPath := filepath.Join(c.readyDir, jobID, "prepared-job.json")
	raw, err := os.ReadFile(receiptPath)
	if err != nil {
		return PreparedJob{}, fmt.Errorf("read prepared-job.json: %w", err)
	}
	var receipt PreparedJob
	if err := json.Unmarshal(raw, &receipt); err != nil {
		return PreparedJob{}, fmt.Errorf("decode prepared-job.json: %w", err)
	}
	return receipt, nil
}

// OpenPreparedModel validates the receipt, unwraps the DEK, authenticates and decrypts the artifact.
func (c *ReferenceConsumer) OpenPreparedModel(ctx context.Context, receipt PreparedJob) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if receipt.SchemaVersion != PreparedJobSchemaVersion {
		return nil, fmt.Errorf("unsupported schema_version %d", receipt.SchemaVersion)
	}
	if !isValidUUID(receipt.JobID) {
		return nil, fmt.Errorf("invalid job_id %q", receipt.JobID)
	}
	if !isValidUUID(receipt.Payload.ArtifactID) {
		return nil, fmt.Errorf("invalid artifact_id %q", receipt.Payload.ArtifactID)
	}
	if receipt.Payload.Format != FormatPyTorchExportPT2 {
		return nil, fmt.Errorf("unsupported payload format %q", receipt.Payload.Format)
	}
	if receipt.Encryption.Algorithm != AlgorithmAES256GCM {
		return nil, fmt.Errorf("unsupported encryption algorithm %q", receipt.Encryption.Algorithm)
	}
	if receipt.Encryption.WrapAlgorithm != WrapAlgorithmA256KW {
		return nil, fmt.Errorf("unsupported wrap algorithm %q", receipt.Encryption.WrapAlgorithm)
	}
	if receipt.Encryption.KeyRef == "" {
		return nil, errors.New("missing key_ref")
	}

	nonce, err := base64.StdEncoding.DecodeString(receipt.Encryption.NonceB64)
	if err != nil {
		return nil, fmt.Errorf("decode nonce_b64: %w", err)
	}
	if len(nonce) != nonceSizeBytes {
		return nil, fmt.Errorf("invalid nonce length %d", len(nonce))
	}

	wrappedDEK, err := base64.StdEncoding.DecodeString(receipt.Encryption.WrappedDEKB64)
	if err != nil {
		return nil, fmt.Errorf("decode wrapped_dek_b64: %w", err)
	}
	if len(wrappedDEK) != 40 {
		return nil, fmt.Errorf("invalid wrapped DEK length %d", len(wrappedDEK))
	}

	artifactPath := filepath.Join(c.readyDir, receipt.JobID, receipt.Payload.ArtifactID+".enc")
	ciphertext, err := readBoundedFile(artifactPath, c.maxModelBytes+gcmTagSizeBytes)
	if err != nil {
		return nil, fmt.Errorf("read encrypted artifact: %w", err)
	}

	dek, err := c.unwrapper.Unwrap(ctx, receipt.Encryption.KeyRef, wrappedDEK)
	if err != nil {
		return nil, fmt.Errorf("unwrap DEK: %w", err)
	}
	defer clear(dek)

	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, fmt.Errorf("init AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init AES-GCM: %w", err)
	}

	aad := buildPreparedJobAAD(receipt.JobID, receipt.Payload.ArtifactID)
	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("authenticate and decrypt artifact: %w", err)
	}
	return plaintext, nil
}

func readBoundedFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("file exceeds max size %d bytes", limit)
	}
	return data, nil
}
