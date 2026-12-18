package ingestion

import (
	"bytes"
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRFC3394Section46Vector(t *testing.T) {
	// RFC 3394 Section 4.6: Wrap 256 bits of Key Data with a 256-bit KEK.
	kek, _ := hex.DecodeString("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F")
	keyData, _ := hex.DecodeString("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F")
	wantWrapped, _ := hex.DecodeString("28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21")

	kp, err := NewLocalKeyProvider("local-dev-v1", kek)
	if err != nil {
		t.Fatalf("NewLocalKeyProvider: %v", err)
	}

	wrapped, err := kp.Wrap(context.Background(), keyData)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	if wrapped.Algorithm != WrapAlgorithmA256KW || wrapped.KeyRef != "local-dev-v1" {
		t.Fatalf("unexpected wrap metadata: %+v", wrapped)
	}
	if !bytes.Equal(wrapped.WrappedDEK, wantWrapped) {
		t.Fatalf("wrapped key mismatch:\n got: %X\nwant: %X", wrapped.WrappedDEK, wantWrapped)
	}

	unwrapped, err := kp.Unwrap(context.Background(), "local-dev-v1", wrapped.WrappedDEK)
	if err != nil {
		t.Fatalf("Unwrap: %v", err)
	}
	if !bytes.Equal(unwrapped, keyData) {
		t.Fatalf("unwrapped key mismatch:\n got: %X\nwant: %X", unwrapped, keyData)
	}
}

func TestEnvelopeRoundTripAndTamperRejection(t *testing.T) {
	modelPath := filepath.Join("..", "..", "testdata", "classifier.pt2")
	plaintext, err := os.ReadFile(modelPath)
	if err != nil {
		t.Fatalf("read test fixture %s: %v", modelPath, err)
	}

	kek := bytes.Repeat([]byte{0x42}, 32)
	wrongKEK := bytes.Repeat([]byte{0x99}, 32)

	kp, err := NewLocalKeyProvider("local-dev-v1", kek)
	if err != nil {
		t.Fatalf("NewLocalKeyProvider: %v", err)
	}
	wrongKP, err := NewLocalKeyProvider("local-dev-v1", wrongKEK)
	if err != nil {
		t.Fatalf("NewLocalKeyProvider wrong: %v", err)
	}

	sealer, err := NewEnvelopeSealer(kp)
	if err != nil {
		t.Fatalf("NewEnvelopeSealer: %v", err)
	}

	root := t.TempDir()
	store, err := NewFileStore(root)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}

	jobID := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	artifactID := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

	ciphertext, enc, err := sealer.SealModel(context.Background(), plaintext, jobID, artifactID)
	if err != nil {
		t.Fatalf("SealModel: %v", err)
	}

	receipt := PreparedJob{
		SchemaVersion: PreparedJobSchemaVersion,
		JobID:         jobID,
		SubmittedAt:   time.Now().UTC().Truncate(time.Second),
		Payload: Payload{
			ArtifactID:       artifactID,
			OriginalFilename: "classifier.pt2",
			Format:           FormatPyTorchExportPT2,
		},
		Encryption: enc,
	}

	if err := store.Commit(context.Background(), receipt, ciphertext); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	consumer, err := NewReferenceConsumer(root, kp, 64<<20)
	if err != nil {
		t.Fatalf("NewReferenceConsumer: %v", err)
	}
	got, err := consumer.OpenPreparedModel(context.Background(), receipt)
	if err != nil {
		t.Fatalf("OpenPreparedModel: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatal("decrypted model bytes do not match original .pt2 fixture")
	}

	t.Run("wrong KEK fails", func(t *testing.T) {
		badConsumer, _ := NewReferenceConsumer(root, wrongKP, 64<<20)
		if _, err := badConsumer.OpenPreparedModel(context.Background(), receipt); err == nil {
			t.Fatal("expected failure with wrong KEK")
		}
	})

	t.Run("swapped job_id or artifact_id fails AAD check", func(t *testing.T) {
		swappedJob := receipt
		swappedJob.JobID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
		if _, err := consumer.OpenPreparedModel(context.Background(), swappedJob); err == nil {
			t.Fatal("expected failure when job_id changes")
		}

		swappedArt := receipt
		swappedArt.Payload.ArtifactID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
		if _, err := consumer.OpenPreparedModel(context.Background(), swappedArt); err == nil {
			t.Fatal("expected failure when artifact_id changes")
		}
	})

	t.Run("altered ciphertext fails GCM authentication", func(t *testing.T) {
		artifactFile := filepath.Join(store.ReadyDir(), jobID, artifactID+".enc")
		encBytes, err := os.ReadFile(artifactFile)
		if err != nil {
			t.Fatalf("read artifact: %v", err)
		}
		encBytes[0] ^= 0x01
		if err := os.WriteFile(artifactFile, encBytes, 0o600); err != nil {
			t.Fatalf("write tampered artifact: %v", err)
		}
		if _, err := consumer.OpenPreparedModel(context.Background(), receipt); err == nil {
			t.Fatal("expected failure on tampered ciphertext")
		}
	})
}
