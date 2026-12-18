package ingestion

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"io/fs"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func postMultipartZIP(t *testing.T, url string, zipBytes []byte) (*http.Response, []byte) {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	pw, err := mw.CreateFormFile("file", "upload.zip")
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	if _, err := pw.Write(zipBytes); err != nil {
		t.Fatalf("write multipart zip: %v", err)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("close multipart: %v", err)
	}

	req, err := http.NewRequest(http.MethodPost, url, &body)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("HTTP POST /jobs: %v", err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read HTTP response: %v", err)
	}
	return resp, respBody
}

func assertNoReadyJobsOrPlaintext(t *testing.T, store *FileStore, plaintextMarker []byte) {
	t.Helper()
	if entries, err := os.ReadDir(store.ReadyDir()); err != nil {
		t.Fatalf("ReadDir(ready): %v", err)
	} else if len(entries) != 0 {
		t.Fatalf("expected ready/ empty, found %d entries", len(entries))
	}
	if entries, err := os.ReadDir(store.StagingDir()); err != nil {
		t.Fatalf("ReadDir(staging): %v", err)
	} else if len(entries) != 0 {
		t.Fatalf("expected staging/ empty, found %d entries", len(entries))
	}
	if len(plaintextMarker) == 0 {
		return
	}
	err := filepath.WalkDir(store.rootDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(b, plaintextMarker) {
			t.Fatalf("persisted file %s contains plaintext model bytes", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir(store): %v", err)
	}
}

func TestEndToEndHTTPIngestionHandoff(t *testing.T) {
	fixtureZIPPath := filepath.Join("..", "..", "testdata", "sample-job.zip")
	fixtureModelPath := filepath.Join("..", "..", "testdata", "classifier.pt2")

	sampleZIP, err := os.ReadFile(fixtureZIPPath)
	if err != nil {
		t.Fatalf("read sample-job.zip: %v", err)
	}
	originalModel, err := os.ReadFile(fixtureModelPath)
	if err != nil {
		t.Fatalf("read classifier.pt2: %v", err)
	}

	kek := bytes.Repeat([]byte{0x5A}, 32)
	kp, err := NewLocalKeyProvider("local-dev-v1", kek)
	if err != nil {
		t.Fatalf("NewLocalKeyProvider: %v", err)
	}
	sealer, err := NewEnvelopeSealer(kp)
	if err != nil {
		t.Fatalf("NewEnvelopeSealer: %v", err)
	}

	newEnv := func(t *testing.T, clamdHandler func(net.Conn, []byte), scanTimeout time.Duration) (*httptest.Server, *FileStore, *ReferenceConsumer) {
		t.Helper()
		storeDir := t.TempDir()
		store, err := NewFileStore(storeDir)
		if err != nil {
			t.Fatalf("NewFileStore: %v", err)
		}
		addr := startFakeClamd(t, clamdHandler)
		scanner, err := NewClamdScanner("tcp", addr, scanTimeout)
		if err != nil {
			t.Fatalf("NewClamdScanner: %v", err)
		}
		svc, err := NewService(scanner, sealer, store, DefaultLimits())
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		srv := httptest.NewServer(NewHandler(svc))
		t.Cleanup(srv.Close)

		consumer, err := NewReferenceConsumer(storeDir, kp, DefaultLimits().MaxModelBytes)
		if err != nil {
			t.Fatalf("NewReferenceConsumer: %v", err)
		}
		return srv, store, consumer
	}

	t.Run("happy path team pt2 fixture byte-for-byte handoff and tampered ciphertext rejection", func(t *testing.T) {
		srv, store, consumer := newEnv(t, func(c net.Conn, _ []byte) {
			_, _ = c.Write([]byte("stream: OK\x00"))
		}, 2*time.Second)

		resp, body := postMultipartZIP(t, srv.URL+"/jobs", sampleZIP)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("expected 201 Created, got %d body=%s", resp.StatusCode, string(body))
		}

		var subResp SubmitResponse
		if err := json.Unmarshal(body, &subResp); err != nil {
			t.Fatalf("decode SubmitResponse: %v", err)
		}
		if !isValidUUID(subResp.JobID) || subResp.Status != "prepared" {
			t.Fatalf("unexpected SubmitResponse: %+v", subResp)
		}

		receipt, err := consumer.ReadReceipt(subResp.JobID)
		if err != nil {
			t.Fatalf("ReadReceipt: %v", err)
		}
		if receipt.SchemaVersion != 1 || receipt.Payload.OriginalFilename != "classifier.pt2" || receipt.Payload.Format != FormatPyTorchExportPT2 {
			t.Fatalf("unexpected receipt metadata: %+v", receipt)
		}
		if receipt.Encryption.Algorithm != AlgorithmAES256GCM || receipt.Encryption.WrapAlgorithm != WrapAlgorithmA256KW || receipt.Encryption.KeyRef != "local-dev-v1" {
			t.Fatalf("unexpected encryption metadata: %+v", receipt.Encryption)
		}

		recovered, err := consumer.OpenPreparedModel(context.Background(), receipt)
		if err != nil {
			t.Fatalf("OpenPreparedModel: %v", err)
		}

		wantHash := sha256.Sum256(originalModel)
		gotHash := sha256.Sum256(recovered)
		if wantHash != gotHash || !bytes.Equal(recovered, originalModel) {
			t.Fatalf("recovered model mismatch: got sha256=%x want=%x", gotHash, wantHash)
		}

		// Tamper with ciphertext on disk and verify consumer rejects it.
		encPath := filepath.Join(store.ReadyDir(), receipt.JobID, receipt.Payload.ArtifactID+".enc")
		encBytes, err := os.ReadFile(encPath)
		if err != nil {
			t.Fatalf("read encrypted artifact: %v", err)
		}
		encBytes[len(encBytes)-1] ^= 0x80
		if err := os.WriteFile(encPath, encBytes, 0o600); err != nil {
			t.Fatalf("write tampered artifact: %v", err)
		}
		if _, err := consumer.OpenPreparedModel(context.Background(), receipt); err == nil {
			t.Fatal("expected authentication error on tampered ciphertext")
		}
	})

	t.Run("missing manifest leaves no ready job or plaintext", func(t *testing.T) {
		srv, store, _ := newEnv(t, func(c net.Conn, _ []byte) {
			_, _ = c.Write([]byte("stream: OK\x00"))
		}, 2*time.Second)

		noManifestZIP := buildTestZIP(t, []zipEntrySpec{
			{name: "models/classifier.pt2", body: originalModel},
		})
		resp, body := postMultipartZIP(t, srv.URL+"/jobs", noManifestZIP)
		if resp.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("expected 422, got %d body=%s", resp.StatusCode, string(body))
		}
		var errEnv ErrorEnvelope
		_ = json.Unmarshal(body, &errEnv)
		if errEnv.Error.Code != CodeManifestMissing {
			t.Fatalf("expected %s, got %s", CodeManifestMissing, errEnv.Error.Code)
		}
		assertNoReadyJobsOrPlaintext(t, store, originalModel[:64])
	})

	t.Run("missing model leaves no ready job or plaintext", func(t *testing.T) {
		srv, store, _ := newEnv(t, func(c net.Conn, _ []byte) {
			_, _ = c.Write([]byte("stream: OK\x00"))
		}, 2*time.Second)

		missingModelZIP := buildTestZIP(t, []zipEntrySpec{
			{name: "job.json", body: []byte(`{"model_path":"models/missing.pt2"}`)},
			{name: "models/other.pt2", body: originalModel},
		})
		resp, body := postMultipartZIP(t, srv.URL+"/jobs", missingModelZIP)
		if resp.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("expected 422, got %d body=%s", resp.StatusCode, string(body))
		}
		var errEnv ErrorEnvelope
		_ = json.Unmarshal(body, &errEnv)
		if errEnv.Error.Code != CodeModelInvalid {
			t.Fatalf("expected %s, got %s", CodeModelInvalid, errEnv.Error.Code)
		}
		assertNoReadyJobsOrPlaintext(t, store, originalModel[:64])
	})

	t.Run("scanner timeout returns SCAN_UNAVAILABLE and leaves no ready job", func(t *testing.T) {
		srv, store, _ := newEnv(t, func(c net.Conn, _ []byte) {
			time.Sleep(250 * time.Millisecond)
		}, 40*time.Millisecond)

		resp, body := postMultipartZIP(t, srv.URL+"/jobs", sampleZIP)
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("expected 503, got %d body=%s", resp.StatusCode, string(body))
		}
		var errEnv ErrorEnvelope
		_ = json.Unmarshal(body, &errEnv)
		if errEnv.Error.Code != CodeScanUnavailable {
			t.Fatalf("expected %s, got %s", CodeScanUnavailable, errEnv.Error.Code)
		}
		assertNoReadyJobsOrPlaintext(t, store, originalModel[:64])
	})

	t.Run("threat verdict returns MALWARE_DETECTED and leaves no ready job", func(t *testing.T) {
		srv, store, _ := newEnv(t, func(c net.Conn, _ []byte) {
			_, _ = c.Write([]byte("stream: Eicar-Test-Signature FOUND\x00"))
		}, 2*time.Second)

		resp, body := postMultipartZIP(t, srv.URL+"/jobs", sampleZIP)
		if resp.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("expected 422, got %d body=%s", resp.StatusCode, string(body))
		}
		var errEnv ErrorEnvelope
		_ = json.Unmarshal(body, &errEnv)
		if errEnv.Error.Code != CodeMalwareDetected {
			t.Fatalf("expected %s, got %s", CodeMalwareDetected, errEnv.Error.Code)
		}
		if strings.Contains(string(body), "Eicar") {
			t.Fatalf("HTTP body leaked scanner signature: %s", string(body))
		}
		assertNoReadyJobsOrPlaintext(t, store, originalModel[:64])
	})
}

func TestLiveClamdSmoke(t *testing.T) {
	addr := strings.TrimSpace(os.Getenv("MADROX_TEST_CLAMD_ADDR"))
	if addr == "" {
		t.Skip("MADROX_TEST_CLAMD_ADDR not set; skipping real clamd smoke test")
	}

	network, endpoint, err := parseClamdEndpoint(addr, os.Getenv("MADROX_TEST_CLAMD_NETWORK"))
	if err != nil {
		t.Fatalf("parseClamdEndpoint: %v", err)
	}
	sc, err := NewClamdScanner(network, endpoint, 15*time.Second)
	if err != nil {
		t.Fatalf("NewClamdScanner: %v", err)
	}

	sampleZIP, err := os.ReadFile(filepath.Join("..", "..", "testdata", "sample-job.zip"))
	if err != nil {
		t.Fatalf("read sample-job.zip: %v", err)
	}
	if err := sc.Scan(context.Background(), bytes.NewReader(sampleZIP)); err != nil {
		t.Fatalf("expected clean verdict on sample-job.zip, got %v", err)
	}

	// Standard EICAR test string assembled dynamically so source is not flagged on disk.
	eicar := "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
	err = sc.Scan(context.Background(), strings.NewReader(eicar))
	de, ok := asDomainError(err)
	if !ok || de.Code != CodeMalwareDetected {
		t.Fatalf("expected MALWARE_DETECTED for EICAR test payload, got %v", err)
	}
}
