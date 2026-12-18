package ingestion

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestFileStoreCleanupAndFailureInjection(t *testing.T) {
	root := t.TempDir()
	abandoned := filepath.Join(root, "staging", "abandoned-job-dir")
	if err := os.MkdirAll(abandoned, 0o700); err != nil {
		t.Fatalf("mkdir abandoned: %v", err)
	}
	if err := os.WriteFile(filepath.Join(abandoned, "leftover.enc"), []byte("secret"), 0o600); err != nil {
		t.Fatalf("write leftover: %v", err)
	}

	store, err := NewFileStore(root)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}

	if entries, err := os.ReadDir(store.StagingDir()); err != nil || len(entries) != 0 {
		t.Fatalf("expected staging cleaned at startup, got entries=%v err=%v", entries, err)
	}

	receipt := PreparedJob{
		SchemaVersion: PreparedJobSchemaVersion,
		JobID:         "11111111-1111-4111-8111-111111111111",
		SubmittedAt:   time.Now().UTC(),
		Payload: Payload{
			ArtifactID:       "22222222-2222-4222-8222-222222222222",
			OriginalFilename: "classifier.pt2",
			Format:           FormatPyTorchExportPT2,
		},
	}

	t.Run("write failure leaves no ready or staging files", func(t *testing.T) {
		store.writeFileFn = func(string, []byte) error {
			return errors.New("injected write error")
		}
		defer func() { store.writeFileFn = writeAndSyncFile }()

		if err := store.Commit(context.Background(), receipt, []byte("cipher")); err == nil {
			t.Fatal("expected Commit error on write failure")
		}
		if entries, _ := os.ReadDir(store.ReadyDir()); len(entries) != 0 {
			t.Fatalf("expected ready dir empty, got %d", len(entries))
		}
		if entries, _ := os.ReadDir(store.StagingDir()); len(entries) != 0 {
			t.Fatalf("expected staging dir cleaned, got %d", len(entries))
		}
	})

	t.Run("rename failure leaves no ready or staging files", func(t *testing.T) {
		store.renameFn = func(string, string) error {
			return errors.New("injected rename error")
		}
		defer func() { store.renameFn = os.Rename }()

		if err := store.Commit(context.Background(), receipt, []byte("cipher")); err == nil {
			t.Fatal("expected Commit error on rename failure")
		}
		if entries, _ := os.ReadDir(store.ReadyDir()); len(entries) != 0 {
			t.Fatalf("expected ready dir empty, got %d", len(entries))
		}
		if entries, _ := os.ReadDir(store.StagingDir()); len(entries) != 0 {
			t.Fatalf("expected staging dir cleaned, got %d", len(entries))
		}
	})

	t.Run("commit succeeds and refuses duplicate destination", func(t *testing.T) {
		if err := store.Commit(context.Background(), receipt, []byte("cipher")); err != nil {
			t.Fatalf("Commit failed: %v", err)
		}
		if err := store.Commit(context.Background(), receipt, []byte("cipher")); err == nil {
			t.Fatal("expected duplicate destination error")
		}
	})
}

func TestFileStoreConcurrentSubmissionsDistinctIDs(t *testing.T) {
	root := t.TempDir()
	store, err := NewFileStore(root)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	kp, _ := NewLocalKeyProvider("local-dev-v1", make([]byte, 32))
	sealer, _ := NewEnvelopeSealer(kp)
	svc, _ := NewService(&stubScanner{}, sealer, store, DefaultLimits())

	rawZIP := buildTestZIP(t, []zipEntrySpec{
		{name: "job.json", body: []byte(`{"model_path":"models/classifier.pt2"}`)},
		{name: "models/classifier.pt2", body: []byte("pt2-data")},
	})

	const n = 6
	var wg sync.WaitGroup
	ids := make(chan string, n)
	errs := make(chan error, n)

	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			job, err := svc.Prepare(context.Background(), rawZIP, time.Now().UTC())
			if err != nil {
				errs <- err
				return
			}
			ids <- job.JobID
		}()
	}
	wg.Wait()
	close(ids)
	close(errs)

	for err := range errs {
		t.Fatalf("concurrent Prepare failed: %v", err)
	}

	seen := map[string]struct{}{}
	for id := range ids {
		if _, dup := seen[id]; dup {
			t.Fatalf("duplicate job_id generated: %s", id)
		}
		seen[id] = struct{}{}
	}
	if len(seen) != n {
		t.Fatalf("expected %d unique jobs, got %d", n, len(seen))
	}
}
