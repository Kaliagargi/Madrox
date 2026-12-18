package ingestion

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadConfigFromLookup(t *testing.T) {
	tmp := t.TempDir()
	storeDir := filepath.Join(tmp, "store")
	kekFile := filepath.Join(tmp, "dev.kek")

	kek := make([]byte, 32)
	for i := range kek {
		kek[i] = byte(i)
	}
	if err := os.WriteFile(kekFile, kek, 0o600); err != nil {
		t.Fatalf("write kek file: %v", err)
	}

	env := map[string]string{
		"MADROX_STORE_DIR":    storeDir,
		"MADROX_KEK_FILE":     kekFile,
		"MADROX_KEK_REF":      "local-dev-v1",
		"MADROX_CLAMD_SOCKET": "127.0.0.1:3310",
		"MADROX_SCAN_TIMEOUT": "15s",
	}
	cfg, err := LoadConfigFromLookup(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("LoadConfigFromLookup failed: %v", err)
	}

	if cfg.StoreDir != storeDir {
		t.Fatalf("unexpected StoreDir %q", cfg.StoreDir)
	}
	if cfg.ClamdNetwork != "tcp" || cfg.ClamdAddress != "127.0.0.1:3310" {
		t.Fatalf("unexpected clamd endpoint %s://%s", cfg.ClamdNetwork, cfg.ClamdAddress)
	}
	if cfg.ScanTimeout != 15*time.Second {
		t.Fatalf("unexpected ScanTimeout %v", cfg.ScanTimeout)
	}
	if len(cfg.KEK) != 32 {
		t.Fatalf("expected 32-byte KEK, got %d", len(cfg.KEK))
	}
}

func TestLoadConfigRejectsInvalidKEK(t *testing.T) {
	tmp := t.TempDir()
	badKEK := filepath.Join(tmp, "bad.kek")
	if err := os.WriteFile(badKEK, []byte("too-short"), 0o600); err != nil {
		t.Fatalf("write bad kek: %v", err)
	}

	env := map[string]string{
		"MADROX_STORE_DIR": filepath.Join(tmp, "store"),
		"MADROX_KEK_FILE":  badKEK,
	}
	if _, err := LoadConfigFromLookup(func(k string) string { return env[k] }); err == nil {
		t.Fatal("expected error for invalid KEK length")
	}
}
