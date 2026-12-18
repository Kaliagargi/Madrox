package ingestion

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	defaultListenAddr               = "127.0.0.1:8080"
	defaultStoreDir                 = "./var/ingestion"
	defaultScanTimeout              = 30 * time.Second
	defaultMaxConcurrency           = 2
	defaultMaxZIPBytes              = 32 << 20
	defaultMaxModelBytes            = 64 << 20
	defaultMaxManifestBytes         = 64 << 10
	defaultMaxZIPEntries            = 256
	defaultMaxDeclaredExpandedBytes = 128 << 20
	defaultMultipartOverheadBytes   = 1 << 20
	defaultKEKRef                   = "local-dev-v1"
)

// Config holds validated runtime configuration for the ingestion service.
type Config struct {
	ListenAddr   string
	StoreDir     string
	ClamdNetwork string
	ClamdAddress string
	ScanTimeout  time.Duration
	Limits       Limits
	KEKRef       string
	KEK          []byte
}

// DefaultLimits returns the suggested v1 size and concurrency caps.
func DefaultLimits() Limits {
	return Limits{
		MaxZIPBytes:              defaultMaxZIPBytes,
		MaxModelBytes:            defaultMaxModelBytes,
		MaxManifestBytes:         defaultMaxManifestBytes,
		MaxZIPEntries:            defaultMaxZIPEntries,
		MaxDeclaredExpandedBytes: defaultMaxDeclaredExpandedBytes,
		MultipartOverheadBytes:   defaultMultipartOverheadBytes,
		MaxConcurrency:           defaultMaxConcurrency,
	}
}

// LoadConfig reads environment configuration and validates startup directories and KEK material.
func LoadConfig() (Config, error) {
	return LoadConfigFromLookup(os.Getenv)
}

// LoadConfigFromLookup reads configuration using the supplied env lookup function.
func LoadConfigFromLookup(getenv func(string) string) (Config, error) {
	limits := DefaultLimits()

	listenAddr := strings.TrimSpace(getenv("MADROX_LISTEN_ADDR"))
	if listenAddr == "" {
		listenAddr = defaultListenAddr
	}

	storeDir := strings.TrimSpace(getenv("MADROX_STORE_DIR"))
	if storeDir == "" {
		storeDir = defaultStoreDir
	}
	absStoreDir, err := filepath.Abs(storeDir)
	if err != nil {
		return Config{}, fmt.Errorf("resolve store directory: %w", err)
	}
	if err := ensurePrivateDir(absStoreDir); err != nil {
		return Config{}, fmt.Errorf("validate store directory: %w", err)
	}

	clamdRaw := strings.TrimSpace(getenv("MADROX_CLAMD_SOCKET"))
	if clamdRaw == "" {
		clamdRaw = strings.TrimSpace(getenv("MADROX_CLAMD_ADDR"))
	}
	if clamdRaw == "" {
		if runtime.GOOS == "windows" {
			clamdRaw = "127.0.0.1:3310"
		} else {
			clamdRaw = "/var/run/clamav/clamd.ctl"
		}
	}
	clamdNetwork, clamdAddr, err := parseClamdEndpoint(clamdRaw, strings.TrimSpace(getenv("MADROX_CLAMD_NETWORK")))
	if err != nil {
		return Config{}, err
	}

	scanTimeout := defaultScanTimeout
	if raw := strings.TrimSpace(getenv("MADROX_SCAN_TIMEOUT")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("invalid MADROX_SCAN_TIMEOUT: %q", raw)
		}
		scanTimeout = d
	}

	if v, ok, err := parsePositiveInt(getenv("MADROX_MAX_CONCURRENCY")); err != nil {
		return Config{}, fmt.Errorf("invalid MADROX_MAX_CONCURRENCY: %w", err)
	} else if ok {
		limits.MaxConcurrency = v
	}
	if v, ok, err := parsePositiveInt(getenv("MADROX_MAX_ZIP_ENTRIES")); err != nil {
		return Config{}, fmt.Errorf("invalid MADROX_MAX_ZIP_ENTRIES: %w", err)
	} else if ok {
		limits.MaxZIPEntries = v
	}
	if v, ok, err := parsePositiveInt64(getenv("MADROX_MAX_ZIP_BYTES")); err != nil {
		return Config{}, fmt.Errorf("invalid MADROX_MAX_ZIP_BYTES: %w", err)
	} else if ok {
		limits.MaxZIPBytes = v
	}
	if v, ok, err := parsePositiveInt64(getenv("MADROX_MAX_MODEL_BYTES")); err != nil {
		return Config{}, fmt.Errorf("invalid MADROX_MAX_MODEL_BYTES: %w", err)
	} else if ok {
		limits.MaxModelBytes = v
	}
	if v, ok, err := parsePositiveInt64(getenv("MADROX_MAX_MANIFEST_BYTES")); err != nil {
		return Config{}, fmt.Errorf("invalid MADROX_MAX_MANIFEST_BYTES: %w", err)
	} else if ok {
		limits.MaxManifestBytes = v
	}
	if v, ok, err := parsePositiveInt64(getenv("MADROX_MAX_DECLARED_EXPANDED_BYTES")); err != nil {
		return Config{}, fmt.Errorf("invalid MADROX_MAX_DECLARED_EXPANDED_BYTES: %w", err)
	} else if ok {
		limits.MaxDeclaredExpandedBytes = v
	}
	if v, ok, err := parsePositiveInt64(getenv("MADROX_MULTIPART_OVERHEAD_BYTES")); err != nil {
		return Config{}, fmt.Errorf("invalid MADROX_MULTIPART_OVERHEAD_BYTES: %w", err)
	} else if ok {
		limits.MultipartOverheadBytes = v
	}

	kekRef := strings.TrimSpace(getenv("MADROX_KEK_REF"))
	if kekRef == "" {
		kekRef = defaultKEKRef
	}

	kekFile := strings.TrimSpace(getenv("MADROX_KEK_FILE"))
	if kekFile == "" {
		return Config{}, errors.New("MADROX_KEK_FILE is required")
	}
	kek, err := loadKEKFile(kekFile)
	if err != nil {
		return Config{}, err
	}

	return Config{
		ListenAddr:   listenAddr,
		StoreDir:     absStoreDir,
		ClamdNetwork: clamdNetwork,
		ClamdAddress: clamdAddr,
		ScanTimeout:  scanTimeout,
		Limits:       limits,
		KEKRef:       kekRef,
		KEK:          kek,
	}, nil
}

func loadKEKFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat KEK file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("KEK file must be a regular file")
	}
	if info.Size() != 32 {
		return nil, fmt.Errorf("KEK must be exactly 32 bytes, got %d", info.Size())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read KEK file: %w", err)
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("KEK must be exactly 32 bytes, got %d", len(raw))
	}
	return raw, nil
}

func ensurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
	}
	probe, err := os.CreateTemp(dir, ".access-check-*")
	if err != nil {
		return fmt.Errorf("directory %s is not writable: %w", dir, err)
	}
	probeName := probe.Name()
	_ = probe.Close()
	_ = os.Remove(probeName)
	return nil
}

func parseClamdEndpoint(raw, explicitNetwork string) (string, string, error) {
	if raw == "" {
		return "", "", errors.New("clamd endpoint is required")
	}
	if strings.HasPrefix(raw, "unix://") {
		addr := strings.TrimPrefix(raw, "unix://")
		if addr == "" {
			return "", "", errors.New("empty unix clamd socket path")
		}
		return "unix", addr, nil
	}
	if strings.HasPrefix(raw, "tcp://") {
		addr := strings.TrimPrefix(raw, "tcp://")
		if addr == "" {
			return "", "", errors.New("empty tcp clamd address")
		}
		return "tcp", addr, nil
	}
	if explicitNetwork != "" {
		switch explicitNetwork {
		case "unix", "tcp":
			return explicitNetwork, raw, nil
		default:
			return "", "", fmt.Errorf("unsupported MADROX_CLAMD_NETWORK: %q", explicitNetwork)
		}
	}
	if strings.Contains(raw, "/") || strings.Contains(raw, `\`) || strings.HasSuffix(raw, ".sock") || strings.HasSuffix(raw, ".ctl") {
		return "unix", raw, nil
	}
	if strings.Contains(raw, ":") {
		return "tcp", raw, nil
	}
	return "unix", raw, nil
}

func parsePositiveInt(raw string) (int, bool, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, false, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v <= 0 {
		return 0, false, fmt.Errorf("must be a positive integer, got %q", raw)
	}
	return v, true, nil
}

func parsePositiveInt64(raw string) (int64, bool, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, false, nil
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v <= 0 {
		return 0, false, fmt.Errorf("must be a positive integer, got %q", raw)
	}
	return v, true, nil
}
