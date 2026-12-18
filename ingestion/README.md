# Madrox Go Ingestion Service

HTTP intake, ClamAV screening, strict ZIP/manifest validation, AES-256-GCM + RFC 3394 (`A256KW`) envelope encryption, and atomic local `PreparedJob` publication for downstream model splitting.

## Layout

- `cmd/ingestion/main.go`: HTTP server entrypoint (`127.0.0.1:8080` by default)
- `internal/ingestion/`: config, HTTP multipart handler, service pipeline, `clamd` `INSTREAM` scanner, ZIP/manifest/model validator, UUID generator, AES-GCM/A256KW crypto, atomic file store, and reference reader (`consumer.go`)
- `scripts/generate_fixture.py`: generates a deterministic PyTorch `ExportedProgram` (`testdata/classifier.pt2`) and `testdata/sample-job.zip`
- `testdata/`: committed local test fixture (`classifier.pt2` and `sample-job.zip`)

## Configuration

| Variable | Default | Description |
|---|---|---|
| `MADROX_LISTEN_ADDR` | `127.0.0.1:8080` | HTTP bind address |
| `MADROX_STORE_DIR` | `./var/ingestion` | Private store root (`ready/` and `staging/`) |
| `MADROX_KEK_FILE` | *(required)* | Path to raw 32-byte development KEK file |
| `MADROX_KEK_REF` | `local-dev-v1` | Key reference recorded in `prepared-job.json` |
| `MADROX_CLAMD_SOCKET` | `/var/run/clamav/clamd.ctl` (Unix) / `127.0.0.1:3310` (Windows) | `clamd` unix socket or `host:port` |
| `MADROX_SCAN_TIMEOUT` | `30s` | Per-scan `clamd` dial + stream + reply deadline |
| `MADROX_MAX_CONCURRENCY` | `2` | Maximum concurrent `/jobs` requests |
| `MADROX_MAX_ZIP_BYTES` | `33554432` (32 MiB) | Max uploaded ZIP size |
| `MADROX_MAX_MODEL_BYTES` | `67108864` (64 MiB) | Max extracted `.pt2` model size |
| `MADROX_MAX_MANIFEST_BYTES` | `65536` (64 KiB) | Max `job.json` size |
| `MADROX_MAX_ZIP_ENTRIES` | `256` | Max entries inside uploaded ZIP |
| `MADROX_MAX_DECLARED_EXPANDED_BYTES` | `134217728` (128 MiB) | Max sum of declared uncompressed entry sizes |
| `MADROX_MULTIPART_OVERHEAD_BYTES` | `1048576` (1 MiB) | Extra multipart framing allowance |

## Run Locally

1. Provision a 32-byte local development KEK file (never commit secret files):

   ```bash
   python -c "import os; open('dev.kek', 'wb').write(os.urandom(32))"
   ```

2. Start `clamd` (with archive scanning, `AlertEncrypted`, `AlertExceedsMax`, and `StreamMaxLength >= 64M`).

3. Start the ingestion service from `ingestion/`:

   ```bash
   MADROX_KEK_FILE=./dev.kek MADROX_STORE_DIR=./var/ingestion go run ./cmd/ingestion
   ```

4. Submit the sample ZIP:

   ```bash
   curl -F 'file=@testdata/sample-job.zip' http://127.0.0.1:8080/jobs
   ```

## Test

From `ingestion/`:

```bash
go test -race ./...
go vet ./...
```

To also run the optional real `clamd` smoke test:

```bash
MADROX_TEST_CLAMD_ADDR=127.0.0.1:3310 go test -v -run TestLiveClamdSmoke ./...
```
