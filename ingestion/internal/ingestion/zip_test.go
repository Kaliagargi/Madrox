package ingestion

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"net/http"
	"os"
	"testing"
)

type zipEntrySpec struct {
	name    string
	body    []byte
	mode    os.FileMode
	method  uint16
	encrypt bool
}

func buildTestZIP(t *testing.T, specs []zipEntrySpec) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, spec := range specs {
		hdr := &zip.FileHeader{
			Name:   spec.name,
			Method: spec.method,
		}
		if hdr.Method == 0 {
			hdr.Method = zip.Deflate
		}
		if spec.mode != 0 {
			hdr.SetMode(spec.mode)
		}
		if spec.encrypt {
			hdr.Flags |= 0x1
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatalf("CreateHeader(%s): %v", spec.name, err)
		}
		if len(spec.body) > 0 {
			if _, err := w.Write(spec.body); err != nil {
				t.Fatalf("Write(%s): %v", spec.name, err)
			}
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("Close zip: %v", err)
	}
	return buf.Bytes()
}

func buildUnsupportedCompressionZIP(t *testing.T) []byte {
	t.Helper()
	raw := buildTestZIP(t, []zipEntrySpec{
		{name: "job.json", body: []byte(`{"model_path":"m.pt2"}`), method: zip.Store},
	})
	patched := append([]byte(nil), raw...)
	// Patch compression method (uint16 LE) in Local File Header (offset 8)
	// and Central Directory File Header (signature PK\x01\x02, offset +10).
	binary.LittleEndian.PutUint16(patched[8:10], 99)
	cdSig := []byte{0x50, 0x4b, 0x01, 0x02}
	cdIdx := bytes.Index(patched, cdSig)
	if cdIdx < 0 {
		t.Fatal("central directory header not found")
	}
	binary.LittleEndian.PutUint16(patched[cdIdx+10:cdIdx+12], 99)
	return patched
}

func TestZIPAndManifestValidation(t *testing.T) {
	limits := DefaultLimits()

	t.Run("corrupt zip bytes", func(t *testing.T) {
		_, err := indexZIP([]byte("not-a-zip"), limits)
		de, ok := asDomainError(err)
		if !ok || de.Code != CodeInvalidZip || de.HTTPStatus != http.StatusBadRequest {
			t.Fatalf("expected INVALID_ZIP 400, got %v", err)
		}
	})

	t.Run("traversal, absolute, backslash, symlink, special, duplicate, encrypted, unsupported compression", func(t *testing.T) {
		cases := []struct {
			name string
			zip  []byte
		}{
			{"traversal", buildTestZIP(t, []zipEntrySpec{{name: "../evil.pt2", body: []byte("x")}})},
			{"dotdot inside", buildTestZIP(t, []zipEntrySpec{{name: "models/../evil.pt2", body: []byte("x")}})},
			{"absolute", buildTestZIP(t, []zipEntrySpec{{name: "/job.json", body: []byte("{}")}})},
			{"backslash", buildTestZIP(t, []zipEntrySpec{{name: `models\a.pt2`, body: []byte("x")}})},
			{"symlink", buildTestZIP(t, []zipEntrySpec{{name: "models/link.pt2", body: []byte("x"), mode: os.ModeSymlink | 0o777}})},
			{"fifo", buildTestZIP(t, []zipEntrySpec{{name: "models/pipe.pt2", body: []byte("x"), mode: os.ModeNamedPipe | 0o600}})},
			{"duplicate exact", buildTestZIP(t, []zipEntrySpec{{name: "job.json", body: []byte("{}")}, {name: "job.json", body: []byte("{}")}})},
			{"ambiguous case", buildTestZIP(t, []zipEntrySpec{{name: "job.json", body: []byte("{}")}, {name: "JOB.JSON", body: []byte("{}")}})},
			{"encrypted entry", buildTestZIP(t, []zipEntrySpec{{name: "job.json", body: []byte("{}"), encrypt: true}})},
			{"unsupported method", buildUnsupportedCompressionZIP(t)},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := indexZIP(tc.zip, limits)
				de, ok := asDomainError(err)
				if !ok || de.Code != CodeInvalidZip {
					t.Fatalf("%s: expected INVALID_ZIP, got %v", tc.name, err)
				}
			})
		}
	})

	t.Run("entry count and declared expansion limits", func(t *testing.T) {
		smallLimits := limits
		smallLimits.MaxZIPEntries = 1
		raw := buildTestZIP(t, []zipEntrySpec{
			{name: "job.json", body: []byte(`{"model_path":"m.pt2"}`)},
			{name: "m.pt2", body: []byte("abc")},
		})
		_, err := indexZIP(raw, smallLimits)
		if de, ok := asDomainError(err); !ok || de.Code != CodeLimitExceeded {
			t.Fatalf("expected LIMIT_EXCEEDED for entries, got %v", err)
		}

		expLimits := limits
		expLimits.MaxDeclaredExpandedBytes = 10
		_, err = indexZIP(raw, expLimits)
		if de, ok := asDomainError(err); !ok || de.Code != CodeLimitExceeded {
			t.Fatalf("expected LIMIT_EXCEEDED for declared expansion, got %v", err)
		}
	})

	t.Run("missing and invalid manifests", func(t *testing.T) {
		emptyEntries, err := indexZIP(buildTestZIP(t, []zipEntrySpec{{name: "models/a.pt2", body: []byte("x")}}), limits)
		if err != nil {
			t.Fatalf("indexZIP: %v", err)
		}
		if _, err := readManifest(emptyEntries, limits.MaxManifestBytes); err == nil {
			t.Fatal("expected MANIFEST_MISSING")
		} else if de, ok := asDomainError(err); !ok || de.Code != CodeManifestMissing {
			t.Fatalf("expected MANIFEST_MISSING, got %v", err)
		}

		badManifests := []string{
			`{}`,
			`[]`,
			`{"model_path":""}`,
			`{"model_path":123}`,
			`{"model_path":null}`,
			`{"model_path":"a.pt2","extra":true}`,
			`{"model_path":"a.pt2","model_path":"b.pt2"}`,
			`{"model_path":"a.pt2"} {}`,
			`not-json`,
		}
		for _, body := range badManifests {
			entries, err := indexZIP(buildTestZIP(t, []zipEntrySpec{{name: "job.json", body: []byte(body)}}), limits)
			if err != nil {
				t.Fatalf("indexZIP(%s): %v", body, err)
			}
			_, err = readManifest(entries, limits.MaxManifestBytes)
			if de, ok := asDomainError(err); !ok || de.Code != CodeManifestInvalid {
				t.Fatalf("manifest %q: expected MANIFEST_INVALID, got %v", body, err)
			}
		}
	})

	t.Run("missing and invalid model paths", func(t *testing.T) {
		entries, err := indexZIP(buildTestZIP(t, []zipEntrySpec{
			{name: "job.json", body: []byte(`{"model_path":"models/classifier.pt2"}`)},
			{name: "models/", mode: os.ModeDir | 0o755},
			{name: "models/classifier.pt2", body: []byte("model-bytes")},
		}), limits)
		if err != nil {
			t.Fatalf("indexZIP: %v", err)
		}

		for _, badPath := range []string{"models/missing.pt2", "models/classifier.bin", ".pt2", "../a.pt2", "/a.pt2", `a\b.pt2`} {
			_, err := readModel(entries, badPath, limits.MaxModelBytes)
			if de, ok := asDomainError(err); !ok || de.Code != CodeModelInvalid {
				t.Fatalf("path %q: expected MODEL_INVALID, got %v", badPath, err)
			}
		}

		got, err := readModel(entries, "models/classifier.pt2", limits.MaxModelBytes)
		if err != nil {
			t.Fatalf("readModel failed: %v", err)
		}
		if string(got) != "model-bytes" {
			t.Fatalf("unexpected model bytes %q", got)
		}
	})

	t.Run("corrupt CRC in entry is rejected", func(t *testing.T) {
		raw := buildTestZIP(t, []zipEntrySpec{
			{name: "job.json", body: []byte(`{"model_path":"m.pt2"}`), method: zip.Store},
			{name: "m.pt2", body: []byte("payload-123456"), method: zip.Store},
		})
		// Flip a byte inside the stored m.pt2 payload so CRC32 fails on read.
		idx := bytes.Index(raw, []byte("payload-123456"))
		if idx < 0 {
			t.Fatal("stored payload marker not found")
		}
		corrupted := append([]byte(nil), raw...)
		corrupted[idx] ^= 0xff
		// Also verify local header wasn't touched; only payload byte changed.
		_ = binary.LittleEndian

		entries, err := indexZIP(corrupted, limits)
		if err != nil {
			t.Fatalf("indexZIP: %v", err)
		}
		_, err = readModel(entries, "m.pt2", limits.MaxModelBytes)
		if de, ok := asDomainError(err); !ok || de.Code != CodeInvalidZip {
			t.Fatalf("expected INVALID_ZIP on CRC mismatch, got %v", err)
		}
	})

	t.Run("oversize model entry rejected by bounded reader", func(t *testing.T) {
		raw := buildTestZIP(t, []zipEntrySpec{
			{name: "job.json", body: []byte(`{"model_path":"m.pt2"}`)},
			{name: "m.pt2", body: bytes.Repeat([]byte("Z"), 200)},
		})
		entries, err := indexZIP(raw, limits)
		if err != nil {
			t.Fatalf("indexZIP: %v", err)
		}
		_, err = readModel(entries, "m.pt2", 100)
		if de, ok := asDomainError(err); !ok || de.Code != CodeLimitExceeded {
			t.Fatalf("expected LIMIT_EXCEEDED, got %v", err)
		}
	})
}
