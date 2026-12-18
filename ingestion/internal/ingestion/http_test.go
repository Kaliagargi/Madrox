package ingestion

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type stubScanner struct {
	err error
}

func (s *stubScanner) Scan(_ context.Context, r io.Reader) error {
	_, _ = io.Copy(io.Discard, r)
	return s.err
}

func makeMultipartRequest(t *testing.T, method, target, fieldName string, body []byte, extraField bool) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if fieldName != "" {
		pw, err := mw.CreateFormFile(fieldName, "job.zip")
		if err != nil {
			t.Fatalf("CreateFormFile: %v", err)
		}
		if _, err := pw.Write(body); err != nil {
			t.Fatalf("write multipart file: %v", err)
		}
	}
	if extraField {
		if err := mw.WriteField("extra", "unexpected"); err != nil {
			t.Fatalf("WriteField: %v", err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("close multipart writer: %v", err)
	}

	req := httptest.NewRequest(method, target, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return req
}

func decodeErrorEnvelope(t *testing.T, rec *httptest.ResponseRecorder) ErrorEnvelope {
	t.Helper()
	var env ErrorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode error JSON %q: %v", rec.Body.String(), err)
	}
	return env
}

func TestHTTPMethodAndMultipartValidation(t *testing.T) {
	tmp := t.TempDir()
	store, err := NewFileStore(tmp)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	kp, err := NewLocalKeyProvider("local-dev-v1", bytes.Repeat([]byte{0x11}, 32))
	if err != nil {
		t.Fatalf("NewLocalKeyProvider: %v", err)
	}
	sealer, err := NewEnvelopeSealer(kp)
	if err != nil {
		t.Fatalf("NewEnvelopeSealer: %v", err)
	}

	limits := DefaultLimits()
	limits.MaxZIPBytes = 1024
	limits.MultipartOverheadBytes = 512

	svc, err := NewService(&stubScanner{}, sealer, store, limits)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	h := NewHandler(svc)

	t.Run("method not allowed", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/jobs", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405, got %d", rec.Code)
		}
		if rec.Header().Get("Allow") != http.MethodPost {
			t.Fatalf("expected Allow: POST, got %q", rec.Header().Get("Allow"))
		}
		env := decodeErrorEnvelope(t, rec)
		if env.Error.Code != CodeMethodNotAllowed {
			t.Fatalf("expected %s, got %s", CodeMethodNotAllowed, env.Error.Code)
		}
	})

	t.Run("non-multipart upload", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/jobs", strings.NewReader("raw"))
		req.Header.Set("Content-Type", "application/zip")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", rec.Code)
		}
		if env := decodeErrorEnvelope(t, rec); env.Error.Code != CodeInvalidUpload {
			t.Fatalf("expected %s, got %s", CodeInvalidUpload, env.Error.Code)
		}
	})

	t.Run("missing file part", func(t *testing.T) {
		req := makeMultipartRequest(t, http.MethodPost, "/jobs", "", nil, false)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", rec.Code)
		}
		if env := decodeErrorEnvelope(t, rec); env.Error.Code != CodeInvalidUpload {
			t.Fatalf("expected %s, got %s", CodeInvalidUpload, env.Error.Code)
		}
	})

	t.Run("wrong field name", func(t *testing.T) {
		req := makeMultipartRequest(t, http.MethodPost, "/jobs", "archive", []byte("abc"), false)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", rec.Code)
		}
		if env := decodeErrorEnvelope(t, rec); env.Error.Code != CodeInvalidUpload {
			t.Fatalf("expected %s, got %s", CodeInvalidUpload, env.Error.Code)
		}
	})

	t.Run("empty file part", func(t *testing.T) {
		req := makeMultipartRequest(t, http.MethodPost, "/jobs", "file", nil, false)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", rec.Code)
		}
		if env := decodeErrorEnvelope(t, rec); env.Error.Code != CodeInvalidUpload {
			t.Fatalf("expected %s, got %s", CodeInvalidUpload, env.Error.Code)
		}
	})

	t.Run("extra multipart part rejected", func(t *testing.T) {
		req := makeMultipartRequest(t, http.MethodPost, "/jobs", "file", []byte("abc"), true)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", rec.Code)
		}
		if env := decodeErrorEnvelope(t, rec); env.Error.Code != CodeInvalidUpload {
			t.Fatalf("expected %s, got %s", CodeInvalidUpload, env.Error.Code)
		}
	})

	t.Run("upload exceeding max zip bytes returns 413", func(t *testing.T) {
		req := makeMultipartRequest(t, http.MethodPost, "/jobs", "file", bytes.Repeat([]byte("A"), 1200), false)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("expected 413, got %d", rec.Code)
		}
		if env := decodeErrorEnvelope(t, rec); env.Error.Code != CodeLimitExceeded {
			t.Fatalf("expected %s, got %s", CodeLimitExceeded, env.Error.Code)
		}
	})

	t.Run("upload exceeding max request body returns 413", func(t *testing.T) {
		req := makeMultipartRequest(t, http.MethodPost, "/jobs", "file", bytes.Repeat([]byte("A"), 4096), false)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("expected 413, got %d", rec.Code)
		}
		if env := decodeErrorEnvelope(t, rec); env.Error.Code != CodeLimitExceeded {
			t.Fatalf("expected %s, got %s", CodeLimitExceeded, env.Error.Code)
		}
	})
}
