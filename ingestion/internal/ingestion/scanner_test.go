package ingestion

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func startFakeClamd(t *testing.T, handler func(conn net.Conn, stream []byte)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake clamd: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				stream, err := readFakeINSTREAM(c)
				if err != nil && handler == nil {
					return
				}
				if handler != nil {
					handler(c, stream)
				}
			}(conn)
		}
	}()

	return ln.Addr().String()
}

func readFakeINSTREAM(c net.Conn) ([]byte, error) {
	cmd := make([]byte, len(instreamCommand))
	if _, err := io.ReadFull(c, cmd); err != nil {
		return nil, err
	}
	if string(cmd) != instreamCommand {
		return nil, errors.New("unexpected command")
	}
	var payload bytes.Buffer
	var lenBuf [4]byte
	for {
		if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
			return nil, err
		}
		chunkLen := binary.BigEndian.Uint32(lenBuf[:])
		if chunkLen == 0 {
			return payload.Bytes(), nil
		}
		chunk := make([]byte, chunkLen)
		if _, err := io.ReadFull(c, chunk); err != nil {
			return nil, err
		}
		payload.Write(chunk)
	}
}

func TestClamdScannerProtocolAndReplies(t *testing.T) {
	t.Run("clean OK framing", func(t *testing.T) {
		want := bytes.Repeat([]byte("model-bytes-"), 7000)
		var got []byte
		addr := startFakeClamd(t, func(c net.Conn, stream []byte) {
			got = stream
			_, _ = c.Write([]byte("stream: OK\x00"))
		})

		sc, err := NewClamdScanner("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("NewClamdScanner: %v", err)
		}
		if err := sc.Scan(context.Background(), bytes.NewReader(want)); err != nil {
			t.Fatalf("Scan failed: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("clamd received %d bytes, expected %d", len(got), len(want))
		}
	})

	t.Run("malware threat verdict", func(t *testing.T) {
		addr := startFakeClamd(t, func(c net.Conn, _ []byte) {
			_, _ = c.Write([]byte("stream: Eicar-Test-Signature FOUND\x00"))
		})
		sc, _ := NewClamdScanner("tcp", addr, 2*time.Second)
		err := sc.Scan(context.Background(), strings.NewReader("bad"))
		de, ok := asDomainError(err)
		if !ok || de.Code != CodeMalwareDetected || de.HTTPStatus != http.StatusUnprocessableEntity {
			t.Fatalf("expected MALWARE_DETECTED 422, got %v", err)
		}
		if strings.Contains(de.Message, "Eicar") {
			t.Fatalf("public message leaked scanner signature: %q", de.Message)
		}
	})

	t.Run("limit and encrypted alerts map to SCAN_UNSUPPORTED", func(t *testing.T) {
		for _, alert := range []string{"Heuristics.Encrypted.Zip", "Heuristics.Limits.Exceeded"} {
			alert := alert
			addr := startFakeClamd(t, func(c net.Conn, _ []byte) {
				_, _ = c.Write([]byte("stream: " + alert + " FOUND\x00"))
			})
			sc, _ := NewClamdScanner("tcp", addr, 2*time.Second)
			err := sc.Scan(context.Background(), strings.NewReader("data"))
			de, ok := asDomainError(err)
			if !ok || de.Code != CodeScanUnsupported || de.HTTPStatus != http.StatusUnprocessableEntity {
				t.Fatalf("alert %s: expected SCAN_UNSUPPORTED 422, got %v", alert, err)
			}
		}
	})

	t.Run("truncated or malformed replies return SCAN_UNAVAILABLE", func(t *testing.T) {
		replies := [][]byte{
			[]byte("stream: OK"),
			[]byte("stream: OK\x00trailing"),
			[]byte("UNKNOWN\x00"),
			[]byte("INSTREAM size limit exceeded. ERROR\x00"),
			{},
		}
		for _, reply := range replies {
			reply := reply
			addr := startFakeClamd(t, func(c net.Conn, _ []byte) {
				if len(reply) > 0 {
					_, _ = c.Write(reply)
				}
			})
			sc, _ := NewClamdScanner("tcp", addr, 2*time.Second)
			err := sc.Scan(context.Background(), strings.NewReader("data"))
			de, ok := asDomainError(err)
			if !ok || de.Code != CodeScanUnavailable || de.HTTPStatus != http.StatusServiceUnavailable {
				t.Fatalf("reply %q: expected SCAN_UNAVAILABLE 503, got %v", reply, err)
			}
		}
	})

	t.Run("timeout returns SCAN_UNAVAILABLE", func(t *testing.T) {
		addr := startFakeClamd(t, func(c net.Conn, _ []byte) {
			time.Sleep(250 * time.Millisecond)
		})
		sc, _ := NewClamdScanner("tcp", addr, 40*time.Millisecond)
		err := sc.Scan(context.Background(), strings.NewReader("data"))
		de, ok := asDomainError(err)
		if !ok || de.Code != CodeScanUnavailable || de.HTTPStatus != http.StatusServiceUnavailable {
			t.Fatalf("expected SCAN_UNAVAILABLE 503 on timeout, got %v", err)
		}
	})
}

type recordingScanner struct {
	mu    sync.Mutex
	calls [][]byte
}

func (r *recordingScanner) Scan(_ context.Context, rd io.Reader) error {
	b, err := io.ReadAll(rd)
	if err != nil {
		return err
	}
	r.mu.Lock()
	r.calls = append(r.calls, b)
	r.mu.Unlock()
	return nil
}

func TestServiceScansZIPBeforeExtractedModel(t *testing.T) {
	tmp := t.TempDir()
	store, err := NewFileStore(tmp)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	kp, _ := NewLocalKeyProvider("local-dev-v1", bytes.Repeat([]byte{0x22}, 32))
	sealer, _ := NewEnvelopeSealer(kp)

	modelBytes := []byte("pt2-payload-bytes")
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	w1, _ := zw.Create("job.json")
	_, _ = w1.Write([]byte(`{"model_path":"models/classifier.pt2"}`))
	w2, _ := zw.Create("models/classifier.pt2")
	_, _ = w2.Write(modelBytes)
	_ = zw.Close()

	rec := &recordingScanner{}
	svc, err := NewService(rec, sealer, store, DefaultLimits())
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	if _, err := svc.Prepare(context.Background(), zipBuf.Bytes(), time.Now().UTC()); err != nil {
		t.Fatalf("Prepare failed: %v", err)
	}

	if len(rec.calls) != 2 {
		t.Fatalf("expected 2 scan calls (ZIP then model), got %d", len(rec.calls))
	}
	if !bytes.Equal(rec.calls[0], zipBuf.Bytes()) {
		t.Fatal("first scan did not receive exact ZIP bytes")
	}
	if !bytes.Equal(rec.calls[1], modelBytes) {
		t.Fatal("second scan did not receive exact extracted model bytes")
	}
}
