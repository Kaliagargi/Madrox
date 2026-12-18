package ingestion

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

const (
	instreamCommand   = "zINSTREAM\x00"
	instreamChunkSize = 64 * 1024
	maxScanReplyBytes = 4096
)

// Scanner screens raw byte streams for malware before further processing.
type Scanner interface {
	Scan(ctx context.Context, r io.Reader) error
}

// ClamdScanner connects to a local ClamAV daemon over a unix or tcp socket using INSTREAM.
type ClamdScanner struct {
	network string
	address string
	timeout time.Duration
}

// NewClamdScanner constructs a ClamAV scanner targeting the given socket/address.
func NewClamdScanner(network, address string, timeout time.Duration) (*ClamdScanner, error) {
	if network != "unix" && network != "tcp" {
		return nil, fmt.Errorf("unsupported clamd network %q", network)
	}
	if address == "" {
		return nil, errors.New("clamd address is required")
	}
	if timeout <= 0 {
		return nil, errors.New("scan timeout must be positive")
	}
	return &ClamdScanner{
		network: network,
		address: address,
		timeout: timeout,
	}, nil
}

// Scan streams exact bytes from r to clamd via INSTREAM and validates the final verdict.
func (s *ClamdScanner) Scan(ctx context.Context, r io.Reader) error {
	if err := ctx.Err(); err != nil {
		return newDomainError(http.StatusServiceUnavailable, CodeScanUnavailable, "malware scan cancelled", err)
	}

	dialer := net.Dialer{Timeout: s.timeout}
	conn, err := dialer.DialContext(ctx, s.network, s.address)
	if err != nil {
		return newDomainError(http.StatusServiceUnavailable, CodeScanUnavailable, "malware scanner unavailable", fmt.Errorf("dial clamd: %w", err))
	}
	defer conn.Close()

	deadline := time.Now().Add(s.timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return newDomainError(http.StatusServiceUnavailable, CodeScanUnavailable, "malware scanner unavailable", fmt.Errorf("set clamd deadline: %w", err))
	}

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()

	writeErr := writeINSTREAM(conn, r)
	reply, readErr := readScanReply(conn)
	if readErr == nil {
		if err := parseScanReply(reply); err != nil {
			return err
		}
		if writeErr != nil {
			return newDomainError(http.StatusServiceUnavailable, CodeScanUnavailable, "malware scanner unavailable", fmt.Errorf("clamd write interrupted: %w", writeErr))
		}
		return nil
	}

	if writeErr != nil {
		return newDomainError(http.StatusServiceUnavailable, CodeScanUnavailable, "malware scanner unavailable", fmt.Errorf("write INSTREAM: %w", writeErr))
	}
	return newDomainError(http.StatusServiceUnavailable, CodeScanUnavailable, "malware scanner unavailable", fmt.Errorf("read clamd reply: %w", readErr))
}

func writeINSTREAM(conn io.Writer, input io.Reader) error {
	if err := writeAll(conn, []byte(instreamCommand)); err != nil {
		return fmt.Errorf("write INSTREAM command: %w", err)
	}

	buf := make([]byte, instreamChunkSize)
	var lenBuf [4]byte

	for {
		n, readErr := input.Read(buf)
		if n > 0 {
			binary.BigEndian.PutUint32(lenBuf[:], uint32(n))
			if err := writeAll(conn, lenBuf[:]); err != nil {
				return fmt.Errorf("write chunk length: %w", err)
			}
			if err := writeAll(conn, buf[:n]); err != nil {
				return fmt.Errorf("write chunk payload: %w", err)
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return fmt.Errorf("read scan input: %w", readErr)
		}
	}

	binary.BigEndian.PutUint32(lenBuf[:], 0)
	if err := writeAll(conn, lenBuf[:]); err != nil {
		return fmt.Errorf("write terminating chunk: %w", err)
	}
	return nil
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func readScanReply(r io.Reader) ([]byte, error) {
	var out bytes.Buffer
	buf := make([]byte, 512)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if out.Len()+n > maxScanReplyBytes {
				return nil, fmt.Errorf("clamd reply exceeded %d bytes", maxScanReplyBytes)
			}
			out.Write(buf[:n])
			if bytes.IndexByte(out.Bytes(), 0) >= 0 {
				// Ensure no trailing payload follows the NUL record terminator.
				idx := bytes.IndexByte(out.Bytes(), 0)
				if idx != out.Len()-1 {
					return nil, errors.New("trailing bytes after NUL terminator in clamd reply")
				}
				return out.Bytes(), nil
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil, errors.New("truncated clamd reply before NUL terminator")
			}
			return nil, err
		}
	}
}

func parseScanReply(reply []byte) error {
	if len(reply) == 0 || len(reply) > maxScanReplyBytes {
		return newDomainError(http.StatusServiceUnavailable, CodeScanUnavailable, "malware scanner unavailable", errors.New("empty or oversized clamd reply"))
	}
	nulIdx := bytes.IndexByte(reply, 0)
	if nulIdx != len(reply)-1 {
		return newDomainError(http.StatusServiceUnavailable, CodeScanUnavailable, "malware scanner unavailable", errors.New("malformed clamd reply framing"))
	}

	record := string(reply[:nulIdx])
	if record == "stream: OK" {
		return nil
	}

	if strings.HasPrefix(record, "stream: ") && strings.HasSuffix(record, " FOUND") {
		alert := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(record, "stream: "), " FOUND"))
		if alert == "" {
			return newDomainError(http.StatusServiceUnavailable, CodeScanUnavailable, "malware scanner unavailable", errors.New("empty threat name in clamd reply"))
		}
		if isUnscannableAlert(alert) {
			return newDomainError(http.StatusUnprocessableEntity, CodeScanUnsupported, "upload could not be scanned", fmt.Errorf("clamd limit/encrypted alert: %s", alert))
		}
		return newDomainError(http.StatusUnprocessableEntity, CodeMalwareDetected, "malware detected in upload", fmt.Errorf("clamd threat: %s", alert))
	}

	return newDomainError(http.StatusServiceUnavailable, CodeScanUnavailable, "malware scanner unavailable", fmt.Errorf("clamd scan did not succeed: %q", record))
}

func isUnscannableAlert(alert string) bool {
	return strings.HasPrefix(alert, "Heuristics.Limits.") ||
		strings.HasPrefix(alert, "Heuristics.Encrypted.") ||
		alert == "Heuristics.Limits.Exceeded"
}
