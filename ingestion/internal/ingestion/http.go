package ingestion

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"time"
)

type handler struct {
	service *Service
	sem     chan struct{}
	logger  *log.Logger
}

// NewHandler constructs the HTTP router for ingestion endpoints with bounded request concurrency.
func NewHandler(service *Service) http.Handler {
	concurrency := service.limits.MaxConcurrency
	if concurrency <= 0 {
		concurrency = defaultMaxConcurrency
	}
	h := &handler{
		service: service,
		sem:     make(chan struct{}, concurrency),
		logger:  log.Default(),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/jobs", h.handleJobs)
	return mux
}

func (h *handler) handleJobs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeError(w, newDomainError(http.StatusMethodNotAllowed, CodeMethodNotAllowed, "method not allowed", nil))
		return
	}
	h.handleSubmit(w, r)
}

func (h *handler) handleSubmit(w http.ResponseWriter, r *http.Request) {
	submittedAt := time.Now().UTC()

	select {
	case h.sem <- struct{}{}:
		defer func() { <-h.sem }()
	case <-r.Context().Done():
		writeError(w, newDomainError(http.StatusServiceUnavailable, CodeIngestUnavail, "request cancelled", r.Context().Err()))
		return
	}

	maxRequestBytes := h.service.limits.MaxZIPBytes + h.service.limits.MultipartOverheadBytes
	if maxRequestBytes <= 0 {
		maxRequestBytes = defaultMaxZIPBytes + defaultMultipartOverheadBytes
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)

	zipBytes, err := readZIPPart(r, h.service.limits.MaxZIPBytes)
	if err != nil {
		writeError(w, err)
		return
	}

	receipt, err := h.service.Prepare(r.Context(), zipBytes, submittedAt)
	zipBytes = nil
	if err != nil {
		writeError(w, err)
		return
	}

	writeJSON(w, http.StatusCreated, SubmitResponse{
		JobID:  receipt.JobID,
		Status: "prepared",
	})
}

func readZIPPart(r *http.Request, limit int64) ([]byte, error) {
	mr, err := r.MultipartReader()
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			return nil, newDomainError(http.StatusRequestEntityTooLarge, CodeLimitExceeded, "upload exceeds maximum allowed size", err)
		}
		return nil, newDomainError(http.StatusBadRequest, CodeInvalidUpload, "expected multipart/form-data upload", err)
	}

	part, err := mr.NextPart()
	if err == io.EOF {
		return nil, newDomainError(http.StatusBadRequest, CodeInvalidUpload, "missing multipart file field", nil)
	}
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			return nil, newDomainError(http.StatusRequestEntityTooLarge, CodeLimitExceeded, "upload exceeds maximum allowed size", err)
		}
		return nil, newDomainError(http.StatusBadRequest, CodeInvalidUpload, "invalid multipart upload", err)
	}

	if part.FormName() != "file" {
		_ = part.Close()
		return nil, newDomainError(http.StatusBadRequest, CodeInvalidUpload, "multipart field must be named file", nil)
	}

	zipBytes, readErr := io.ReadAll(io.LimitReader(part, limit+1))
	_ = part.Close()
	if readErr != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(readErr, &maxBytesErr) {
			return nil, newDomainError(http.StatusRequestEntityTooLarge, CodeLimitExceeded, "upload exceeds maximum allowed size", readErr)
		}
		return nil, newDomainError(http.StatusBadRequest, CodeInvalidUpload, "failed to read uploaded file", readErr)
	}
	if int64(len(zipBytes)) > limit {
		return nil, newDomainError(http.StatusRequestEntityTooLarge, CodeLimitExceeded, "ZIP file exceeds maximum allowed size", nil)
	}
	if len(zipBytes) == 0 {
		return nil, newDomainError(http.StatusBadRequest, CodeInvalidUpload, "uploaded file must not be empty", nil)
	}

	// Consume through final multipart boundary and reject any additional parts.
	extra, extraErr := mr.NextPart()
	if extraErr == nil {
		_ = extra.Close()
		return nil, newDomainError(http.StatusBadRequest, CodeInvalidUpload, "exactly one multipart part named file is allowed", nil)
	}
	if extraErr != io.EOF {
		var maxBytesErr *http.MaxBytesError
		if errors.As(extraErr, &maxBytesErr) {
			return nil, newDomainError(http.StatusRequestEntityTooLarge, CodeLimitExceeded, "upload exceeds maximum allowed size", extraErr)
		}
		return nil, newDomainError(http.StatusBadRequest, CodeInvalidUpload, "malformed multipart boundary", extraErr)
	}

	return zipBytes, nil
}

func writeError(w http.ResponseWriter, err error) {
	de, ok := asDomainError(err)
	if !ok {
		de = defaultInternalError()
		de.Internal = err
	}
	if de.Internal != nil {
		log.Printf("ingestion request rejected: code=%s status=%d reason=%v", de.Code, de.HTTPStatus, de.Internal)
	} else {
		log.Printf("ingestion request rejected: code=%s status=%d", de.Code, de.HTTPStatus)
	}

	writeJSON(w, de.HTTPStatus, ErrorEnvelope{
		Error: ErrorBody{
			Code:    de.Code,
			Message: de.Message,
		},
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	body, err := json.Marshal(payload)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":{"code":"INGEST_UNAVAILABLE","message":"ingestion service unavailable"}}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
