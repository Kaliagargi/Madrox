package ingestion

import (
	"errors"
	"net/http"
)

// ErrorCode identifies a stable API error returned to uploaders.
type ErrorCode string

const (
	CodeInvalidUpload    ErrorCode = "INVALID_UPLOAD"
	CodeInvalidZip       ErrorCode = "INVALID_ZIP"
	CodeLimitExceeded    ErrorCode = "LIMIT_EXCEEDED"
	CodeMalwareDetected  ErrorCode = "MALWARE_DETECTED"
	CodeScanUnsupported  ErrorCode = "SCAN_UNSUPPORTED"
	CodeManifestMissing  ErrorCode = "MANIFEST_MISSING"
	CodeManifestInvalid  ErrorCode = "MANIFEST_INVALID"
	CodeModelInvalid     ErrorCode = "MODEL_INVALID"
	CodeScanUnavailable  ErrorCode = "SCAN_UNAVAILABLE"
	CodeIngestUnavail    ErrorCode = "INGEST_UNAVAILABLE"
	CodeMethodNotAllowed ErrorCode = "METHOD_NOT_ALLOWED"
)

// DomainError carries a safe uploader-facing code/message alongside an internal cause.
type DomainError struct {
	HTTPStatus int
	Code       ErrorCode
	Message    string
	Internal   error
}

func (e *DomainError) Error() string {
	if e.Internal != nil {
		return string(e.Code) + ": " + e.Internal.Error()
	}
	return string(e.Code) + ": " + e.Message
}

func (e *DomainError) Unwrap() error {
	return e.Internal
}

func newDomainError(status int, code ErrorCode, msg string, internal error) *DomainError {
	return &DomainError{
		HTTPStatus: status,
		Code:       code,
		Message:    msg,
		Internal:   internal,
	}
}

func asDomainError(err error) (*DomainError, bool) {
	var de *DomainError
	if errors.As(err, &de) {
		return de, true
	}
	return nil, false
}

// ErrorEnvelope is the JSON error body returned by the HTTP API.
type ErrorEnvelope struct {
	Error ErrorBody `json:"error"`
}

// ErrorBody holds the public error code and sanitized message.
type ErrorBody struct {
	Code    ErrorCode `json:"code"`
	Message string    `json:"message"`
}

func defaultInternalError() *DomainError {
	return newDomainError(
		http.StatusServiceUnavailable,
		CodeIngestUnavail,
		"ingestion service unavailable",
		nil,
	)
}
