package ingestion

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"path"
	"time"
)

// Service orchestrates scanning, validation, encryption, and atomic publication of uploaded jobs.
type Service struct {
	scanner Scanner
	sealer  ModelSealer
	store   JobStore
	limits  Limits
	newIDFn func() (string, error)
}

// NewService constructs a Service with its required dependencies.
func NewService(scanner Scanner, sealer ModelSealer, store JobStore, limits Limits) (*Service, error) {
	if scanner == nil {
		return nil, errors.New("scanner is required")
	}
	if sealer == nil {
		return nil, errors.New("sealer is required")
	}
	if store == nil {
		return nil, errors.New("store is required")
	}
	return &Service{
		scanner: scanner,
		sealer:  sealer,
		store:   store,
		limits:  limits,
		newIDFn: newID,
	}, nil
}

// Prepare executes the full ingestion pipeline for an uploaded ZIP buffer:
// archive scan -> ZIP index -> manifest -> selected model read -> model scan -> encryption -> publish.
func (s *Service) Prepare(ctx context.Context, zipBytes []byte, submittedAt time.Time) (PreparedJob, error) {
	if err := ctx.Err(); err != nil {
		return PreparedJob{}, newDomainError(http.StatusServiceUnavailable, CodeIngestUnavail, "request cancelled", err)
	}

	if err := s.scanner.Scan(ctx, bytes.NewReader(zipBytes)); err != nil {
		if _, ok := asDomainError(err); ok {
			return PreparedJob{}, err
		}
		return PreparedJob{}, newDomainError(http.StatusServiceUnavailable, CodeScanUnavailable, "malware scanner unavailable", err)
	}

	entries, err := indexZIP(zipBytes, s.limits)
	if err != nil {
		return PreparedJob{}, err
	}

	manifest, err := readManifest(entries, s.limits.MaxManifestBytes)
	if err != nil {
		return PreparedJob{}, err
	}

	modelBytes, err := readModel(entries, manifest.ModelPath, s.limits.MaxModelBytes)
	if err != nil {
		return PreparedJob{}, err
	}

	if err := s.scanner.Scan(ctx, bytes.NewReader(modelBytes)); err != nil {
		if _, ok := asDomainError(err); ok {
			return PreparedJob{}, err
		}
		return PreparedJob{}, newDomainError(http.StatusServiceUnavailable, CodeScanUnavailable, "malware scanner unavailable", err)
	}

	jobID, err := s.newIDFn()
	if err != nil {
		return PreparedJob{}, newDomainError(http.StatusServiceUnavailable, CodeIngestUnavail, "ingestion service unavailable", err)
	}
	artifactID, err := s.newIDFn()
	if err != nil {
		return PreparedJob{}, newDomainError(http.StatusServiceUnavailable, CodeIngestUnavail, "ingestion service unavailable", err)
	}

	ciphertext, enc, err := s.sealer.SealModel(ctx, modelBytes, jobID, artifactID)
	clear(modelBytes)
	if err != nil {
		return PreparedJob{}, newDomainError(http.StatusServiceUnavailable, CodeIngestUnavail, "ingestion service unavailable", err)
	}

	if err := ctx.Err(); err != nil {
		return PreparedJob{}, newDomainError(http.StatusServiceUnavailable, CodeIngestUnavail, "request cancelled before publish", err)
	}

	receipt := PreparedJob{
		SchemaVersion: PreparedJobSchemaVersion,
		JobID:         jobID,
		SubmittedAt:   submittedAt.UTC().Truncate(time.Second),
		Payload: Payload{
			ArtifactID:       artifactID,
			OriginalFilename: path.Base(manifest.ModelPath),
			Format:           FormatPyTorchExportPT2,
		},
		Encryption: enc,
	}

	if err := s.store.Commit(ctx, receipt, ciphertext); err != nil {
		return PreparedJob{}, newDomainError(http.StatusServiceUnavailable, CodeIngestUnavail, "failed to persist prepared job", err)
	}

	return receipt, nil
}
