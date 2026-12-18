package ingestion

import "time"

const (
	// FormatPyTorchExportPT2 is the v1 artifact format identifier for exported PyTorch models.
	FormatPyTorchExportPT2 = "pytorch_export_pt2"

	// PreparedJobSchemaVersion is the v1 receipt schema version.
	PreparedJobSchemaVersion = 1

	// AlgorithmAES256GCM is the payload cipher identifier.
	AlgorithmAES256GCM = "AES-256-GCM"

	// WrapAlgorithmA256KW is the RFC 3394 AES-256 key wrap identifier.
	WrapAlgorithmA256KW = "A256KW"

	// AADDomainSeparator is the domain prefix used in AES-GCM AAD.
	AADDomainSeparator = "madrox-prepared-job-v1"
)

// SubmitResponse is the HTTP 201 response returned to the uploader.
type SubmitResponse struct {
	JobID  string `json:"job_id"`
	Status string `json:"status"`
}

// PreparedJob is the private receipt consumed by the downstream splitter.
type PreparedJob struct {
	SchemaVersion int        `json:"schema_version"`
	JobID         string     `json:"job_id"`
	SubmittedAt   time.Time  `json:"submitted_at"`
	Payload       Payload    `json:"payload"`
	Encryption    Encryption `json:"encryption"`
}

// Payload describes the encrypted model artifact stored in the job directory.
type Payload struct {
	ArtifactID       string `json:"artifact_id"`
	OriginalFilename string `json:"original_filename"`
	Format           string `json:"format"`
}

// Encryption describes the envelope encryption parameters needed to decrypt the artifact.
type Encryption struct {
	Algorithm     string `json:"algorithm"`
	WrapAlgorithm string `json:"wrap_algorithm"`
	KeyRef        string `json:"key_ref"`
	NonceB64      string `json:"nonce_b64"`
	WrappedDEKB64 string `json:"wrapped_dek_b64"`
}

// Manifest represents the required root job.json inside an uploaded ZIP.
type Manifest struct {
	ModelPath string `json:"model_path"`
}

// Limits configures upload, archive, manifest, model, and concurrency caps.
type Limits struct {
	MaxZIPBytes              int64
	MaxModelBytes            int64
	MaxManifestBytes         int64
	MaxZIPEntries            int
	MaxDeclaredExpandedBytes int64
	MultipartOverheadBytes   int64
	MaxConcurrency           int
}
