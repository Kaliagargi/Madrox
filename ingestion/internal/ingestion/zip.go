package ingestion

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"strings"
)

const manifestFilename = "job.json"

var errEntryLimitExceeded = errors.New("zip entry exceeded size limit")

// indexZIP opens raw ZIP bytes in memory, validates archive entry policies, and indexes regular files.
func indexZIP(raw []byte, limits Limits) (map[string]*zip.File, error) {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, newDomainError(http.StatusBadRequest, CodeInvalidZip, "invalid ZIP archive", err)
	}

	if limits.MaxZIPEntries > 0 && len(zr.File) > limits.MaxZIPEntries {
		return nil, newDomainError(http.StatusRequestEntityTooLarge, CodeLimitExceeded, "ZIP entry count exceeds limit", fmt.Errorf("zip entries %d > %d", len(zr.File), limits.MaxZIPEntries))
	}

	entries := make(map[string]*zip.File, len(zr.File))
	seenLower := make(map[string]struct{}, len(zr.File))

	var totalDeclared uint64
	maxDeclared := uint64(0)
	if limits.MaxDeclaredExpandedBytes > 0 {
		maxDeclared = uint64(limits.MaxDeclaredExpandedBytes)
	}

	for _, f := range zr.File {
		if f.Flags&0x1 != 0 {
			return nil, newDomainError(http.StatusBadRequest, CodeInvalidZip, "encrypted ZIP entries are not supported", fmt.Errorf("encrypted entry %q", f.Name))
		}

		mode := f.Mode()
		if mode&os.ModeSymlink != 0 {
			return nil, newDomainError(http.StatusBadRequest, CodeInvalidZip, "symbolic links are not permitted in ZIP", fmt.Errorf("symlink entry %q", f.Name))
		}
		if mode&(os.ModeDevice|os.ModeCharDevice|os.ModeNamedPipe|os.ModeSocket|os.ModeIrregular) != 0 {
			return nil, newDomainError(http.StatusBadRequest, CodeInvalidZip, "special files are not permitted in ZIP", fmt.Errorf("special file entry %q", f.Name))
		}

		name := f.Name
		isDir := f.FileInfo().IsDir()
		cleanTarget := name
		if isDir {
			if !strings.HasSuffix(name, "/") {
				return nil, newDomainError(http.StatusBadRequest, CodeInvalidZip, "invalid directory entry in ZIP", fmt.Errorf("directory without trailing slash %q", name))
			}
			cleanTarget = strings.TrimSuffix(name, "/")
		}

		if err := validateRelativeSlashPath(cleanTarget); err != nil {
			return nil, newDomainError(http.StatusBadRequest, CodeInvalidZip, "invalid file path in ZIP", fmt.Errorf("entry %q: %w", name, err))
		}

		lower := strings.ToLower(cleanTarget)
		if _, exists := seenLower[lower]; exists {
			return nil, newDomainError(http.StatusBadRequest, CodeInvalidZip, "duplicate or ambiguous path in ZIP", fmt.Errorf("duplicate path %q", name))
		}
		seenLower[lower] = struct{}{}

		if maxDeclared > 0 {
			if f.UncompressedSize64 > maxDeclared || totalDeclared > maxDeclared-f.UncompressedSize64 {
				return nil, newDomainError(http.StatusRequestEntityTooLarge, CodeLimitExceeded, "ZIP declared expanded size exceeds limit", fmt.Errorf("declared size overflow at %q", name))
			}
			totalDeclared += f.UncompressedSize64
		}

		if isDir {
			continue
		}

		if !mode.IsRegular() {
			return nil, newDomainError(http.StatusBadRequest, CodeInvalidZip, "unsupported non-regular file in ZIP", fmt.Errorf("non-regular entry %q", name))
		}
		if f.Method != zip.Store && f.Method != zip.Deflate {
			return nil, newDomainError(http.StatusBadRequest, CodeInvalidZip, "unsupported ZIP compression method", fmt.Errorf("entry %q method %d", name, f.Method))
		}

		entries[cleanTarget] = f
	}

	return entries, nil
}

// readManifest locates and strictly parses root job.json.
func readManifest(entries map[string]*zip.File, limit int64) (Manifest, error) {
	entry, ok := entries[manifestFilename]
	if !ok {
		return Manifest{}, newDomainError(http.StatusUnprocessableEntity, CodeManifestMissing, "job.json is missing from archive root", nil)
	}

	raw, err := readBoundedEntry(entry, limit)
	if err != nil {
		if errors.Is(err, errEntryLimitExceeded) {
			return Manifest{}, newDomainError(http.StatusRequestEntityTooLarge, CodeLimitExceeded, "job.json exceeds maximum size", err)
		}
		return Manifest{}, newDomainError(http.StatusBadRequest, CodeInvalidZip, "failed to read job.json from ZIP", err)
	}

	manifest, err := parseStrictManifest(raw)
	if err != nil {
		return Manifest{}, newDomainError(http.StatusUnprocessableEntity, CodeManifestInvalid, "job.json is malformed", err)
	}
	return manifest, nil
}

func parseStrictManifest(raw []byte) (Manifest, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))

	tok, err := dec.Token()
	if err != nil {
		return Manifest{}, fmt.Errorf("expected JSON object: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return Manifest{}, errors.New("manifest must be a JSON object")
	}

	keyTok, err := dec.Token()
	if err != nil {
		return Manifest{}, fmt.Errorf("expected model_path field: %w", err)
	}
	key, ok := keyTok.(string)
	if !ok || key != "model_path" {
		return Manifest{}, errors.New("manifest must contain only model_path")
	}

	valTok, err := dec.Token()
	if err != nil {
		return Manifest{}, fmt.Errorf("expected model_path string value: %w", err)
	}
	modelPath, ok := valTok.(string)
	if !ok || modelPath == "" {
		return Manifest{}, errors.New("model_path must be a non-empty string")
	}

	endTok, err := dec.Token()
	if err != nil {
		return Manifest{}, fmt.Errorf("expected end of JSON object: %w", err)
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != '}' {
		return Manifest{}, errors.New("manifest contains unexpected extra fields")
	}

	if extraTok, err := dec.Token(); err != io.EOF {
		return Manifest{}, fmt.Errorf("unexpected trailing JSON token %v: %w", extraTok, err)
	}

	return Manifest{ModelPath: modelPath}, nil
}

// readModel validates modelPath, looks up the exact regular file, and reads bounded opaque bytes.
func readModel(entries map[string]*zip.File, modelPath string, limit int64) ([]byte, error) {
	if err := validateModelPath(modelPath); err != nil {
		return nil, newDomainError(http.StatusUnprocessableEntity, CodeModelInvalid, "model_path is invalid", err)
	}

	entry, ok := entries[modelPath]
	if !ok {
		return nil, newDomainError(http.StatusUnprocessableEntity, CodeModelInvalid, "referenced model file was not found in archive", fmt.Errorf("missing model %q", modelPath))
	}

	modelBytes, err := readBoundedEntry(entry, limit)
	if err != nil {
		if errors.Is(err, errEntryLimitExceeded) {
			return nil, newDomainError(http.StatusRequestEntityTooLarge, CodeLimitExceeded, "model file exceeds maximum size", err)
		}
		return nil, newDomainError(http.StatusBadRequest, CodeInvalidZip, "failed to extract model from ZIP", err)
	}

	if len(modelBytes) == 0 {
		return nil, newDomainError(http.StatusUnprocessableEntity, CodeModelInvalid, "model file must not be empty", nil)
	}

	return modelBytes, nil
}

// readBoundedEntry reads an entry through EOF up to limit bytes, verifying ZIP CRC and rejecting overflow.
func readBoundedEntry(entry *zip.File, limit int64) ([]byte, error) {
	if limit <= 0 {
		return nil, errors.New("entry limit must be positive")
	}
	rc, err := entry.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()

	data, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errEntryLimitExceeded
	}
	if err := rc.Close(); err != nil {
		return nil, err
	}
	return data, nil
}

func validateModelPath(modelPath string) error {
	if err := validateRelativeSlashPath(modelPath); err != nil {
		return err
	}
	if !strings.HasSuffix(modelPath, ".pt2") {
		return errors.New("model_path must end with .pt2")
	}
	if path.Base(modelPath) == ".pt2" {
		return errors.New("model filename must not be empty")
	}
	return nil
}

func validateRelativeSlashPath(p string) error {
	if p == "" {
		return errors.New("path must not be empty")
	}
	if strings.ContainsRune(p, 0) {
		return errors.New("path must not contain NUL bytes")
	}
	if strings.ContainsRune(p, '\\') {
		return errors.New("path must not contain backslashes")
	}
	if strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") {
		return errors.New("path must be relative without leading or trailing slash")
	}
	if len(p) >= 2 && p[1] == ':' {
		return errors.New("drive-prefixed paths are not permitted")
	}
	if path.Clean(p) != p {
		return errors.New("path must be canonical")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return errors.New("path contains invalid segment")
		}
	}
	return nil
}
