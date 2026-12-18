package ingestion

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

const receiptFilename = "prepared-job.json"

// JobStore atomically publishes committed PreparedJob directories.
type JobStore interface {
	Commit(ctx context.Context, receipt PreparedJob, ciphertext []byte) error
}

// FileStore publishes prepared jobs under <root>/ready/<job_id>/ using a private staging directory.
type FileStore struct {
	rootDir    string
	readyDir   string
	stagingDir string

	// Test hooks for failure injection.
	writeFileFn func(path string, data []byte) error
	renameFn    func(oldPath, newPath string) error
}

// NewFileStore initializes ready and staging directories and cleans abandoned staging directories.
func NewFileStore(rootDir string) (*FileStore, error) {
	if rootDir == "" {
		return nil, errors.New("store root directory is required")
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, fmt.Errorf("resolve store root: %w", err)
	}
	readyDir := filepath.Join(absRoot, "ready")
	stagingDir := filepath.Join(absRoot, "staging")

	if err := ensurePrivateDir(absRoot); err != nil {
		return nil, fmt.Errorf("ensure store root: %w", err)
	}
	if err := ensurePrivateDir(readyDir); err != nil {
		return nil, fmt.Errorf("ensure ready dir: %w", err)
	}
	if err := ensurePrivateDir(stagingDir); err != nil {
		return nil, fmt.Errorf("ensure staging dir: %w", err)
	}
	if err := cleanStagingDir(stagingDir); err != nil {
		return nil, fmt.Errorf("clean staging dir: %w", err)
	}

	return &FileStore{
		rootDir:     absRoot,
		readyDir:    readyDir,
		stagingDir:  stagingDir,
		writeFileFn: writeAndSyncFile,
		renameFn:    os.Rename,
	}, nil
}

// ReadyDir returns the path containing committed job directories.
func (s *FileStore) ReadyDir() string {
	return s.readyDir
}

// StagingDir returns the path used for private in-progress staging directories.
func (s *FileStore) StagingDir() string {
	return s.stagingDir
}

// Commit stages the encrypted artifact and receipt, syncs them, and publishes atomically by directory rename.
func (s *FileStore) Commit(ctx context.Context, receipt PreparedJob, ciphertext []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !isValidUUID(receipt.JobID) || !isValidUUID(receipt.Payload.ArtifactID) {
		return errors.New("receipt contains invalid job_id or artifact_id")
	}

	finalDir := filepath.Join(s.readyDir, receipt.JobID)
	if _, err := os.Stat(finalDir); err == nil {
		return fmt.Errorf("destination job directory already exists: %s", receipt.JobID)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("check destination job directory: %w", err)
	}

	stageDir, err := os.MkdirTemp(s.stagingDir, "job-"+receipt.JobID+"-*")
	if err != nil {
		return fmt.Errorf("create staging directory: %w", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(stageDir, 0o700); err != nil {
			_ = os.RemoveAll(stageDir)
			return fmt.Errorf("chmod staging directory: %w", err)
		}
	}

	committed := false
	defer func() {
		if !committed {
			_ = os.RemoveAll(stageDir)
		}
	}()

	artifactPath := filepath.Join(stageDir, receipt.Payload.ArtifactID+".enc")
	if err := s.writeFileFn(artifactPath, ciphertext); err != nil {
		return fmt.Errorf("write encrypted artifact: %w", err)
	}

	receiptBytes, err := json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal receipt: %w", err)
	}
	receiptBytes = append(receiptBytes, '\n')

	receiptPath := filepath.Join(stageDir, receiptFilename)
	if err := s.writeFileFn(receiptPath, receiptBytes); err != nil {
		return fmt.Errorf("write receipt: %w", err)
	}

	if err := syncDir(stageDir); err != nil {
		return fmt.Errorf("sync staging directory: %w", err)
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if err := s.renameFn(stageDir, finalDir); err != nil {
		return fmt.Errorf("publish job directory: %w", err)
	}
	committed = true

	if err := syncDir(s.readyDir); err != nil {
		return fmt.Errorf("sync ready directory: %w", err)
	}
	return nil
}

func cleanStagingDir(stagingDir string) error {
	entries, err := os.ReadDir(stagingDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := os.RemoveAll(filepath.Join(stagingDir, entry.Name())); err != nil {
			return err
		}
	}
	return nil
}

func writeAndSyncFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	closeErr := func(err error) error {
		if cerr := f.Close(); err == nil {
			return cerr
		}
		return err
	}

	for len(data) > 0 {
		n, err := f.Write(data)
		if err != nil {
			return closeErr(err)
		}
		if n == 0 {
			return closeErr(errors.New("short write to staging file"))
		}
		data = data[n:]
	}
	if err := f.Sync(); err != nil {
		return closeErr(err)
	}
	return f.Close()
}

func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		// Windows does not support fsync on directory handles.
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return err
	}
	return nil
}
