package platform

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// InlineBlobMaxBytes is the threshold above which raw payloads MUST be stored
// in the content-addressed blob directory instead of inline SQLite TEXT columns.
const InlineBlobMaxBytes = 16 * 1024

var sha256HexPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ErrCorruptBlob indicates a stored CAS file failed SHA-256 verification.
var ErrCorruptBlob = errors.New("corrupt content-addressed blob")

// BlobDir returns the root directory for content-addressed SHA-256 blobs.
func (s *Store) BlobDir() string {
	if s == nil || s.path == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(s.path), "blobs", "sha256")
}

func (s *Store) blobFilePath(shaHex string) (string, error) {
	shaHex = strings.ToLower(strings.TrimSpace(shaHex))
	if !sha256HexPattern.MatchString(shaHex) {
		return "", fmt.Errorf("invalid blob sha256 ref %q", shaHex)
	}
	root := s.BlobDir()
	if root == "" {
		return "", fmt.Errorf("store blob directory is unavailable")
	}
	return filepath.Join(root, shaHex[:2], shaHex), nil
}

// PutBlob writes raw bytes to ~/.pwnterm/blobs/sha256/<ab>/<sha256> atomically
// (write temp file + chmod 0600 + rename) OUTSIDE any SQLite write transaction.
// Calling PutBlob with identical content is idempotent and deduplicated.
func (s *Store) PutBlob(_ context.Context, raw []byte) (blobRef string, sha256Hex string, err error) {
	sum := sha256.Sum256(raw)
	sha256Hex = hex.EncodeToString(sum[:])
	if len(raw) == 0 {
		return "", sha256Hex, nil
	}
	targetPath, err := s.blobFilePath(sha256Hex)
	if err != nil {
		return "", "", err
	}
	if info, statErr := os.Stat(targetPath); statErr == nil && info.Size() == int64(len(raw)) {
		return sha256Hex, sha256Hex, nil
	}
	shardDir := filepath.Dir(targetPath)
	if err := os.MkdirAll(shardDir, 0o700); err != nil {
		return "", "", fmt.Errorf("create blob shard dir: %w", err)
	}
	_ = os.Chmod(filepath.Dir(shardDir), 0o700)
	_ = os.Chmod(shardDir, 0o700)

	tmpFile, err := os.CreateTemp(shardDir, ".tmp-"+sha256Hex[:12]+"-*")
	if err != nil {
		return "", "", fmt.Errorf("create temp blob: %w", err)
	}
	tmpName := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmpFile.Write(raw); err != nil {
		_ = tmpFile.Close()
		return "", "", fmt.Errorf("write temp blob: %w", err)
	}
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return "", "", fmt.Errorf("chmod temp blob: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return "", "", fmt.Errorf("close temp blob: %w", err)
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return "", "", fmt.Errorf("commit blob %s: %w", sha256Hex, err)
	}
	cleanup = false
	return sha256Hex, sha256Hex, nil
}

// GetBlob reads and verifies the integrity of a content-addressed blob.
func (s *Store) GetBlob(_ context.Context, blobRef string) ([]byte, error) {
	targetPath, err := s.blobFilePath(blobRef)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(targetPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	sum := sha256.Sum256(data)
	actual := hex.EncodeToString(sum[:])
	if !strings.EqualFold(actual, strings.TrimSpace(blobRef)) {
		return nil, fmt.Errorf("%w: expected %s, got %s", ErrCorruptBlob, blobRef, actual)
	}
	return data, nil
}

// ReadBlobSlice reads a bounded window [offset, offset+maxBytes) from a CAS blob
// without loading a multi-megabyte blob completely into memory.
func (s *Store) ReadBlobSlice(_ context.Context, blobRef string, offset int64, maxBytes int) ([]byte, int64, error) {
	targetPath, err := s.blobFilePath(blobRef)
	if err != nil {
		return nil, 0, err
	}
	f, err := os.Open(targetPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, 0, ErrNotFound
		}
		return nil, 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	if offset < 0 {
		offset = 0
	}
	if maxBytes <= 0 || maxBytes > 128*1024 {
		maxBytes = 16 * 1024
	}
	if offset >= info.Size() {
		return nil, info.Size(), nil
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, info.Size(), err
	}
	buf, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)))
	if err != nil {
		return nil, info.Size(), err
	}
	return buf, info.Size(), nil
}

// VerifyBlob checks that a blob exists on disk and its SHA-256 matches blobRef.
func (s *Store) VerifyBlob(_ context.Context, blobRef string) (bool, error) {
	targetPath, err := s.blobFilePath(blobRef)
	if err != nil {
		return false, err
	}
	f, err := os.Open(targetPath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, ErrNotFound
		}
		return false, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false, err
	}
	actual := hex.EncodeToString(h.Sum(nil))
	return strings.EqualFold(actual, strings.TrimSpace(blobRef)), nil
}
