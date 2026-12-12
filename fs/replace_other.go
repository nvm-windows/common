//go:build !windows

package fs

import (
	"fmt"
	"os"
	"path/filepath"
)

// ReplaceExecutable atomically replaces target with replacement.
func ReplaceExecutable(replacement, target string) error {
	if err := os.Rename(replacement, target); err != nil {
		return fmt.Errorf("rename replace: %w", err)
	}
	return nil
}

// WriteFileReplace writes data to path via a same-directory temp file and
// rename. On Unix, rename replaces a symlink entry rather than following it
// (nvm-sh GHSA-83hj / GHSA-8qjx class).
func WriteFileReplace(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if dir == "" {
		dir = "."
	}
	temp, err := os.CreateTemp(dir, ".nvm-write-*")
	if err != nil {
		return fmt.Errorf("create temp for %s: %w", path, err)
	}
	tempPath := temp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tempPath)
		}
	}()

	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return fmt.Errorf("write temp for %s: %w", path, err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close temp for %s: %w", path, err)
	}
	if perm != 0 {
		_ = os.Chmod(tempPath, perm)
	}

	if err := os.Rename(tempPath, path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	cleanup = false
	return nil
}
