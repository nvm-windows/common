//go:build windows

package fs

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// ReplaceExecutable atomically replaces target with replacement.
func ReplaceExecutable(replacement, target string) error {
	replPtr, err := windows.UTF16PtrFromString(replacement)
	if err != nil {
		return fmt.Errorf("replacement path: %w", err)
	}
	targetPtr, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return fmt.Errorf("target path: %w", err)
	}

	const flags = windows.MOVEFILE_REPLACE_EXISTING | windows.MOVEFILE_WRITE_THROUGH
	if err := windows.MoveFileEx(replPtr, targetPtr, flags); err != nil {
		return fmt.Errorf("MoveFileEx replace: %w", err)
	}
	return nil
}

// WriteFileReplace writes data to path by creating a same-directory temp file
// and MoveFileEx-replacing the destination. That replaces a symlink/reparse
// directory entry instead of following it (nvm-sh GHSA-83hj / GHSA-8qjx class).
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

	if err := ReplaceExecutable(tempPath, path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	cleanup = false
	return nil
}
