//go:build windows

package fs

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReplaceExecutable(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "node-shim.exe")
	replacement := filepath.Join(dir, "node-shim-new.exe")

	if err := os.WriteFile(target, []byte("old"), 0o644); err != nil {
		t.Fatalf("WriteFile(target): %v", err)
	}
	if err := os.WriteFile(replacement, []byte("new"), 0o644); err != nil {
		t.Fatalf("WriteFile(replacement): %v", err)
	}

	if err := ReplaceExecutable(replacement, target); err != nil {
		t.Fatalf("ReplaceExecutable() error = %v", err)
	}

	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("ReadFile(target): %v", err)
	}
	if string(got) != "new" {
		t.Fatalf("target content = %q, want %q", got, "new")
	}
	if _, err := os.Stat(replacement); !os.IsNotExist(err) {
		t.Fatalf("replacement still exists after replace: %v", err)
	}
}

func TestReplaceExecutableCreatesTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "missing-shim.exe")
	replacement := filepath.Join(dir, "node-shim-new.exe")

	if err := os.WriteFile(replacement, []byte("new"), 0o644); err != nil {
		t.Fatalf("WriteFile(replacement): %v", err)
	}

	if err := ReplaceExecutable(replacement, target); err != nil {
		t.Fatalf("ReplaceExecutable() error = %v", err)
	}

	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("ReadFile(target): %v", err)
	}
	if string(got) != "new" {
		t.Fatalf("target content = %q, want %q", got, "new")
	}
}

func TestWriteFileReplaceOverwritesRegular(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".nvmrc")
	if err := os.WriteFile(path, []byte("old\n"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := WriteFileReplace(path, []byte("22.11.0"), 0o644); err != nil {
		t.Fatalf("WriteFileReplace: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(got) != "22.11.0" {
		t.Fatalf("content = %q, want %q", got, "22.11.0")
	}
}

func TestWriteFileReplaceReplacesSymlinkDoesNotFollow(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret.txt")
	link := filepath.Join(dir, ".nvmrc")
	const secretBody = "token=keep-me\n"
	if err := os.WriteFile(secret, []byte(secretBody), 0o644); err != nil {
		t.Fatalf("WriteFile(secret): %v", err)
	}
	if err := os.Symlink(secret, link); err != nil {
		t.Skipf("symlink not permitted: %v", err)
	}

	if err := WriteFileReplace(link, []byte("22.11.0"), 0o644); err != nil {
		t.Fatalf("WriteFileReplace over symlink: %v", err)
	}

	gotSecret, err := os.ReadFile(secret)
	if err != nil {
		t.Fatalf("ReadFile(secret): %v", err)
	}
	if string(gotSecret) != secretBody {
		t.Fatalf("symlink target mutated: got %q want %q", gotSecret, secretBody)
	}

	info, err := os.Lstat(link)
	if err != nil {
		t.Fatalf("Lstat(.nvmrc): %v", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		t.Fatal(".nvmrc is still a symlink after replace")
	}
	got, err := os.ReadFile(link)
	if err != nil {
		t.Fatalf("ReadFile(.nvmrc): %v", err)
	}
	if string(got) != "22.11.0" {
		t.Fatalf(".nvmrc content = %q, want %q", got, "22.11.0")
	}
}
