//go:build windows

package verifycache

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"common/fs"
)

// Process-local memo: after a successful live TPM/NCrypt bind for dataRoot,
// skip NCrypt on later EnsureVerifyKey calls in this process (startup tax).
// Cleared whenever pubkey material is rewritten so mid-process key regen is
// re-checked (nvm-windows/nvm#1591).
var (
	liveBoundMu   sync.Mutex
	liveBoundRoot string
)

func liveBoundCached(dataRoot string) bool {
	liveBoundMu.Lock()
	defer liveBoundMu.Unlock()
	return liveBoundRoot == dataRoot
}

func markLiveBound(dataRoot string) {
	liveBoundMu.Lock()
	liveBoundRoot = dataRoot
	liveBoundMu.Unlock()
}

func clearLiveBound() {
	liveBoundMu.Lock()
	liveBoundRoot = ""
	liveBoundMu.Unlock()
}

// EnsureVerifyKey creates {dataRoot}/.verify, provisions an NCrypt signing key
// when needed, and exports the public key to pubkey.cer plus pubkey.sha256 (DI-01 C).
//
// Harden of .verify runs only when creating/repairing key material (DI-01 D), not on
// every CLI launch — SetNamedSecurityInfo on the hot path was a measurable tax.
//
// Disk fingerprint agreement alone is not enough: the live NCrypt key is compared
// at least once per process (and again after any rewrite) so a regenerated TPM key
// cannot leave a stale pubkey.cer verifying new signatures as invalid (#1591).
func EnsureVerifyKey(dataRoot string) error {
	dataRoot = filepath.Clean(strings.TrimSpace(dataRoot))
	if dataRoot == "" || dataRoot == "." {
		return fmt.Errorf("data root is empty")
	}

	verifyDir := Dir(dataRoot)
	if err := os.MkdirAll(verifyDir, 0o755); err != nil {
		return fmt.Errorf("failed to create verify directory: %w", err)
	}
	_ = fs.HideDirectory(verifyDir)

	containerName, err := loadKeyContainerName(dataRoot)
	if err != nil {
		return err
	}

	pubKeyPath := PubKeyPath(dataRoot)
	if _, err := os.Stat(pubKeyPath); err == nil {
		diskBlob, readErr := os.ReadFile(pubKeyPath)
		if readErr != nil {
			return fmt.Errorf("failed to read public key: %w", readErr)
		}
		fpOK := assertPubKeyFingerprint(dataRoot, diskBlob) == nil
		// Fast path only after this process already confirmed disk == live key.
		if fpOK && liveBoundCached(dataRoot) {
			return nil
		}
		if !fpOK {
			if err := fs.HardenVerifyDirectory(verifyDir); err != nil {
				return fmt.Errorf("failed to harden verify directory: %w", err)
			}
		}
		return reconcilePubKeyWithLiveKey(dataRoot, containerName, diskBlob)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("failed to inspect public key: %w", err)
	}

	if err := fs.HardenVerifyDirectory(verifyDir); err != nil {
		return fmt.Errorf("failed to harden verify directory: %w", err)
	}

	key, providerName, err := provisionKey(containerName)
	if err != nil {
		return err
	}
	defer key.Close()

	if err := exportPublicKey(key, pubKeyPath); err != nil {
		return err
	}

	if err := saveKeyContainerName(dataRoot, containerName, providerName); err != nil {
		return err
	}

	markLiveBound(dataRoot)
	return nil
}

// reconcilePubKeyWithLiveKey compares pubkey.cer to the live NCrypt export.
// On mismatch (or missing key), invalidates HKCU verify-cache entries and
// rewrites pubkey.cer / pubkey.sha256 from the live key (nvm#1591).
func reconcilePubKeyWithLiveKey(dataRoot, containerName string, diskBlob []byte) error {
	key, err := openPersistedKeyRetry(containerName)
	if err != nil {
		key2, providerName, provErr := provisionKey(containerName)
		if provErr != nil {
			return fmt.Errorf("pubkey live bind failed and key open failed: %v / %w", err, provErr)
		}
		defer key2.Close()
		_ = invalidateAllVerifyCacheEntries()
		if err := exportPublicKey(key2, PubKeyPath(dataRoot)); err != nil {
			return err
		}
		if err := saveKeyContainerName(dataRoot, containerName, providerName); err != nil {
			return err
		}
		markLiveBound(dataRoot)
		return nil
	}
	defer key.Close()

	exported, err := exportECCPublicBlob(key.handle)
	if err != nil {
		return err
	}

	if !bytes.Equal(exported, diskBlob) {
		_ = invalidateAllVerifyCacheEntries()
		if err := exportPublicKey(key, PubKeyPath(dataRoot)); err != nil {
			return err
		}
		markLiveBound(dataRoot)
		return nil
	}

	// Same NCrypt blob; repair missing/stale fingerprint only.
	if err := assertPubKeyFingerprint(dataRoot, diskBlob); err != nil {
		if err := writePubKeyFingerprint(dataRoot, diskBlob); err != nil {
			return err
		}
	}
	markLiveBound(dataRoot)
	return nil
}

func writePubKeyFingerprint(dataRoot string, pubKeyBlob []byte) error {
	sum := sha256.Sum256(pubKeyBlob)
	hexDigest := hex.EncodeToString(sum[:])
	path := PubKeyFingerprintPath(dataRoot)
	temp := path + ".tmp"
	if err := os.WriteFile(temp, []byte(hexDigest+"\n"), 0o644); err != nil {
		return fmt.Errorf("failed to write temporary pubkey fingerprint: %w", err)
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		_ = os.Remove(temp)
		return err
	}
	if err := os.Rename(temp, path); err != nil {
		_ = os.Remove(temp)
		return fmt.Errorf("failed to install pubkey fingerprint: %w", err)
	}
	return nil
}

func assertPubKeyFingerprint(dataRoot string, pubKeyBlob []byte) error {
	raw, err := os.ReadFile(PubKeyFingerprintPath(dataRoot))
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("pubkey fingerprint missing")
		}
		return err
	}
	want := strings.ToLower(strings.TrimSpace(string(raw)))
	sum := sha256.Sum256(pubKeyBlob)
	got := hex.EncodeToString(sum[:])
	if want != got {
		return fmt.Errorf("pubkey fingerprint mismatch")
	}
	return nil
}

// loadTrustedPublicKey loads pubkey.cer only when its SHA-256 matches pubkey.sha256.
func loadTrustedPublicKey(dataRoot string) ([]byte, error) {
	blob, err := os.ReadFile(PubKeyPath(dataRoot))
	if err != nil {
		return nil, err
	}
	if err := assertPubKeyFingerprint(dataRoot, blob); err != nil {
		return nil, err
	}
	return blob, nil
}

func loadKeyContainerName(dataRoot string) (string, error) {
	path := KeyContainerPath(dataRoot)
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return defaultKeyName, nil
		}
		return "", fmt.Errorf("failed to read key container file: %w", err)
	}

	name := strings.TrimSpace(string(data))
	if name == "" {
		return defaultKeyName, nil
	}

	// key-container.txt format: first line = key name, optional second line = provider.
	if idx := strings.IndexByte(name, '\n'); idx >= 0 {
		name = strings.TrimSpace(name[:idx])
	}
	if name == "" {
		return defaultKeyName, nil
	}
	return name, nil
}

func saveKeyContainerName(dataRoot, keyName, providerName string) error {
	content := strings.TrimSpace(keyName)
	if strings.TrimSpace(providerName) != "" {
		content += "\n" + strings.TrimSpace(providerName)
	}
	return os.WriteFile(KeyContainerPath(dataRoot), []byte(content), 0o644)
}
