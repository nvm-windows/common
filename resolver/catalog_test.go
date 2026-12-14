package resolver

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestPerMirrorBudgetFairShare(t *testing.T) {
	// Three mirrors left, 3s remaining → each gets 1s fair share, capped at 800ms.
	got := perMirrorBudget(3, 3*time.Second, 800*time.Millisecond)
	if got != 800*time.Millisecond {
		t.Fatalf("perMirrorBudget(3, 3s, 800ms) = %v, want 800ms", got)
	}
}

func TestPerMirrorBudgetFairShareWithoutFloor(t *testing.T) {
	// fair share 150ms stays 150ms. There is no hard-coded floor.
	got := perMirrorBudget(2, 300*time.Millisecond, 800*time.Millisecond)
	if got != 150*time.Millisecond {
		t.Fatalf("perMirrorBudget = %v, want 150ms", got)
	}
}

func TestPerMirrorBudgetClampsToRemaining(t *testing.T) {
	got := perMirrorBudget(1, 100*time.Millisecond, 800*time.Millisecond)
	if got != 100*time.Millisecond {
		t.Fatalf("perMirrorBudget = %v, want 100ms", got)
	}
}

func TestPerMirrorBudgetZeroRemaining(t *testing.T) {
	if got := perMirrorBudget(5, 0, 800*time.Millisecond); got != 0 {
		t.Fatalf("perMirrorBudget = %v, want 0", got)
	}
}

func TestDeadlineErrorNamesAppliedBudget(t *testing.T) {
	err := &DeadlineError{
		Phase: "mirror", URL: "https://nodejs.org/dist/index.tab",
		CatalogMs: 3000, CatalogSource: "default",
		MirrorMs: 800, MirrorSource: "default",
		Err: fmt.Errorf("context deadline exceeded"),
	}
	msg := err.Error()
	if !strings.Contains(msg, "TimeoutCatalogMirrorMs 800ms, default") || !strings.Contains(msg, "TimeoutCatalogMs 3000ms, default") {
		t.Fatalf("message = %s", msg)
	}
	err.Verbose = true
	if !strings.Contains(err.Error(), "phase=mirror url=https://nodejs.org/dist/index.tab") {
		t.Fatalf("verbose = %s", err.Error())
	}
}

func TestParseIndexTabFiltersMajor(t *testing.T) {
	body := []byte("version\tdate\tfiles\tnpm\tv8\tuv\tzlib\topenssl\tmodules\tlts\tsecurity\n" +
		"v22.0.0\t2024-01-01\t-\t10.0.0\t-\t-\t-\t-\t-\tIron\t-\n" +
		"v20.0.0\t2024-01-01\t-\t9.0.0\t-\t-\t-\t-\t-\tIron\t-\n")
	got, err := parseIndexTab(body, map[string]bool{"22": true})
	if err != nil {
		t.Fatalf("parseIndexTab: %v", err)
	}
	if len(got) != 1 || got[0][0] != "22.0.0" {
		t.Fatalf("parseIndexTab = %#v", got)
	}
}

func TestParseIndexTabReadsByHeaderName(t *testing.T) {
	// Columns reordered + trailing sqlite (nodejs-dist-indexer#122 shape).
	body := []byte("security\tlts\tnpm\tdate\tversion\tfiles\tv8\tuv\tzlib\topenssl\tmodules\tsqlite\n" +
		"-\tJod\t10.9.0\t2024-10-01\tv22.11.0\twin-x64\t-\t-\t-\t-\t-\t3.46.0\n")
	got, err := parseIndexTab(body, nil)
	if err != nil {
		t.Fatalf("parseIndexTab: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("len = %d, want 1", len(got))
	}
	row := got[0]
	if row[0] != "22.11.0" || row[1] != "2024-10-01" || row[2] != "10.9.0" || row[3] != "Jod" || row[4] != "" {
		t.Fatalf("row = %#v", row)
	}
}

func TestParseIndexTabRejectsMissingRequiredHeader(t *testing.T) {
	body := []byte("version\tdate\tfiles\tnpm\tv8\n" +
		"v22.0.0\t2024-01-01\t-\t10.0.0\t-\n")
	_, err := parseIndexTab(body, nil)
	if err == nil || !strings.Contains(err.Error(), `missing required column "lts"`) {
		t.Fatalf("error = %v, want missing lts", err)
	}
}

func TestParseIndexTabAllowsTrailingSqliteColumn(t *testing.T) {
	body := []byte("version\tdate\tfiles\tnpm\tv8\tuv\tzlib\topenssl\tmodules\tlts\tsecurity\tsqlite\n" +
		"v22.4.0\t2024-01-01\t-\t10.0.0\t-\t-\t-\t-\t-\tIron\t-\t3.46.0\n")
	got, err := parseIndexTab(body, nil)
	if err != nil {
		t.Fatalf("parseIndexTab: %v", err)
	}
	if len(got) != 1 || got[0][0] != "22.4.0" || got[0][3] != "Iron" {
		t.Fatalf("parseIndexTab = %#v", got)
	}
}

func TestCatalogMemoryTTL(t *testing.T) {
	catalogMemMu.Lock()
	catalogMemBody = nil
	catalogMemAt = time.Time{}
	catalogMemMu.Unlock()

	mirrors := []string{"https://nodejs.org/dist"}
	setCatalogMemory(mirrors, []byte("hello"))
	body, ok := catalogMemory(mirrors)
	if !ok || string(body) != "hello" {
		t.Fatalf("catalogMemory = %q ok=%v", body, ok)
	}
	if _, ok := catalogMemory([]string{"http://127.0.0.1:1"}); ok {
		t.Fatal("catalog memory must not cross mirrors")
	}

	catalogMemMu.Lock()
	catalogMemAt = time.Now().Add(-catalogCacheTTL - time.Second)
	catalogMemMu.Unlock()
	if _, ok := catalogMemory(mirrors); ok {
		t.Fatal("expected expired catalog memory miss")
	}
}
