package resolver

import (
	"common/http"
	"common/settings"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// catalogCacheTTL: fresher than this → serve disk/memory cache with no network.
	catalogCacheTTL = time.Hour
)

// OnDeadline receives a catalog or mirror deadline after every mirror attempt failed.
// The CLI sets this so certified structured logging can emit NVM4501.
var OnDeadline func(phase, url string, budgetMs int, source string)

var (
	catalogMemMu      sync.Mutex
	catalogMemBody    []byte
	catalogMemAt      time.Time
	catalogMemMirrors string
)

func List(majors ...string) ([][]string, error) {
	filter, err := majorFilter(majors...)
	if err != nil {
		return nil, err
	}

	mirrors := settings.Global().NodeMirror
	if len(mirrors) == 0 {
		return nil, fmt.Errorf("no Node.js mirrors configured")
	}

	// Process-local memo: avoid repeat disk/network within TTL for the same mirrors.
	if body, ok := catalogMemory(mirrors); ok {
		if parsed, err := parseIndexTab(body, filter); err == nil {
			return parsed, nil
		}
		// Drop an unusable memoized body (schema drift / corruption).
		clearCatalogMemory()
	}

	// Cache-first: newest on-disk index.tab across configured mirrors.
	staleBody, staleMod, hasStale := loadNewestCachedIndex(mirrors)
	if hasStale && time.Since(staleMod) < catalogCacheTTL {
		if parsed, err := parseIndexTab(staleBody, filter); err == nil {
			setCatalogMemory(mirrors, staleBody)
			return parsed, nil
		}
		hasStale = false
	}

	body, err := fetchIndexTab(mirrors)
	if err != nil {
		if hasStale {
			if parsed, parseErr := parseIndexTab(staleBody, filter); parseErr == nil {
				setCatalogMemory(mirrors, staleBody)
				return parsed, nil
			}
		}
		return nil, err
	}

	parsed, err := parseIndexTab(body, filter)
	if err != nil {
		if hasStale {
			if staleParsed, parseErr := parseIndexTab(staleBody, filter); parseErr == nil {
				setCatalogMemory(mirrors, staleBody)
				return staleParsed, nil
			}
		}
		return nil, err
	}

	setCatalogMemory(mirrors, body)
	return parsed, nil
}

func majorFilter(majors ...string) (map[string]bool, error) {
	if len(majors) == 0 {
		return nil, nil
	}
	filter := make(map[string]bool, len(majors))
	for _, m := range majors {
		v := strings.Split(strings.TrimPrefix(m, "v"), ".")[0]
		if _, err := strconv.Atoi(v); err != nil {
			return nil, fmt.Errorf("invalid major version: %s", m)
		}
		filter[v] = true
	}
	return filter, nil
}

func mirrorCacheKey(mirrors []string) string {
	return strings.Join(mirrors, "\n")
}

func catalogMemory(mirrors []string) ([]byte, bool) {
	catalogMemMu.Lock()
	defer catalogMemMu.Unlock()
	if catalogMemMirrors != mirrorCacheKey(mirrors) || len(catalogMemBody) == 0 || time.Since(catalogMemAt) >= catalogCacheTTL {
		return nil, false
	}
	out := make([]byte, len(catalogMemBody))
	copy(out, catalogMemBody)
	return out, true
}

func setCatalogMemory(mirrors []string, body []byte) {
	catalogMemMu.Lock()
	defer catalogMemMu.Unlock()
	catalogMemMirrors = mirrorCacheKey(mirrors)
	catalogMemBody = append([]byte(nil), body...)
	catalogMemAt = time.Now()
}

func clearCatalogMemory() {
	catalogMemMu.Lock()
	defer catalogMemMu.Unlock()
	catalogMemBody = nil
	catalogMemAt = time.Time{}
	catalogMemMirrors = ""
}

func loadNewestCachedIndex(mirrors []string) (body []byte, mod time.Time, ok bool) {
	for _, mirror := range mirrors {
		url := strings.TrimRight(strings.TrimSpace(mirror), "/") + "/index.tab"
		content, _, mtime, found := http.FindCachedForURL(url)
		if !found {
			continue
		}
		if !ok || mtime.After(mod) {
			body = content
			mod = mtime
			ok = true
		}
	}
	return body, mod, ok
}

func perMirrorBudget(mirrorsLeft int, remaining, cap time.Duration) time.Duration {
	if remaining <= 0 || mirrorsLeft <= 0 {
		return 0
	}
	if cap <= 0 {
		cap = remaining
	}
	fair := remaining / time.Duration(mirrorsLeft)
	budget := cap
	if fair < budget {
		budget = fair
	}
	if budget > remaining {
		budget = remaining
	}
	return budget
}

func fetchIndexTab(mirrors []string) ([]byte, error) {
	budgets := settings.ActiveNetworkBudgets()
	overall := budgets.Catalog.Duration()
	cap := budgets.CatalogMirror.Duration()
	deadline := time.Now().Add(overall)
	var lastErr error
	var lastURL string
	appliedMirror := cap

	for i, mirror := range mirrors {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}

		mirrorBudget := perMirrorBudget(len(mirrors)-i, remaining, cap)
		if mirrorBudget <= 0 {
			break
		}
		appliedMirror = mirrorBudget

		url := strings.TrimRight(strings.TrimSpace(mirror), "/") + "/index.tab"
		lastURL = url
		job, err := http.Download(url, http.DownloadConfig{
			Cache:   true,
			Timeout: mirrorBudget,
		})
		if err != nil {
			lastErr = err
			continue
		}

		res, err := job.Wait()
		if err != nil {
			lastErr = err
			continue
		}
		if res == nil || !res.Success || len(res.Content) == 0 {
			lastErr = fmt.Errorf("empty or unsuccessful response from %s", mirror)
			continue
		}

		return res.Content, nil
	}

	deadlineErr := &DeadlineError{
		Phase:         "mirror",
		URL:           lastURL,
		CatalogMs:     budgets.Catalog.Milliseconds,
		CatalogSource: budgets.Catalog.Source,
		MirrorMs:      int(appliedMirror / time.Millisecond),
		MirrorSource:  budgets.CatalogMirror.Source,
		Verbose:       budgets.Verbose,
		Err:           lastErr,
	}
	if deadlineErr.MirrorMs <= 0 {
		deadlineErr.Phase = "catalog"
		deadlineErr.MirrorMs = budgets.CatalogMirror.Milliseconds
	}
	if OnDeadline != nil {
		OnDeadline(deadlineErr.Phase, deadlineErr.URL, deadlineErr.MirrorMs, deadlineErr.MirrorSource)
	}
	return nil, deadlineErr
}

// DeadlineError is a catalog fetch that used up TimeoutCatalogMs or TimeoutCatalogMirrorMs.
type DeadlineError struct {
	Phase         string
	URL           string
	CatalogMs     int
	CatalogSource string
	MirrorMs      int
	MirrorSource  string
	Verbose       bool
	Err           error
}

func (e *DeadlineError) Error() string {
	msg := fmt.Sprintf(
		"failed to fetch version manifests from any server (TimeoutCatalogMs %dms, %s; TimeoutCatalogMirrorMs %dms, %s)",
		e.CatalogMs, e.CatalogSource, e.MirrorMs, e.MirrorSource,
	)
	if e.Verbose {
		msg = fmt.Sprintf("%s phase=%s url=%s", msg, e.Phase, e.URL)
	}
	if e.Err != nil {
		return msg + ": " + e.Err.Error()
	}
	return msg
}

func (e *DeadlineError) Unwrap() error {
	return e.Err
}

// Required index.tab columns. Positions are resolved from the header row so
// Node can append or reorder columns without breaking LTS/npm resolution
// (nodejs/nodejs-dist-indexer#122).
var indexTabRequiredColumns = []string{"version", "date", "npm", "lts", "security"}

func indexTabColumnMap(headerLine string) (map[string]int, error) {
	cols := strings.Split(headerLine, "\t")
	out := make(map[string]int, len(cols))
	for i, raw := range cols {
		name := strings.ToLower(strings.TrimSpace(raw))
		if name == "" {
			continue
		}
		if _, exists := out[name]; exists {
			return nil, fmt.Errorf("index.tab header has duplicate column %q", name)
		}
		out[name] = i
	}
	for _, need := range indexTabRequiredColumns {
		if _, ok := out[need]; !ok {
			return nil, fmt.Errorf("index.tab header missing required column %q", need)
		}
	}
	return out, nil
}

func parseIndexTab(content []byte, filter map[string]bool) ([][]string, error) {
	versions := [][]string{}
	rows := strings.Split(string(content), "\n")

	var col map[string]int
	for _, row := range rows {
		row = strings.TrimSpace(row)
		if row == "" {
			continue
		}

		if col == nil {
			mapped, err := indexTabColumnMap(row)
			if err != nil {
				return nil, err
			}
			col = mapped
			continue
		}

		cols := strings.Split(row, "\t")
		need := 0
		for _, name := range indexTabRequiredColumns {
			if col[name] > need {
				need = col[name]
			}
		}
		if len(cols) <= need {
			continue
		}

		cell := func(name string) string {
			return strings.TrimSpace(cols[col[name]])
		}

		version := strings.TrimPrefix(cell("version"), "v")
		if version == "" {
			continue
		}
		major := strings.Split(version, ".")[0]
		if filter != nil {
			if _, ok := filter[major]; !ok {
				continue
			}
		}

		releaseDate := cell("date")
		npmVersion := strings.TrimPrefix(cell("npm"), "v")
		lts := strings.TrimPrefix(cell("lts"), "-")
		security := strings.TrimPrefix(cell("security"), "-")

		versions = append(versions, []string{version, releaseDate, npmVersion, lts, security})
	}

	if col == nil {
		return nil, fmt.Errorf("index.tab is empty")
	}
	return versions, nil
}
