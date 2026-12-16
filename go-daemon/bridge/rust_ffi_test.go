package bridge

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestRustFFIRoundTripAndConcurrency(t *testing.T) {
	dllPath, err := ResolveDLLPath("")
	if err != nil {
		t.Skipf("filter_engine.dll not built yet: %v", err)
	}

	eng, err := Init(dllPath, "")
	if err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	defer func() {
		if err := eng.Free(); err != nil {
			t.Errorf("Free failed: %v", err)
		}
		// Double-free must be a safe no-op
		if err := eng.Free(); err != nil {
			t.Errorf("second Free failed: %v", err)
		}
	}()

	// 1. Blocked ad domain
	res, err := eng.Check("https://stats.g.doubleclick.net/r/collect", "https://example.com/", "script")
	if err != nil {
		t.Fatalf("Check blocked domain returned error: %v", err)
	}
	if !res.Blocked {
		t.Fatalf("expected doubleclick.net to be blocked, got %+v", res)
	}

	// 2. Exception/allowlist rule
	exc, err := eng.Check("https://allowed.doubleclick.net/safe.js", "https://example.com/", "script")
	if err != nil {
		t.Fatalf("Check exception domain returned error: %v", err)
	}
	if exc.Blocked || exc.Category != "exception" {
		t.Fatalf("expected allowed.doubleclick.net exception, got %+v", exc)
	}

	// 3. Clean domain allowed
	clean, err := eng.Check("https://golang.org/doc", "", "main_frame")
	if err != nil {
		t.Fatalf("Check clean domain returned error: %v", err)
	}
	if clean.Blocked {
		t.Fatalf("expected golang.org to be allowed, got %+v", clean)
	}

	// 4. Parallel goroutines reading while hot-reloading custom rules
	tmpDir := t.TempDir()
	customRules := filepath.Join(tmpDir, "custom.txt")
	if err := os.WriteFile(customRules, []byte("||parallel-test.ad^\n0.0.0.0 sinkhole.test\n"), 0o600); err != nil {
		t.Fatalf("write temp rules: %v", err)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 32)
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				if _, err := eng.Check("doubleclick.net", "", "dns"); err != nil {
					errCh <- err
					return
				}
				if _, err := eng.Check("sinkhole.test", "", "dns"); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}

	if err := eng.Reload(customRules); err != nil {
		t.Fatalf("Reload(customRules) failed: %v", err)
	}
	if err := eng.Reload(filepath.Join(tmpDir, "missing.txt")); err == nil {
		t.Fatalf("expected Reload with missing path to return error")
	}

	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatalf("concurrent Check error: %v", e)
	}

	// Verify reloaded rule is active and missing reload preserved rules
	reloaded, err := eng.Check("sinkhole.test", "", "dns")
	if err != nil {
		t.Fatalf("Check reloaded rule returned error: %v", err)
	}
	if !reloaded.Blocked {
		t.Fatalf("expected sinkhole.test to be blocked after reload, got %+v", reloaded)
	}

	// Restore default rules
	if err := eng.Reload(""); err != nil {
		t.Fatalf("Reload default rules failed: %v", err)
	}
}
