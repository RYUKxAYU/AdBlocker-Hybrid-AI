package ipc

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/RYUKxAYU/AdBlocker-Hybrid-AI/go-daemon/bridge"
	"github.com/RYUKxAYU/AdBlocker-Hybrid-AI/go-daemon/dns"
)

type mockChecker struct {
	mu           sync.RWMutex
	reloaded     atomic.Int32
	exported     atomic.Int32
	lastReloaded string
	learned      map[string]bool
}

func (m *mockChecker) Check(url, _, _ string) (bridge.CheckResult, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if url == "https://doubleclick.net/ad.js" {
		rule := "||doubleclick.net^"
		return bridge.CheckResult{
			Blocked:           true,
			Rule:              &rule,
			Category:          "ad",
			CosmeticSelectors: []string{".ad-banner"},
		}, nil
	}
	for dom := range m.learned {
		if strings.Contains(strings.ToLower(url), dom) {
			rule := "||" + dom + "^"
			return bridge.CheckResult{
				Blocked:           true,
				Rule:              &rule,
				Category:          "ad",
				CosmeticSelectors: []string{},
			}, nil
		}
	}
	return bridge.CheckResult{
		Blocked:           false,
		Category:          "none",
		CosmeticSelectors: []string{},
	}, nil
}

func (m *mockChecker) Reload(rulesPath string) error {
	m.reloaded.Add(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastReloaded = rulesPath
	if m.learned == nil {
		m.learned = make(map[string]bool)
	}
	if rulesPath != "" {
		if data, err := os.ReadFile(filepath.Join(rulesPath, "learned_rules.txt")); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "||") && strings.HasSuffix(trimmed, "^") {
					dom := strings.TrimSuffix(strings.TrimPrefix(trimmed, "||"), "^")
					if !bridge.IsProtectedDomain(dom) {
						m.learned[dom] = true
					}
				}
			}
		}
	}
	return nil
}

func (m *mockChecker) ExportDNR(outputPath string) error {
	m.exported.Add(1)
	m.mu.RLock()
	var rules []map[string]interface{}
	id := 1
	for dom := range m.learned {
		rules = append(rules, map[string]interface{}{
			"id":       id,
			"priority": 1,
			"action":   map[string]string{"type": "block"},
			"condition": map[string]interface{}{
				"urlFilter":     "||" + dom + "^",
				"resourceTypes": []string{"script", "xmlhttprequest", "ping"},
			},
		})
		id++
	}
	m.mu.RUnlock()

	raw, err := json.Marshal(rules)
	if err != nil {
		return err
	}
	return os.WriteFile(outputPath, raw, 0o644)
}

func (m *mockChecker) Close() error { return nil }

func TestNativeHostFramedIOPipes(t *testing.T) {
	checker := &mockChecker{}
	host := NewNativeHost(checker, func() dns.Stats {
		return dns.Stats{Queries: 10, Blocked: 4}
	}, true, nil)

	var inBuf bytes.Buffer
	messages := []string{
		`{"id":"req-1","type":"ping","payload":{}}`,
		`{"id":"req-2","type":"check_url","payload":{"url":"https://doubleclick.net/ad.js","source_url":"https://example.com","resource_type":"script"}}`,
		`{"id":"req-3","type":"reload_rules","payload":{"rules_path":""}}`,
		`{"id":"req-4","type":"get_stats","payload":{}}`,
		`{"id":"req-5","type":"unknown_op","payload":{}}`,
	}
	for _, msg := range messages {
		if err := WriteMessage(&inBuf, []byte(msg)); err != nil {
			t.Fatalf("WriteMessage failed: %v", err)
		}
	}

	var outBuf bytes.Buffer
	if err := host.Serve(&inBuf, &outBuf); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}

	var responses []map[string]interface{}
	for {
		raw, err := ReadMessage(&outBuf)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("ReadMessage failed: %v", err)
		}
		var obj map[string]interface{}
		if err := json.Unmarshal(raw, &obj); err != nil {
			t.Fatalf("unmarshal response failed: %v", err)
		}
		responses = append(responses, obj)
	}

	if len(responses) != len(messages) {
		t.Fatalf("expected %d responses, got %d", len(messages), len(responses))
	}

	// Verify ping
	if responses[0]["id"] != "req-1" || responses[0]["ok"] != true {
		t.Fatalf("unexpected ping response: %+v", responses[0])
	}

	// Verify check_url blocked
	checkPayload := responses[1]["payload"].(map[string]interface{})
	if responses[1]["id"] != "req-2" || checkPayload["blocked"] != true || checkPayload["category"] != "ad" {
		t.Fatalf("unexpected check_url response: %+v", responses[1])
	}

	// Verify reload_rules
	if responses[2]["id"] != "req-3" || responses[2]["ok"] != true || checker.reloaded.Load() != 1 {
		t.Fatalf("unexpected reload_rules response: %+v (reloaded=%d)", responses[2], checker.reloaded.Load())
	}

	// Verify get_stats
	statsPayload := responses[3]["payload"].(map[string]interface{})
	if statsPayload["dns_queries"].(float64) != 10 || statsPayload["ipc_blocked"].(float64) != 1 {
		t.Fatalf("unexpected get_stats payload: %+v", statsPayload)
	}

	// Verify unsupported type returns structured error
	if responses[4]["id"] != "req-5" || responses[4]["ok"] != false || responses[4]["error"] == nil {
		t.Fatalf("expected error response for unknown_op, got %+v", responses[4])
	}
}

func TestAsyncLearnDomainAndHotReload(t *testing.T) {
	tmpRulesDir := t.TempDir()
	learnedPath := filepath.Join(tmpRulesDir, "learned_rules.txt")
	dnrPath := filepath.Join(tmpRulesDir, "dnr_rules.json")
	if err := os.WriteFile(learnedPath, []byte("! auto-learned rules\n"), 0o644); err != nil {
		t.Fatalf("seed learned_rules.txt: %v", err)
	}

	checker := &mockChecker{}
	host := NewNativeHost(checker, nil, true, nil)
	host.RulesDir = tmpRulesDir
	host.LearnedRulesPath = learnedPath
	host.DNRRulesPath = dnrPath

	// Run concurrent Check readers (simulating active DNS traffic) during LEARN_DOMAIN + Reload
	stopReaders := make(chan struct{})
	var readerWg sync.WaitGroup
	for i := 0; i < 4; i++ {
		readerWg.Add(1)
		go func() {
			defer readerWg.Done()
			for {
				select {
				case <-stopReaders:
					return
				default:
					_, _ = checker.Check("https://beacon.newtracker.test/collect", "", "dns")
					_, _ = checker.Check("https://googlevideo.com/videoplayback", "", "dns")
				}
			}
		}()
	}

	var inBuf bytes.Buffer
	ipcMessages := []string{
		`{"type":"LEARN_DOMAIN","domain":"beacon.newtracker.test"}`,
		`{"type":"LEARN_DOMAIN","domain":"googlevideo.com"}`,
		`{"type":"LEARN_DOMAIN","domain":"rr3---sn-test.googlevideo.com"}`,
		`{"type":"LEARN_DOMAIN","domain":"www.youtube.com"}`,
		// Duplicate tracker must be deduplicated cleanly
		`{"type":"LEARN_DOMAIN","domain":"beacon.newtracker.test"}`,
		`{"id":"ping-after","type":"ping","payload":{}}`,
	}
	for _, msg := range ipcMessages {
		if err := WriteMessage(&inBuf, []byte(msg)); err != nil {
			t.Fatalf("WriteMessage failed: %v", err)
		}
	}

	var outBuf bytes.Buffer
	if err := host.Serve(&inBuf, &outBuf); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}

	close(stopReaders)
	readerWg.Wait()

	// Collect all emitted IPC frames
	var dnrUpdates []map[string]interface{}
	var pingSeen bool
	for {
		raw, err := ReadMessage(&outBuf)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("ReadMessage failed: %v", err)
		}
		var obj map[string]interface{}
		if err := json.Unmarshal(raw, &obj); err != nil {
			t.Fatalf("unmarshal frame failed: %v", err)
		}
		if obj["type"] == "DNR_UPDATED" {
			dnrUpdates = append(dnrUpdates, obj)
		} else if obj["type"] == "ping" && obj["id"] == "ping-after" {
			pingSeen = true
		}
	}

	if !pingSeen {
		t.Fatalf("expected non-blocked ping response alongside LEARN_DOMAIN processing")
	}
	if len(dnrUpdates) != 1 {
		t.Fatalf("expected exactly 1 DNR_UPDATED notification (deduped tracker, rejected protected), got %d: %+v", len(dnrUpdates), dnrUpdates)
	}
	if dnrUpdates[0]["domain"] != "beacon.newtracker.test" {
		t.Fatalf("expected DNR_UPDATED for beacon.newtracker.test, got %+v", dnrUpdates[0])
	}

	// Verify learned_rules.txt contents
	learnedBytes, err := os.ReadFile(learnedPath)
	if err != nil {
		t.Fatalf("read learned_rules.txt failed: %v", err)
	}
	learnedText := string(learnedBytes)
	if strings.Count(learnedText, "||beacon.newtracker.test^") != 1 {
		t.Fatalf("expected exactly one learned entry for beacon.newtracker.test, got:\n%s", learnedText)
	}
	for _, forbidden := range []string{"googlevideo.com", "youtube.com"} {
		if strings.Contains(learnedText, forbidden) {
			t.Fatalf("protected domain %q must NEVER be written to learned_rules.txt, got:\n%s", forbidden, learnedText)
		}
	}

	// Verify Reload and ExportDNR were called and newly learned domain is now blocked
	if checker.reloaded.Load() != 1 || checker.exported.Load() != 1 {
		t.Fatalf("expected 1 reload and 1 DNR export, got reload=%d export=%d", checker.reloaded.Load(), checker.exported.Load())
	}
	res, err := checker.Check("https://beacon.newtracker.test/stats", "", "dns")
	if err != nil || !res.Blocked {
		t.Fatalf("expected beacon.newtracker.test to be blocked after hot-reload, got res=%+v err=%v", res, err)
	}
	if _, err := os.Stat(dnrPath); err != nil {
		t.Fatalf("expected exported DNR JSON at %s: %v", dnrPath, err)
	}
}
