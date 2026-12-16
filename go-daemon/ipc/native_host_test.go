package ipc

import (
	"bytes"
	"encoding/json"
	"io"
	"testing"

	"github.com/RYUKxAYU/AdBlocker-Hybrid-AI/go-daemon/bridge"
	"github.com/RYUKxAYU/AdBlocker-Hybrid-AI/go-daemon/dns"
)

type mockChecker struct {
	reloaded int
}

func (m *mockChecker) Check(url, _, _ string) (bridge.CheckResult, error) {
	if url == "https://doubleclick.net/ad.js" {
		rule := "||doubleclick.net^"
		return bridge.CheckResult{
			Blocked:           true,
			Rule:              &rule,
			Category:          "ad",
			CosmeticSelectors: []string{".ad-banner"},
		}, nil
	}
	return bridge.CheckResult{
		Blocked:           false,
		Category:          "none",
		CosmeticSelectors: []string{},
	}, nil
}

func (m *mockChecker) Reload(string) error {
	m.reloaded++
	return nil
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
	if responses[2]["id"] != "req-3" || responses[2]["ok"] != true || checker.reloaded != 1 {
		t.Fatalf("unexpected reload_rules response: %+v (reloaded=%d)", responses[2], checker.reloaded)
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
