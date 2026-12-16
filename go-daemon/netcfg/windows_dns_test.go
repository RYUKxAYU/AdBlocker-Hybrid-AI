package netcfg

import (
	"bytes"
	"strings"
	"testing"
)

type recordingRunner struct {
	calls [][]string
}

func (r *recordingRunner) Run(name string, args ...string) ([]byte, error) {
	entry := append([]string{name}, args...)
	r.calls = append(r.calls, entry)
	return []byte("OK"), nil
}

func TestDryRunNeverExecutesNetsh(t *testing.T) {
	rec := &recordingRunner{}
	var logBuf bytes.Buffer
	mgr := NewManager(true, rec, &logBuf)

	if err := mgr.SetLocalDNS("Wi-Fi"); err != nil {
		t.Fatalf("SetLocalDNS dry-run failed: %v", err)
	}
	if err := mgr.RestoreDHCP("Wi-Fi"); err != nil {
		t.Fatalf("RestoreDHCP dry-run failed: %v", err)
	}

	if len(rec.calls) != 0 {
		t.Fatalf("expected 0 live netsh calls in dry-run mode, got %d: %v", len(rec.calls), rec.calls)
	}
	out := logBuf.String()
	if !strings.Contains(out, "static 127.0.0.1") || !strings.Contains(out, "dhcp") {
		t.Fatalf("expected dry-run logs to describe static and dhcp netsh commands, got %q", out)
	}
}

func TestMockedLiveModeEmitsExactNetshArgs(t *testing.T) {
	rec := &recordingRunner{}
	mgr := NewManager(false, rec, nil)

	if err := mgr.SetLocalDNS("Ethernet"); err != nil {
		t.Fatalf("SetLocalDNS mocked failed: %v", err)
	}
	if err := mgr.RestoreDHCP("Ethernet"); err != nil {
		t.Fatalf("RestoreDHCP mocked failed: %v", err)
	}

	if len(rec.calls) != 2 {
		t.Fatalf("expected 2 mocked netsh calls, got %d", len(rec.calls))
	}
	setCmd := strings.Join(rec.calls[0], " ")
	restoreCmd := strings.Join(rec.calls[1], " ")

	if setCmd != "netsh interface ip set dns name=Ethernet static 127.0.0.1" {
		t.Fatalf("unexpected set command: %q", setCmd)
	}
	if restoreCmd != "netsh interface ip set dns name=Ethernet dhcp" {
		t.Fatalf("unexpected restore command: %q", restoreCmd)
	}
}
