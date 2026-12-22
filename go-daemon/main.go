package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/RYUKxAYU/AdBlocker-Hybrid-AI/go-daemon/bridge"
	"github.com/RYUKxAYU/AdBlocker-Hybrid-AI/go-daemon/dns"
	"github.com/RYUKxAYU/AdBlocker-Hybrid-AI/go-daemon/ipc"
	"github.com/RYUKxAYU/AdBlocker-Hybrid-AI/go-daemon/netcfg"
)

func resolveDefaultRulesDir(explicit string) string {
	if strings.TrimSpace(explicit) != "" {
		return explicit
	}
	if exe, err := os.Executable(); err == nil {
		candidate := filepath.Join(filepath.Dir(exe), "rules")
		if info, statErr := os.Stat(candidate); statErr == nil && info.IsDir() {
			return candidate
		}
	}
	return "rules"
}

func main() {
	dryRun := flag.Bool("dry-run", false, "Never execute live netsh DNS modifications")
	selfTest := flag.Bool("self-test", false, "Run end-to-end DLL, DNS sinkhole, IPC, and dry-run netsh verification")
	nativeMessaging := flag.Bool("native-messaging", false, "Run Chrome/Edge Native Messaging host loop over stdin/stdout")
	dnsAddr := flag.String("dns-addr", "127.0.0.1:53", "UDP listen address for DNS sinkhole")
	upstream := flag.String("upstream", "1.1.1.1:53", "Upstream DNS resolver address")
	rulesPath := flag.String("rules", "", "Optional path to filter rules file or directory")
	dllPath := flag.String("dll", "", "Optional explicit path to filter_engine.dll")
	adapter := flag.String("adapter", "Wi-Fi", "Windows network adapter name for DNS configuration")
	flag.Parse()

	// Chrome/Edge invoke native messaging hosts with a `chrome-extension://...` positional argument.
	autoNative := *nativeMessaging
	for _, arg := range flag.Args() {
		if strings.HasPrefix(arg, "chrome-extension://") || strings.HasPrefix(arg, "extension://") {
			autoNative = true
			break
		}
	}

	if *selfTest {
		if !*dryRun {
			fmt.Fprintln(os.Stderr, "[safety] forcing --dry-run during --self-test")
			*dryRun = true
		}
		if err := runSelfTest(*dllPath, *rulesPath, *adapter); err != nil {
			fmt.Fprintf(os.Stderr, "[self-test] FAILED: %v\n", err)
			os.Exit(1)
		}
		fmt.Fprintln(os.Stderr, "[self-test] ALL CHECKS PASSED")
		return
	}

	effectiveRules := *rulesPath
	if autoNative && effectiveRules == "" {
		if candidate := resolveDefaultRulesDir(""); candidate != "" {
			if _, statErr := os.Stat(candidate); statErr == nil {
				effectiveRules = candidate
			}
		}
	}

	eng, err := bridge.Init(*dllPath, effectiveRules)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[daemon] failed to initialize filter_engine.dll: %v\n", err)
		os.Exit(1)
	}
	defer func() {
		_ = eng.Free()
	}()

	if autoNative {
		host := ipc.NewNativeHost(eng, nil, *dryRun, os.Stderr)
		host.RulesDir = resolveDefaultRulesDir(effectiveRules)
		if err := host.Serve(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "[ipc] native host exited with error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	netMgr := netcfg.NewManager(*dryRun, nil, os.Stderr)
	sinkhole := dns.NewSinkholeServer(*dnsAddr, *upstream, eng, os.Stderr)

	boundAddr, err := sinkhole.Start()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[daemon] DNS sinkhole startup error: %v\n", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "[daemon] DNS sinkhole listening on %s (upstream=%s, dry-run=%v)\n", boundAddr, *upstream, *dryRun)

	if err := netMgr.SetLocalDNS(*adapter); err != nil {
		fmt.Fprintf(os.Stderr, "[daemon] warning: SetLocalDNS failed: %v\n", err)
	}
	// Guaranteed DHCP restoration on normal exit or signal interruption.
	defer func() {
		if err := netMgr.RestoreDHCP(*adapter); err != nil {
			fmt.Fprintf(os.Stderr, "[daemon] warning: RestoreDHCP failed: %v\n", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = sinkhole.Shutdown(ctx)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	sig := <-sigCh
	fmt.Fprintf(os.Stderr, "[daemon] received signal %v, restoring DHCP DNS and shutting down...\n", sig)
}

func runSelfTest(dllPath, rulesPath, adapter string) error {
	// 1. Load Rust filter_engine.dll via syscall.NewLazyDLL (no cgo)
	eng, err := bridge.Init(dllPath, rulesPath)
	if err != nil {
		return fmt.Errorf("DLL init failed: %w", err)
	}
	defer func() { _ = eng.Free() }()

	blockedRes, err := eng.Check("https://stats.g.doubleclick.net/r/collect", "https://example.com/", "script")
	if err != nil || !blockedRes.Blocked {
		return fmt.Errorf("expected doubleclick.net blocked, got res=%+v err=%v", blockedRes, err)
	}
	allowedRes, err := eng.Check("https://allowed.doubleclick.net/safe.js", "https://example.com/", "script")
	if err != nil || allowedRes.Blocked {
		return fmt.Errorf("expected allowed.doubleclick.net allowed via exception, got res=%+v err=%v", allowedRes, err)
	}
	if err := eng.Reload(rulesPath); err != nil {
		return fmt.Errorf("reload_rules failed: %w", err)
	}
	dnrTemp := filepath.Join(os.TempDir(), "hybrid_adblocker_selftest_dnr.json")
	defer func() { _ = os.Remove(dnrTemp) }()
	if err := eng.ExportDNR(dnrTemp); err != nil {
		return fmt.Errorf("export_dnr_ruleset failed: %w", err)
	}
	fmt.Fprintln(os.Stderr, "[self-test] 1/4 Rust FFI (init, check_url, exception, reload_rules, export_dnr_ruleset, free_string): OK")

	// 2. UDP DNS sinkhole test on an unprivileged ephemeral loopback port
	srv := dns.NewSinkholeServer("127.0.0.1:0", "1.1.1.1:53", eng, os.Stderr)
	addr, err := srv.Start()
	if err != nil {
		return fmt.Errorf("DNS sinkhole start failed: %w", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	client := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}
	q := new(mdns.Msg)
	q.SetQuestion("doubleclick.net.", mdns.TypeA)
	resp, _, err := client.Exchange(q, addr)
	if err != nil {
		return fmt.Errorf("DNS sinkhole query failed: %w", err)
	}
	if resp.Rcode != mdns.RcodeNameError {
		return fmt.Errorf("expected NXDOMAIN (Rcode=%d), got Rcode=%d", mdns.RcodeNameError, resp.Rcode)
	}
	if len(resp.Answer) != 0 {
		return fmt.Errorf("expected 0 answer records for NXDOMAIN, got %d", len(resp.Answer))
	}
	fmt.Fprintf(os.Stderr, "[self-test] 2/4 UDP DNS Sinkhole (%s -> NXDOMAIN 60s TTL): OK\n", addr)

	// 3. Native Messaging length-prefixed JSON round-trip over in-memory buffers
	host := ipc.NewNativeHost(eng, srv.Stats, true, os.Stderr)
	var inBuf, outBuf bytes.Buffer
	if err := ipc.WriteMessage(&inBuf, []byte(`{"id":"st-1","type":"check_url","payload":{"url":"https://ads.example.com/banner.js","resource_type":"script"}}`)); err != nil {
		return fmt.Errorf("IPC write failed: %w", err)
	}
	if err := ipc.WriteMessage(&inBuf, []byte(`{"id":"st-2","type":"get_stats","payload":{}}`)); err != nil {
		return fmt.Errorf("IPC write stats failed: %w", err)
	}
	if err := host.Serve(&inBuf, &outBuf); err != nil {
		return fmt.Errorf("IPC serve failed: %w", err)
	}

	raw1, err := ipc.ReadMessage(&outBuf)
	if err != nil {
		return fmt.Errorf("IPC read 1 failed: %w", err)
	}
	var r1 map[string]interface{}
	if err := json.Unmarshal(raw1, &r1); err != nil || r1["ok"] != true {
		return fmt.Errorf("unexpected IPC response 1: %s (err=%v)", string(raw1), err)
	}
	raw2, err := ipc.ReadMessage(&outBuf)
	if err != nil {
		return fmt.Errorf("IPC read 2 failed: %w", err)
	}
	var r2 map[string]interface{}
	if err := json.Unmarshal(raw2, &r2); err != nil || r2["ok"] != true {
		return fmt.Errorf("unexpected IPC response 2: %s (err=%v)", string(raw2), err)
	}
	fmt.Fprintln(os.Stderr, "[self-test] 3/4 Native Messaging IPC framing & JSON schema: OK")

	// 4. Windows netsh dry-run safety verification
	netMgr := netcfg.NewManager(true, nil, os.Stderr)
	if err := netMgr.SetLocalDNS(adapter); err != nil {
		return fmt.Errorf("netcfg dry-run SetLocalDNS failed: %w", err)
	}
	if err := netMgr.RestoreDHCP(adapter); err != nil {
		return fmt.Errorf("netcfg dry-run RestoreDHCP failed: %w", err)
	}
	fmt.Fprintln(os.Stderr, "[self-test] 4/4 Windows DNS netsh --dry-run & DHCP restore path: OK")
	return nil
}
