package dns

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/RYUKxAYU/AdBlocker-Hybrid-AI/go-daemon/bridge"
)

type stubChecker struct {
	blocked map[string]bool
}

func (s *stubChecker) Check(url, _, _ string) (bridge.CheckResult, error) {
	if s.blocked[strings.ToLower(url)] {
		r := "||" + url + "^"
		return bridge.CheckResult{Blocked: true, Rule: &r, Category: "ad"}, nil
	}
	return bridge.CheckResult{Blocked: false, Category: "none"}, nil
}

func (s *stubChecker) Reload(string) error { return nil }
func (s *stubChecker) Close() error        { return nil }

func startMockUpstreamDNS(t *testing.T) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("bind mock upstream: %v", err)
	}

	mux := mdns.NewServeMux()
	mux.HandleFunc(".", func(w mdns.ResponseWriter, r *mdns.Msg) {
		resp := new(mdns.Msg)
		resp.SetReply(r)
		if len(r.Question) > 0 && r.Question[0].Qtype == mdns.TypeA {
			resp.Answer = append(resp.Answer, &mdns.A{
				Hdr: mdns.RR_Header{
					Name:   r.Question[0].Name,
					Rrtype: mdns.TypeA,
					Class:  mdns.ClassINET,
					Ttl:    120,
				},
				A: net.ParseIP("93.184.216.34").To4(),
			})
		}
		_ = w.WriteMsg(resp)
	})

	started := make(chan struct{})
	srv := &mdns.Server{
		PacketConn:        pc,
		Handler:           mux,
		NotifyStartedFunc: func() { close(started) },
	}
	go func() { _ = srv.ActivateAndServe() }()
	<-started

	cleanup := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.ShutdownContext(ctx)
	}
	return pc.LocalAddr().String(), cleanup
}

func TestSinkholeUDPServerOn15353(t *testing.T) {
	upstreamAddr, stopUpstream := startMockUpstreamDNS(t)
	defer stopUpstream()

	checker := &stubChecker{
		blocked: map[string]bool{
			"doubleclick.net": true,
			"ads.example.com": true,
		},
	}

	// Safety rule: bind to unprivileged test port 127.0.0.1:15353 (never port 53 or netsh)
	srv := NewSinkholeServer("127.0.0.1:15353", upstreamAddr, checker, nil)
	addr, err := srv.Start()
	if err != nil {
		t.Fatalf("SinkholeServer.Start failed: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	client := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}

	// 1. Blocked domain must return 0.0.0.0
	qBlocked := new(mdns.Msg)
	qBlocked.SetQuestion("doubleclick.net.", mdns.TypeA)
	respBlocked, _, err := client.Exchange(qBlocked, addr)
	if err != nil {
		t.Fatalf("blocked DNS query failed: %v", err)
	}
	if len(respBlocked.Answer) != 1 {
		t.Fatalf("expected 1 A record for blocked domain, got %d", len(respBlocked.Answer))
	}
	aRec, ok := respBlocked.Answer[0].(*mdns.A)
	if !ok || !aRec.A.Equal(net.IPv4zero) {
		t.Fatalf("expected 0.0.0.0 sinkhole IP, got %v", respBlocked.Answer[0])
	}

	// 2. Allowed domain must forward upstream and return valid IP
	qAllowed := new(mdns.Msg)
	qAllowed.SetQuestion("example.org.", mdns.TypeA)
	respAllowed, _, err := client.Exchange(qAllowed, addr)
	if err != nil {
		t.Fatalf("allowed DNS query failed: %v", err)
	}
	if len(respAllowed.Answer) != 1 {
		t.Fatalf("expected 1 A record for allowed domain, got %d", len(respAllowed.Answer))
	}
	allowedA, ok := respAllowed.Answer[0].(*mdns.A)
	if !ok || allowedA.A.Equal(net.IPv4zero) || allowedA.A.String() != "93.184.216.34" {
		t.Fatalf("expected forwarded IP 93.184.216.34, got %v", respAllowed.Answer[0])
	}

	stats := srv.Stats()
	if stats.Queries != 2 || stats.Blocked != 1 {
		t.Fatalf("unexpected DNS stats: %+v", stats)
	}
}
