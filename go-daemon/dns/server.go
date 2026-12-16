package dns

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/RYUKxAYU/AdBlocker-Hybrid-AI/go-daemon/bridge"
)

// Stats holds atomic counters for the UDP DNS sinkhole.
type Stats struct {
	Queries uint64
	Blocked uint64
}

// SinkholeServer listens on UDP, sinkholes blocked domains to 0.0.0.0 / ::,
// and forwards allowed queries to an upstream resolver (default 1.1.1.1:53).
type SinkholeServer struct {
	ListenAddr   string
	UpstreamAddr string
	Checker      bridge.FilterChecker
	Logger       io.Writer

	server  *mdns.Server
	client  *mdns.Client
	queries atomic.Uint64
	blocked atomic.Uint64
}

// NewSinkholeServer constructs a configured DNS sinkhole server.
func NewSinkholeServer(listenAddr, upstreamAddr string, checker bridge.FilterChecker, logger io.Writer) *SinkholeServer {
	if listenAddr == "" {
		listenAddr = "127.0.0.1:53"
	}
	if upstreamAddr == "" {
		upstreamAddr = "1.1.1.1:53"
	}
	if logger == nil {
		logger = io.Discard
	}
	return &SinkholeServer{
		ListenAddr:   listenAddr,
		UpstreamAddr: upstreamAddr,
		Checker:      checker,
		Logger:       logger,
		client: &mdns.Client{
			Net:     "udp",
			Timeout: 3 * time.Second,
		},
	}
}

// Start binds the UDP socket and begins serving DNS queries in the background.
// It returns the actual bound address (useful when ListenAddr uses port :0).
func (s *SinkholeServer) Start() (string, error) {
	pc, err := net.ListenPacket("udp", s.ListenAddr)
	if err != nil {
		return "", fmt.Errorf("failed to bind UDP DNS socket on %s: %w", s.ListenAddr, err)
	}

	mux := mdns.NewServeMux()
	mux.HandleFunc(".", s.handleDNS)

	started := make(chan struct{})
	srv := &mdns.Server{
		PacketConn:        pc,
		Handler:           mux,
		NotifyStartedFunc: func() { close(started) },
	}
	s.server = srv

	errCh := make(chan error, 1)
	go func() {
		if err := srv.ActivateAndServe(); err != nil {
			errCh <- err
		}
	}()

	select {
	case <-started:
		return pc.LocalAddr().String(), nil
	case err := <-errCh:
		_ = pc.Close()
		return "", fmt.Errorf("DNS server failed to start: %w", err)
	case <-time.After(3 * time.Second):
		_ = pc.Close()
		return "", fmt.Errorf("DNS server startup timed out on %s", s.ListenAddr)
	}
}

// Shutdown gracefully stops the UDP DNS server.
func (s *SinkholeServer) Shutdown(ctx context.Context) error {
	if s.server == nil {
		return nil
	}
	return s.server.ShutdownContext(ctx)
}

// Stats returns current query and block totals.
func (s *SinkholeServer) Stats() Stats {
	return Stats{
		Queries: s.queries.Load(),
		Blocked: s.blocked.Load(),
	}
}

func (s *SinkholeServer) handleDNS(w mdns.ResponseWriter, req *mdns.Msg) {
	if req == nil || len(req.Question) == 0 {
		return
	}

	s.queries.Add(1)
	q := req.Question[0]
	domain := strings.TrimSuffix(strings.ToLower(q.Name), ".")

	if s.Checker != nil && domain != "" {
		res, err := s.Checker.Check(domain, "", "dns")
		if err != nil {
			fmt.Fprintf(s.Logger, "[dns] engine check error for %s: %v\n", domain, err)
		} else if res.Blocked {
			s.blocked.Add(1)
			resp := s.buildSinkholeResponse(req, q)
			_ = w.WriteMsg(resp)
			return
		}
	}

	// Forward allowed domain upstream
	upstreamResp, _, err := s.client.Exchange(req, s.UpstreamAddr)
	if err != nil {
		fmt.Fprintf(s.Logger, "[dns] upstream lookup error for %s via %s: %v\n", domain, s.UpstreamAddr, err)
		fail := new(mdns.Msg)
		fail.SetRcode(req, mdns.RcodeServerFailure)
		_ = w.WriteMsg(fail)
		return
	}
	upstreamResp.Id = req.Id
	_ = w.WriteMsg(upstreamResp)
}

func (s *SinkholeServer) buildSinkholeResponse(req *mdns.Msg, q mdns.Question) *mdns.Msg {
	resp := new(mdns.Msg)
	resp.SetReply(req)
	resp.Authoritative = true
	resp.RecursionAvailable = true

	switch q.Qtype {
	case mdns.TypeA:
		resp.Answer = append(resp.Answer, &mdns.A{
			Hdr: mdns.RR_Header{
				Name:   q.Name,
				Rrtype: mdns.TypeA,
				Class:  mdns.ClassINET,
				Ttl:    60,
			},
			A: net.IPv4zero,
		})
	case mdns.TypeAAAA:
		resp.Answer = append(resp.Answer, &mdns.AAAA{
			Hdr: mdns.RR_Header{
				Name:   q.Name,
				Rrtype: mdns.TypeAAAA,
				Class:  mdns.ClassINET,
				Ttl:    60,
			},
			AAAA: net.IPv6unspecified,
		})
	default:
		resp.SetRcode(req, mdns.RcodeNameError)
	}
	return resp
}
