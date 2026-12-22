package ipc

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/RYUKxAYU/AdBlocker-Hybrid-AI/go-daemon/bridge"
	"github.com/RYUKxAYU/AdBlocker-Hybrid-AI/go-daemon/dns"
)

// MaxMessageSize enforces Chromium's 1 MiB Native Messaging frame limit.
const MaxMessageSize = 1 << 20

// maxInlineDNRPayload caps inline DNR JSON attached to DNR_UPDATED frames safely below 1 MiB.
const maxInlineDNRPayload = 768 * 1024

const HostVersion = "0.2.0"

// LearnQueueCapacity is the buffered channel size for async LEARN_DOMAIN ingestion.
const LearnQueueCapacity = 256

// Request matches the Chrome Native Messaging request envelope in CONTRACT.md,
// plus top-level Domain for fire-and-forget LEARN_DOMAIN messages.
type Request struct {
	ID      string          `json:"id,omitempty"`
	Type    string          `json:"type"`
	Domain  string          `json:"domain,omitempty"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// Response matches the Chrome Native Messaging response envelope in CONTRACT.md.
type Response struct {
	ID      string      `json:"id"`
	OK      bool        `json:"ok"`
	Type    string      `json:"type"`
	Payload interface{} `json:"payload"`
	Error   *string     `json:"error"`
}

type checkURLPayload struct {
	URL          string `json:"url"`
	SourceURL    string `json:"source_url"`
	ResourceType string `json:"resource_type"`
}

type reloadRulesPayload struct {
	RulesPath string `json:"rules_path"`
}

type learnDomainPayload struct {
	Domain string `json:"domain"`
}

// StatsProvider supplies live DNS metrics for get_stats IPC calls.
type StatsProvider func() dns.Stats

// NativeHost processes length-prefixed JSON messages over stdin/stdout (or mock pipes).
type NativeHost struct {
	Checker          bridge.FilterChecker
	DNSStats         StatsProvider
	DryRun           bool
	EngineReady      bool
	Logger           io.Writer
	RulesDir         string
	LearnedRulesPath string
	DNRRulesPath     string

	learnCh      chan string
	learnFileMu  sync.Mutex
	writeMu      sync.Mutex
	ipcChecks    atomic.Uint64
	ipcBlocked   atomic.Uint64
	learnedCount atomic.Uint64
}

// NewNativeHost creates a Native Messaging handler with stderr/discard logging
// and an asynchronous buffered channel (256) for LEARN_DOMAIN telemetry.
func NewNativeHost(checker bridge.FilterChecker, dnsStats StatsProvider, dryRun bool, logger io.Writer) *NativeHost {
	if logger == nil {
		logger = io.Discard
	}
	return &NativeHost{
		Checker:     checker,
		DNSStats:    dnsStats,
		DryRun:      dryRun,
		EngineReady: checker != nil,
		Logger:      logger,
		learnCh:     make(chan string, LearnQueueCapacity),
	}
}

// ReadMessage reads a single 4-byte little-endian length-prefixed JSON frame.
func ReadMessage(r io.Reader) ([]byte, error) {
	var length uint32
	if err := binary.Read(r, binary.LittleEndian, &length); err != nil {
		return nil, err
	}
	if length == 0 {
		return nil, errors.New("empty native messaging frame")
	}
	if length > MaxMessageSize {
		return nil, fmt.Errorf("native messaging frame exceeds max size: %d > %d", length, MaxMessageSize)
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// WriteMessage writes a single 4-byte little-endian length-prefixed JSON frame.
func WriteMessage(w io.Writer, payload []byte) error {
	if len(payload) > MaxMessageSize {
		return fmt.Errorf("response exceeds max native messaging size: %d > %d", len(payload), MaxMessageSize)
	}
	var hdr [4]byte
	binary.LittleEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

// Serve runs the blocking Native Messaging loop until EOF or transport error,
// while running an async background worker for LEARN_DOMAIN updates.
func (h *NativeHost) Serve(r io.Reader, w io.Writer) error {
	if h.learnCh == nil {
		h.learnCh = make(chan string, LearnQueueCapacity)
	}

	stopWorker := make(chan struct{})
	var workerWg sync.WaitGroup
	workerWg.Add(1)
	go func() {
		defer workerWg.Done()
		for {
			select {
			case candidate := <-h.learnCh:
				h.processLearnedDomain(candidate, w)
			case <-stopWorker:
				for {
					select {
					case candidate := <-h.learnCh:
						h.processLearnedDomain(candidate, w)
					default:
						return
					}
				}
			}
		}
	}()

	var loopErr error
	for {
		raw, err := ReadMessage(r)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				loopErr = err
			}
			break
		}

		if domain, ok := extractLearnDomainMessage(raw); ok {
			h.enqueueLearnDomain(domain)
			continue
		}

		resp := h.HandleRaw(raw)
		encoded, err := json.Marshal(resp)
		if err != nil {
			fmt.Fprintf(h.Logger, "[ipc] marshal error: %v\n", err)
			continue
		}

		if writeErr := h.writeFrame(w, encoded); writeErr != nil {
			loopErr = writeErr
			break
		}
	}

	close(stopWorker)
	workerWg.Wait()
	return loopErr
}

func (h *NativeHost) writeFrame(w io.Writer, payload []byte) error {
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	return WriteMessage(w, payload)
}

func extractLearnDomainMessage(raw []byte) (string, bool) {
	var req Request
	if err := json.Unmarshal(raw, &req); err != nil {
		return "", false
	}
	if !strings.EqualFold(req.Type, "LEARN_DOMAIN") {
		return "", false
	}
	domain := strings.TrimSpace(req.Domain)
	if domain == "" && len(req.Payload) > 0 {
		var p learnDomainPayload
		if err := json.Unmarshal(req.Payload, &p); err == nil {
			domain = strings.TrimSpace(p.Domain)
		}
	}
	return domain, true
}

func (h *NativeHost) enqueueLearnDomain(domain string) bool {
	if h.learnCh == nil {
		return false
	}
	select {
	case h.learnCh <- domain:
		return true
	default:
		fmt.Fprintf(h.Logger, "[ipc] learn queue full, dropping candidate %q\n", domain)
		return false
	}
}

func (h *NativeHost) resolveLearnPaths() (rulesDir, learnedPath, dnrPath string) {
	rulesDir = strings.TrimSpace(h.RulesDir)
	if rulesDir == "" {
		if h.LearnedRulesPath != "" {
			rulesDir = filepath.Dir(h.LearnedRulesPath)
		} else {
			rulesDir = "rules"
		}
	}
	learnedPath = strings.TrimSpace(h.LearnedRulesPath)
	if learnedPath == "" {
		learnedPath = filepath.Join(rulesDir, "learned_rules.txt")
	}
	dnrPath = strings.TrimSpace(h.DNRRulesPath)
	if dnrPath == "" {
		dnrPath = filepath.Join(rulesDir, "dnr_rules.json")
	}
	return rulesDir, learnedPath, dnrPath
}

func (h *NativeHost) processLearnedDomain(rawDomain string, w io.Writer) {
	domain, valid := bridge.NormalizeCandidateDomain(rawDomain)
	if !valid {
		fmt.Fprintf(h.Logger, "[ipc] rejected candidate domain %q (invalid or protected)\n", rawDomain)
		return
	}

	rulesDir, learnedPath, dnrPath := h.resolveLearnPaths()

	h.learnFileMu.Lock()
	added, err := appendUniqueLearnedRule(learnedPath, domain)
	if err != nil {
		h.learnFileMu.Unlock()
		fmt.Fprintf(h.Logger, "[ipc] failed to update %s for %q: %v\n", learnedPath, domain, err)
		return
	}
	if !added {
		h.learnFileMu.Unlock()
		return
	}

	if h.Checker != nil {
		if err := h.Checker.Reload(rulesDir); err != nil {
			h.learnFileMu.Unlock()
			fmt.Fprintf(h.Logger, "[ipc] hot-reload after learning %q failed: %v\n", domain, err)
			return
		}
		if err := h.Checker.ExportDNR(dnrPath); err != nil {
			fmt.Fprintf(h.Logger, "[ipc] warning: export_dnr_ruleset to %s failed: %v\n", dnrPath, err)
		}
	}

	var inlineRules json.RawMessage
	if data, readErr := os.ReadFile(dnrPath); readErr == nil && len(data) > 0 && len(data) <= maxInlineDNRPayload && json.Valid(data) {
		inlineRules = json.RawMessage(data)
	}
	h.learnFileMu.Unlock()

	h.learnedCount.Add(1)

	payload := map[string]interface{}{
		"domain":   domain,
		"dnr_path": dnrPath,
	}
	if len(inlineRules) > 0 {
		payload["rules"] = inlineRules
	}

	notification := map[string]interface{}{
		"type":    "DNR_UPDATED",
		"ok":      true,
		"domain":  domain,
		"payload": payload,
	}
	encoded, err := json.Marshal(notification)
	if err != nil {
		fmt.Fprintf(h.Logger, "[ipc] failed to marshal DNR_UPDATED: %v\n", err)
		return
	}
	if w != nil {
		if err := h.writeFrame(w, encoded); err != nil {
			fmt.Fprintf(h.Logger, "[ipc] failed to send DNR_UPDATED notification: %v\n", err)
		}
	}
}

func appendUniqueLearnedRule(learnedPath, domain string) (bool, error) {
	if err := os.MkdirAll(filepath.Dir(learnedPath), 0o755); err != nil {
		return false, err
	}

	ruleLine := "||" + domain + "^"
	if f, err := os.Open(learnedPath); err == nil {
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := strings.TrimSpace(strings.ToLower(scanner.Text()))
			if line == "" || strings.HasPrefix(line, "!") || strings.HasPrefix(line, "#") {
				continue
			}
			if line == ruleLine || line == domain {
				_ = f.Close()
				return false, nil
			}
		}
		_ = f.Close()
	}

	f, err := os.OpenFile(learnedPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()

	if _, err := fmt.Fprintf(f, "%s\n", ruleLine); err != nil {
		return false, err
	}
	return true, nil
}

// HandleRaw parses a JSON request and returns a structured CONTRACT.md response envelope.
func (h *NativeHost) HandleRaw(raw []byte) Response {
	var req Request
	if err := json.Unmarshal(raw, &req); err != nil {
		return errorResponse("", fmt.Sprintf("invalid JSON request: %v", err))
	}

	switch req.Type {
	case "ping":
		return Response{
			ID:   req.ID,
			OK:   true,
			Type: "ping",
			Payload: map[string]interface{}{
				"pong":    true,
				"version": HostVersion,
			},
			Error: nil,
		}

	case "check_url":
		if h.Checker == nil {
			return errorResponse(req.ID, "filter engine is not initialized")
		}
		var p checkURLPayload
		if len(req.Payload) > 0 {
			if err := json.Unmarshal(req.Payload, &p); err != nil {
				return errorResponse(req.ID, fmt.Sprintf("invalid check_url payload: %v", err))
			}
		}
		if p.URL == "" {
			return errorResponse(req.ID, "payload.url is required")
		}

		h.ipcChecks.Add(1)
		res, err := h.Checker.Check(p.URL, p.SourceURL, p.ResourceType)
		if err != nil {
			return errorResponse(req.ID, err.Error())
		}
		if res.Blocked {
			h.ipcBlocked.Add(1)
		}
		selectors := res.CosmeticSelectors
		if selectors == nil {
			selectors = []string{}
		}
		return Response{
			ID:   req.ID,
			OK:   true,
			Type: "check_url",
			Payload: map[string]interface{}{
				"blocked":            res.Blocked,
				"rule":               res.Rule,
				"category":           res.Category,
				"cosmetic_selectors": selectors,
			},
			Error: nil,
		}

	case "reload_rules":
		if h.Checker == nil {
			return errorResponse(req.ID, "filter engine is not initialized")
		}
		var p reloadRulesPayload
		if len(req.Payload) > 0 {
			if err := json.Unmarshal(req.Payload, &p); err != nil {
				return errorResponse(req.ID, fmt.Sprintf("invalid reload_rules payload: %v", err))
			}
		}
		if err := h.Checker.Reload(p.RulesPath); err != nil {
			return errorResponse(req.ID, err.Error())
		}
		return Response{
			ID:   req.ID,
			OK:   true,
			Type: "reload_rules",
			Payload: map[string]interface{}{
				"reloaded":    true,
				"status_code": bridge.ErrOK,
			},
			Error: nil,
		}

	case "LEARN_DOMAIN", "learn_domain":
		domain := strings.TrimSpace(req.Domain)
		if domain == "" && len(req.Payload) > 0 {
			var p learnDomainPayload
			if err := json.Unmarshal(req.Payload, &p); err == nil {
				domain = strings.TrimSpace(p.Domain)
			}
		}
		queued := h.enqueueLearnDomain(domain)
		return Response{
			ID:   req.ID,
			OK:   queued,
			Type: "LEARN_DOMAIN",
			Payload: map[string]interface{}{
				"queued": queued,
				"domain": domain,
			},
			Error: nil,
		}

	case "get_stats":
		var dnsStats dns.Stats
		if h.DNSStats != nil {
			dnsStats = h.DNSStats()
		}
		return Response{
			ID:   req.ID,
			OK:   true,
			Type: "get_stats",
			Payload: map[string]interface{}{
				"dns_queries":     dnsStats.Queries,
				"dns_blocked":     dnsStats.Blocked,
				"ipc_checks":      h.ipcChecks.Load(),
				"ipc_blocked":     h.ipcBlocked.Load(),
				"learned_domains": h.learnedCount.Load(),
				"dry_run":         h.DryRun,
				"engine_ready":    h.EngineReady,
			},
			Error: nil,
		}

	default:
		return errorResponse(req.ID, fmt.Sprintf("unsupported message type: %s", req.Type))
	}
}

func errorResponse(id, msg string) Response {
	return Response{
		ID:      id,
		OK:      false,
		Type:    "error",
		Payload: nil,
		Error:   &msg,
	}
}
