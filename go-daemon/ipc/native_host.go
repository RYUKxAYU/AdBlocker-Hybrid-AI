package ipc

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	"github.com/RYUKxAYU/AdBlocker-Hybrid-AI/go-daemon/bridge"
	"github.com/RYUKxAYU/AdBlocker-Hybrid-AI/go-daemon/dns"
)

// MaxMessageSize enforces Chromium's 1 MiB Native Messaging frame limit.
const MaxMessageSize = 1 << 20

const HostVersion = "0.1.0"

// Request matches the Chrome Native Messaging request envelope in CONTRACT.md.
type Request struct {
	ID      string          `json:"id"`
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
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

// StatsProvider supplies live DNS metrics for get_stats IPC calls.
type StatsProvider func() dns.Stats

// NativeHost processes length-prefixed JSON messages over stdin/stdout (or mock pipes).
type NativeHost struct {
	Checker     bridge.FilterChecker
	DNSStats    StatsProvider
	DryRun      bool
	EngineReady bool
	Logger      io.Writer

	writeMu    sync.Mutex
	ipcChecks  atomic.Uint64
	ipcBlocked atomic.Uint64
}

// NewNativeHost creates a Native Messaging handler with stderr/discard logging.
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

// Serve runs the blocking Native Messaging loop until EOF or transport error.
func (h *NativeHost) Serve(r io.Reader, w io.Writer) error {
	for {
		raw, err := ReadMessage(r)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}

		resp := h.HandleRaw(raw)
		encoded, err := json.Marshal(resp)
		if err != nil {
			fmt.Fprintf(h.Logger, "[ipc] marshal error: %v\n", err)
			continue
		}

		h.writeMu.Lock()
		writeErr := WriteMessage(w, encoded)
		h.writeMu.Unlock()
		if writeErr != nil {
			return writeErr
		}
	}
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
				"dns_queries":  dnsStats.Queries,
				"dns_blocked":  dnsStats.Blocked,
				"ipc_checks":   h.ipcChecks.Load(),
				"ipc_blocked":  h.ipcBlocked.Load(),
				"dry_run":      h.DryRun,
				"engine_ready": h.EngineReady,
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
