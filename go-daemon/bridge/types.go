package bridge

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// Status codes matching CONTRACT.md.
const (
	ErrOK            = 0
	ErrInvalidHandle = -1
	ErrInvalidUTF8   = -2
	ErrIOOrParse     = -3
	ErrLockPoisoned  = -4
	ErrPanic         = -99
)

// ProtectedDomains lists core domains (and all of their subdomains) that MUST NEVER
// be wildcard-blocked or auto-learned into blocklists, DNS sinkholes, or DNR rules.
var ProtectedDomains = []string{
	"googlevideo.com",
	"youtube.com",
	"ytimg.com",
	"googleapis.com",
}

// CheckResult matches the JSON payload returned by filter_engine.dll::check_url.
type CheckResult struct {
	Blocked           bool     `json:"blocked"`
	Rule              *string  `json:"rule"`
	Category          string   `json:"category"`
	CosmeticSelectors []string `json:"cosmetic_selectors"`
	Error             *string  `json:"error"`
}

// FilterChecker is the abstraction shared by the DNS sinkhole, Native Messaging host, and tests.
type FilterChecker interface {
	Check(url, sourceURL, resourceType string) (CheckResult, error)
	Reload(rulesPath string) error
	ExportDNR(outputPath string) error
	Close() error
}

// IsProtectedDomain returns true if host matches any protected domain or its subdomains.
func IsProtectedDomain(host string) bool {
	normalized := normalizeHost(host)
	if normalized == "" {
		return false
	}
	for _, protected := range ProtectedDomains {
		if normalized == protected || strings.HasSuffix(normalized, "."+protected) {
			return true
		}
	}
	return false
}

// NormalizeCandidateDomain validates and normalizes an incoming auto-learn domain candidate.
// Returns (normalizedDomain, true) only for valid, non-local, non-IP, non-protected hostnames.
func NormalizeCandidateDomain(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}

	host := trimmed
	if strings.Contains(trimmed, "://") {
		if parsed, err := url.Parse(trimmed); err == nil && parsed.Hostname() != "" {
			host = parsed.Hostname()
		} else {
			return "", false
		}
	} else {
		if idx := strings.IndexAny(host, "/?#"); idx >= 0 {
			host = host[:idx]
		}
		if colon := strings.LastIndex(host, ":"); colon >= 0 {
			host = host[:colon]
		}
	}

	host = normalizeHost(host)
	if host == "" || len(host) > 253 || !strings.Contains(host, ".") {
		return "", false
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") {
		return "", false
	}
	if net.ParseIP(host) != nil {
		return "", false
	}
	if IsProtectedDomain(host) {
		return "", false
	}

	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return "", false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", false
			}
		}
	}
	return host, true
}

func normalizeHost(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	s = strings.TrimPrefix(s, ".")
	s = strings.TrimSuffix(s, ".")
	return s
}

// ResolveDLLPath locates filter_engine.dll checking explicit path, executable directory,
// current working directory, and the sibling rust-engine release target directory.
func ResolveDLLPath(explicit string) (string, error) {
	if explicit != "" {
		if _, err := os.Stat(explicit); err != nil {
			return "", fmt.Errorf("filter_engine.dll not found at %q: %w", explicit, err)
		}
		return explicit, nil
	}

	var candidates []string
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "filter_engine.dll"))
	}
	candidates = append(candidates,
		"filter_engine.dll",
		filepath.Join("..", "filter_engine.dll"),
		filepath.Join("..", "rust-engine", "target", "release", "filter_engine.dll"),
		filepath.Join("..", "..", "rust-engine", "target", "release", "filter_engine.dll"),
	)

	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			abs, absErr := filepath.Abs(c)
			if absErr == nil {
				return abs, nil
			}
			return c, nil
		}
	}
	return "", errors.New("could not locate filter_engine.dll in executable, working, or rust-engine release directories")
}
