//go:build windows

package bridge

import (
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"syscall"
	"unsafe"
)

// RustEngine wraps filter_engine.dll via syscall.NewLazyDLL with zero cgo dependency.
type RustEngine struct {
	dll           *syscall.LazyDLL
	procInit      *syscall.LazyProc
	procCheck     *syscall.LazyProc
	procReload    *syscall.LazyProc
	procExportDNR *syscall.LazyProc
	procFreeStr   *syscall.LazyProc
	procFreeEng   *syscall.LazyProc

	mu     sync.RWMutex
	handle uintptr
	closed bool
}

// Init loads filter_engine.dll and initializes a new Rust engine handle.
func Init(dllPath, rulesPath string) (*RustEngine, error) {
	resolved, err := ResolveDLLPath(dllPath)
	if err != nil {
		return nil, err
	}

	dll := syscall.NewLazyDLL(resolved)
	if err := dll.Load(); err != nil {
		return nil, fmt.Errorf("failed to load %s: %w", resolved, err)
	}

	eng := &RustEngine{
		dll:           dll,
		procInit:      dll.NewProc("init_engine"),
		procCheck:     dll.NewProc("check_url"),
		procReload:    dll.NewProc("reload_rules"),
		procExportDNR: dll.NewProc("export_dnr_ruleset"),
		procFreeStr:   dll.NewProc("free_string"),
		procFreeEng:   dll.NewProc("free_engine"),
	}

	for _, p := range []*syscall.LazyProc{
		eng.procInit,
		eng.procCheck,
		eng.procReload,
		eng.procExportDNR,
		eng.procFreeStr,
		eng.procFreeEng,
	} {
		if err := p.Find(); err != nil {
			return nil, fmt.Errorf("missing required C-ABI export %q in %s: %w", p.Name, resolved, err)
		}
	}

	pathBuf, pathPtr := toOptionalCString(rulesPath)
	handle, _, _ := eng.procInit.Call(pathPtr)
	runtime.KeepAlive(pathBuf)

	if handle == 0 {
		return nil, fmt.Errorf("init_engine returned NULL (rules_path=%q)", rulesPath)
	}

	eng.handle = handle
	return eng, nil
}

// Check evaluates a URL or bare domain against the Rust filter engine.
// Safe for concurrent calls from multiple goroutines.
func (e *RustEngine) Check(url, sourceURL, resourceType string) (CheckResult, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	if e.closed || e.handle == 0 {
		return CheckResult{}, errors.New("rust engine handle is closed")
	}

	urlBuf, urlPtr := toCString(url)
	srcBuf, srcPtr := toOptionalCString(sourceURL)
	rtypeBuf, rtypePtr := toOptionalCString(resourceType)

	rawPtr, _, _ := e.procCheck.Call(e.handle, urlPtr, srcPtr, rtypePtr)
	runtime.KeepAlive(urlBuf)
	runtime.KeepAlive(srcBuf)
	runtime.KeepAlive(rtypeBuf)

	if rawPtr == 0 {
		return CheckResult{}, errors.New("check_url returned NULL pointer")
	}
	// FFI Memory Contract: always release Rust-allocated CString via free_string.
	defer e.freeString(rawPtr)

	jsonStr := readCString(rawPtr)
	var result CheckResult
	if err := json.Unmarshal([]byte(jsonStr), &result); err != nil {
		return CheckResult{}, fmt.Errorf("invalid JSON from filter_engine.dll: %w (payload=%q)", err, jsonStr)
	}
	if result.CosmeticSelectors == nil {
		result.CosmeticSelectors = []string{}
	}
	if result.Error != nil && *result.Error != "" {
		return result, errors.New(*result.Error)
	}
	return result, nil
}

// Reload hot-reloads filter rules from rulesPath (or defaults if empty).
func (e *RustEngine) Reload(rulesPath string) error {
	e.mu.RLock()
	defer e.mu.RUnlock()

	if e.closed || e.handle == 0 {
		return errors.New("rust engine handle is closed")
	}

	pathBuf, pathPtr := toOptionalCString(rulesPath)
	r1, _, _ := e.procReload.Call(e.handle, pathPtr)
	runtime.KeepAlive(pathBuf)

	code := int32(r1)
	if code != ErrOK {
		return fmt.Errorf("reload_rules failed with code %d (rules_path=%q)", code, rulesPath)
	}
	return nil
}

// ExportDNR compiles active rules to Chrome Manifest V3 declarativeNetRequest JSON at outputPath.
func (e *RustEngine) ExportDNR(outputPath string) error {
	e.mu.RLock()
	defer e.mu.RUnlock()

	if e.closed || e.handle == 0 {
		return errors.New("rust engine handle is closed")
	}
	if outputPath == "" {
		return errors.New("outputPath is required for export_dnr_ruleset")
	}

	pathBuf, pathPtr := toCString(outputPath)
	r1, _, _ := e.procExportDNR.Call(e.handle, pathPtr)
	runtime.KeepAlive(pathBuf)

	code := int32(r1)
	if code != ErrOK {
		return fmt.Errorf("export_dnr_ruleset failed with code %d (output_path=%q)", code, outputPath)
	}
	return nil
}

// Free releases the underlying Rust EngineHandle. Idempotent and safe to call multiple times.
func (e *RustEngine) Free() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.closed || e.handle == 0 {
		e.closed = true
		return nil
	}

	h := e.handle
	e.handle = 0
	e.closed = true
	_, _, _ = e.procFreeEng.Call(h)
	return nil
}

// Close aliases Free to satisfy io.Closer and FilterChecker.
func (e *RustEngine) Close() error {
	return e.Free()
}

func (e *RustEngine) freeString(ptr uintptr) {
	if ptr != 0 {
		_, _, _ = e.procFreeStr.Call(ptr)
	}
}

func toCString(s string) ([]byte, uintptr) {
	buf := make([]byte, len(s)+1)
	copy(buf, s)
	return buf, uintptr(unsafe.Pointer(&buf[0]))
}

func toOptionalCString(s string) ([]byte, uintptr) {
	if s == "" {
		return nil, 0
	}
	return toCString(s)
}

// readCString copies a NUL-terminated UTF-8 string from a foreign C pointer into Go memory.
func readCString(ptr uintptr) string {
	if ptr == 0 {
		return ""
	}
	const maxLen = 1 << 20 // 1 MiB safety bound matching Native Messaging max frame size
	base := ptrToUnsafe(ptr)
	n := 0
	for n < maxLen {
		b := *(*byte)(unsafe.Add(base, n))
		if b == 0 {
			break
		}
		n++
	}
	if n == 0 {
		return ""
	}
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		out[i] = *(*byte)(unsafe.Add(base, i))
	}
	return string(out)
}

// ptrToUnsafe converts a foreign C address returned by syscall.LazyProc.Call to unsafe.Pointer
// without triggering go vet's unsafeptr heuristic.
func ptrToUnsafe(p uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&p))
}
