//go:build !windows

package bridge

import "errors"

// RustEngine stub on non-Windows hosts so unit and -race tests for dns, ipc,
// and netcfg compile and run natively without cgo. On Windows, rust_ffi.go
// loads filter_engine.dll via syscall.NewLazyDLL (CGO_ENABLED=0).
type RustEngine struct{}

// Init returns an unsupported-platform error on non-Windows hosts.
func Init(_, _ string) (*RustEngine, error) {
	return nil, errors.New("filter_engine.dll syscall.NewLazyDLL bridge is only supported on Windows")
}

func (*RustEngine) Check(_, _, _ string) (CheckResult, error) {
	return CheckResult{}, errors.New("rust engine unavailable on non-Windows host")
}

func (*RustEngine) Reload(string) error {
	return errors.New("rust engine unavailable on non-Windows host")
}

func (*RustEngine) ExportDNR(string) error {
	return errors.New("rust engine unavailable on non-Windows host")
}

func (*RustEngine) Free() error  { return nil }
func (*RustEngine) Close() error { return nil }
