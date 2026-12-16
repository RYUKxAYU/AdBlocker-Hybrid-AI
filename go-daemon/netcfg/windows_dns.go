package netcfg

import (
	"fmt"
	"io"
	"os/exec"
	"strings"
)

// CommandRunner abstracts OS command execution so tests never run live netsh commands.
type CommandRunner interface {
	Run(name string, args ...string) ([]byte, error)
}

type execRunner struct{}

func (execRunner) Run(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).CombinedOutput()
}

// Manager safely configures Windows adapter DNS settings via netsh and guarantees
// DHCP restoration on exit. When DryRun is true, no live system commands are executed.
type Manager struct {
	DryRun bool
	Runner CommandRunner
	Logger io.Writer
}

// NewManager creates a Windows DNS configuration manager.
func NewManager(dryRun bool, runner CommandRunner, logger io.Writer) *Manager {
	if runner == nil {
		runner = execRunner{}
	}
	if logger == nil {
		logger = io.Discard
	}
	return &Manager{
		DryRun: dryRun,
		Runner: runner,
		Logger: logger,
	}
}

// SetLocalDNS points the specified Windows network adapter at 127.0.0.1.
func (m *Manager) SetLocalDNS(adapter string) error {
	if strings.TrimSpace(adapter) == "" {
		adapter = "Wi-Fi"
	}
	args := []string{
		"interface", "ip", "set", "dns",
		fmt.Sprintf("name=%s", adapter),
		"static", "127.0.0.1",
	}
	if m.DryRun {
		fmt.Fprintf(m.Logger, "[netcfg][dry-run] netsh %s\n", strings.Join(args, " "))
		return nil
	}
	out, err := m.Runner.Run("netsh", args...)
	if err != nil {
		return fmt.Errorf("netsh SetLocalDNS failed (%s): %w", strings.TrimSpace(string(out)), err)
	}
	return nil
}

// RestoreDHCP restores automatic DHCP DNS configuration on the specified adapter.
func (m *Manager) RestoreDHCP(adapter string) error {
	if strings.TrimSpace(adapter) == "" {
		adapter = "Wi-Fi"
	}
	args := []string{
		"interface", "ip", "set", "dns",
		fmt.Sprintf("name=%s", adapter),
		"dhcp",
	}
	if m.DryRun {
		fmt.Fprintf(m.Logger, "[netcfg][dry-run] netsh %s\n", strings.Join(args, " "))
		return nil
	}
	out, err := m.Runner.Run("netsh", args...)
	if err != nil {
		return fmt.Errorf("netsh RestoreDHCP failed (%s): %w", strings.TrimSpace(string(out)), err)
	}
	return nil
}
