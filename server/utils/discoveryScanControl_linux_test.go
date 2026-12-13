//go:build linux

package utils

import (
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Linux only by build constraint rather than a runtime skip: the kill script walks /proc, which exists
// only on Linux, and a runtime skip would be one more unmeasured call site for the skip pin in
// triageNotMeasured_test.go. CI and every tool container are Linux, so this always runs there.

// The kill script, run for real: it must stop a process whose argv carries the marker, leave one
// that does not, and not kill its own shell before it has counted.
func TestDiscoveryKillScriptStopsOnlyTheMarkedProcess(t *testing.T) {
	marker := "discovery-kill-test-" + time.Now().Format("150405.000000000")
	// "sleep 60; :" rather than "sleep 60": a single command can be exec'd in place of the shell,
	// which would drop the marker (the shell's $0) from the process's argv and test nothing.
	target := exec.Command("sh", "-c", "sleep 60; :", marker)
	bystander := exec.Command("sh", "-c", "sleep 60; :", "unrelated-"+marker[:9])
	for _, c := range []*exec.Cmd{target, bystander} {
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
	}
	defer bystander.Process.Kill()
	defer target.Process.Kill()

	out, err := exec.Command("sh", "-c", discoveryKillScript, "_", marker).Output()
	if err != nil {
		t.Fatalf("kill script failed: %v", err)
	}
	if n, err := parseKillCount(string(out)); err != nil || n != 1 {
		t.Fatalf("kill script reported %q, want exactly 1 process stopped", strings.TrimSpace(string(out)))
	}

	done := make(chan error, 1)
	go func() { done <- target.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the marked process was still running 5s after the kill script reported it stopped")
	}
	// Signal 0 delivers nothing and fails only if the process is gone.
	if err := bystander.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("the unmarked process was stopped too: %v", err)
	}
}
