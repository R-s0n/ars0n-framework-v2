//go:build linux

package utils

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Linux only by build constraint rather than a runtime skip: the kill script walks /proc, which exists
// only on Linux, and a runtime skip would be one more unmeasured call site for the skip pin in
// triageNotMeasured_test.go. CI and every tool container are Linux, so this always runs there.

// The kill script, run for real. It must stop every process carrying exactly ARS0N_SCAN_ID=<id>,
// including a child that inherited it (massdns under shuffledns), and must leave alone a process
// whose scan id merely STARTS with that id, which is what a substring match would have killed.
func TestDiscoveryKillScriptStopsOnlyTheTaggedProcesses(t *testing.T) {
	id := "kill-test-" + time.Now().Format("150405.000000000")

	// A shell with a child: both carry the variable, because the environment is inherited.
	target := exec.Command("sh", "-c", "sleep 60 & wait")
	target.Env = append(os.Environ(), discoveryScanEnvVar+"="+id)
	// The bystander's id has the target's id as a prefix.
	bystander := exec.Command("sleep", "60")
	bystander.Env = append(os.Environ(), discoveryScanEnvVar+"="+id+"0")
	for _, c := range []*exec.Cmd{target, bystander} {
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
	}
	defer bystander.Process.Kill()
	defer target.Process.Kill()
	time.Sleep(300 * time.Millisecond) // let the target's shell start its child

	out, err := exec.Command("sh", "-c", discoveryKillScript, "_", discoveryScanEnvVar+"="+id).Output()
	if err != nil {
		t.Fatalf("kill script failed: %v", err)
	}
	if n, err := parseKillCount(string(out)); err != nil || n != 2 {
		t.Fatalf("kill script reported %q, want exactly 2 processes stopped (the shell and its child)",
			strings.TrimSpace(string(out)))
	}

	done := make(chan error, 1)
	go func() { done <- target.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the tagged process was still running 5s after the kill script reported it stopped")
	}
	// Signal 0 delivers nothing and fails only if the process is gone.
	if err := bystander.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("a process whose scan id only starts with the target's was stopped too: %v", err)
	}
}
