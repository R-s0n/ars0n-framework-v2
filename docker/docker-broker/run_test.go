package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"testing"
	"time"
)

// TestMain lets the test binary stand in for a tool: it prints, waits, prints again and exits 7.
func TestMain(m *testing.M) {
	if os.Getenv("BROKER_TEST_TOOL") == "1" {
		_, _ = os.Stdout.WriteString("first\n")
		time.Sleep(400 * time.Millisecond)
		_, _ = os.Stderr.WriteString("warning\n")
		_, _ = os.Stdout.WriteString("second\n")
		os.Exit(7)
	}
	os.Exit(m.Run())
}

func TestRunStreamedSendsOutputBeforeTheToolEnds(t *testing.T) {
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "BROKER_TEST_TOOL=1")

	var buf bytes.Buffer
	started := time.Now()
	var firstFlush time.Duration
	runStreamed(&buf, func() {
		if firstFlush == 0 {
			firstFlush = time.Since(started)
		}
	}, cmd)
	if total := time.Since(started); total-firstFlush < 300*time.Millisecond {
		t.Errorf("first output came %v before the end; it was held back", total-firstFlush)
	}

	var stdout, stderr string
	code := -1
	dec := json.NewDecoder(&buf)
	for dec.More() {
		if code != -1 {
			t.Fatal("a frame followed the exit code")
		}
		var f streamFrame
		if err := dec.Decode(&f); err != nil {
			t.Fatal(err)
		}
		stdout += string(f.Stdout)
		stderr += string(f.Stderr)
		if f.ExitCode != nil {
			code = *f.ExitCode
		}
	}
	if stdout != "first\nsecond\n" || stderr != "warning\n" || code != 7 {
		t.Fatalf("stdout=%q stderr=%q code=%d", stdout, stderr, code)
	}
}

func TestCancelNeverWaitsForAToolSlot(t *testing.T) {
	saved := toolSlots
	defer func() { toolSlots = saved }()
	toolSlots = make(chan struct{}, 1)

	release, err := acquireToolSlot(context.Background(), []string{"exec", "c", "httpx"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := acquireToolSlot(ctx, []string{"exec", "c", "nuclei"}); err == nil {
		t.Fatal("a second tool must wait while the only slot is taken")
	}
	for _, args := range [][]string{
		{"kill", "abc"}, {"rm", "-f", "abc"}, {"ps", "-q"},
		{"exec", "c", "sh", "-c", `for p in /proc/[0-9]*; do kill "$p"; done`, "_", "ARS0N_SCAN_ID=x"},
	} {
		if _, err := acquireToolSlot(context.Background(), args); err != nil {
			t.Errorf("%v waited for a slot", args)
		}
	}
	release()
	if _, err := acquireToolSlot(context.Background(), []string{"exec", "c", "nuclei"}); err != nil {
		t.Fatal("the slot was not given back")
	}
}

func TestCopyNeverUsesDockerCp(t *testing.T) {
	for _, args := range [][]string{copyInArgs("c", "/tmp/a b"), copyOutArgs("c", "/tmp/a b")} {
		if args[0] != "exec" || args[len(args)-1] != "/tmp/a b" {
			t.Errorf("copy must go through the container with the path as its own argument: %v", args)
		}
	}
}
