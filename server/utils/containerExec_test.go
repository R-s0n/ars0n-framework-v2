package utils

import (
	"context"
	"reflect"
	"sync/atomic"
	"testing"
	"time"
)

func TestTagDockerArgsWithScanIDHandlesExecRunAndDedup(t *testing.T) {
	execArgs := []string{"docker", "exec", "-i", "ars0n-framework-v2-httpx-1", "httpx", "-u", "https://example.com"}
	tagged := TagDockerArgsWithScanID(execArgs, "scan-123")
	want := []string{"docker", "exec", "-e", "ARS0N_SCAN_ID=scan-123", "-i", "ars0n-framework-v2-httpx-1", "httpx", "-u", "https://example.com"}
	if !reflect.DeepEqual(tagged, want) {
		t.Fatalf("exec tagged = %v, want %v", tagged, want)
	}
	// Idempotent: re-tagging must not duplicate -e ARS0N_SCAN_ID.
	if again := TagDockerArgsWithScanID(tagged, "scan-123"); !reflect.DeepEqual(again, want) {
		t.Fatalf("re-tagged = %v, want %v", again, want)
	}

	runArgs := []string{"/usr/bin/docker", "run", "--rm", "caffix/amass", "enum", "-d", "example.com"}
	taggedRun := TagDockerArgsWithScanID(runArgs, "scan-456")
	wantRun := []string{"/usr/bin/docker", "run", "--label", "ars0n.scan_id=scan-456", "-e", "ARS0N_SCAN_ID=scan-456", "--rm", "caffix/amass", "enum", "-d", "example.com"}
	if !reflect.DeepEqual(taggedRun, wantRun) {
		t.Fatalf("run tagged = %v, want %v", taggedRun, wantRun)
	}
}

func TestDockerTargetFromArgs(t *testing.T) {
	cases := []struct {
		args          []string
		wantRun       bool
		wantContainer string
	}{
		{[]string{"docker", "exec", "-e", "ARS0N_SCAN_ID=1", "-i", "ars0n-framework-v2-ffuf-1", "ffuf"}, false, "ars0n-framework-v2-ffuf-1"},
		{[]string{"exec", "-w", "/app", "--user", "root", "ars0n-framework-v2-nuclei-1", "nuclei"}, false, "ars0n-framework-v2-nuclei-1"},
		{[]string{"/usr/bin/docker", "run", "--rm", "caffix/amass"}, true, ""},
		{[]string{"docker", "ps", "-q"}, false, ""},
	}
	for _, tc := range cases {
		gotRun, gotContainer := DockerTargetFromArgs(tc.args)
		if gotRun != tc.wantRun || gotContainer != tc.wantContainer {
			t.Errorf("DockerTargetFromArgs(%v) = (%v, %q), want (%v, %q)", tc.args, gotRun, gotContainer, tc.wantRun, tc.wantContainer)
		}
	}
}

func TestNewTaggedDockerCommandTriggersRemoteKillOnlyOnCancel(t *testing.T) {
	orig := remoteKillFn
	defer func() { remoteKillFn = orig }()

	var kills atomic.Int32
	killedCh := make(chan string, 2)
	remoteKillFn = func(isRun bool, container, scanID string) {
		kills.Add(1)
		killedCh <- container + ":" + scanID
	}

	// Normal completion: cleanup called before cancel -> zero remote kills.
	ctx1, cancel1 := context.WithCancel(context.Background())
	_, cleanup1 := NewTaggedDockerCommand(ctx1, "scan-ok", []string{"docker", "exec", "ars0n-framework-v2-nuclei-1", "nuclei"})
	cleanup1()
	cancel1()
	time.Sleep(25 * time.Millisecond)
	if kills.Load() != 0 {
		t.Fatalf("normal completion triggered %d remote kill(s), want 0", kills.Load())
	}

	// Cancelled while running -> triggers remote kill exactly once.
	ctx2, cancel2 := context.WithCancel(context.Background())
	_, cleanup2 := NewTaggedDockerCommand(ctx2, "scan-kill", []string{"docker", "exec", "ars0n-framework-v2-nuclei-1", "nuclei"})
	cancel2()
	select {
	case got := <-killedCh:
		if got != "ars0n-framework-v2-nuclei-1:scan-kill" {
			t.Fatalf("unexpected kill target %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for remote kill on context cancellation")
	}
	cleanup2()
	if kills.Load() != 1 {
		t.Fatalf("cancel triggered %d remote kill(s), want 1", kills.Load())
	}
}

func TestCancelAllScansForTargetCancelsAndUnregisters(t *testing.T) {
	orig := remoteKillFn
	defer func() { remoteKillFn = orig }()
	remoteKillFn = func(bool, string, string) {}

	cancelled := false
	unreg := RegisterTargetScan("target-abc", "scan-1", "ars0n-framework-v2-httpx-1", false, func() {
		cancelled = true
	})
	defer unreg()

	n := CancelAllScansForTarget("target-abc")
	if n != 1 || !cancelled {
		t.Fatalf("CancelAllScansForTarget = %d (cancelled=%v), want 1 (true)", n, cancelled)
	}
	if n2 := CancelAllScansForTarget("target-abc"); n2 != 0 {
		t.Fatalf("second CancelAllScansForTarget = %d, want 0", n2)
	}
}
