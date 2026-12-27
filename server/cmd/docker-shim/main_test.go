package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCopyStreamWritesOutputAsItComesAndReturnsTheExitCode(t *testing.T) {
	body := `{"o":"aGVs"}` + "\n" + `{"e":"d2Fybg=="}` + "\n" + `{"o":"bG8="}` + "\n" + `{"exit_code":3}` + "\n"
	var out, errOut bytes.Buffer
	if code := copyStream(strings.NewReader(body), &out, &errOut); code != 3 {
		t.Fatalf("exit code = %d, want 3", code)
	}
	if out.String() != "hello" || errOut.String() != "warn" {
		t.Fatalf("stdout = %q, stderr = %q", out.String(), errOut.String())
	}
}

func TestCopyStreamKeepsPartialOutputAndFailsWhenTheReplyIsCutOff(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := copyStream(strings.NewReader(`{"o":"aGVs"}`+"\n"), &out, &errOut); code == 0 {
		t.Fatal("a cut-off reply must not read as success")
	}
	if out.String() != "hel" {
		t.Fatalf("partial output was lost: %q", out.String())
	}
}
