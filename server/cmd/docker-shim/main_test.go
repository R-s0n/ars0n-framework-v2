package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTheBrokerTokenIsFoundInTheOrderTheBrokerUses(t *testing.T) {
	dir := t.TempDir()
	secret, file := filepath.Join(dir, "secret"), filepath.Join(dir, "token")
	t.Setenv("ARS0N_BROKER_TOKEN", "")
	t.Setenv("ARS0N_BROKER_TOKEN_FILE", file)
	expect := func(want string) {
		t.Helper()
		if got := readBrokerToken(secret); got != want {
			t.Errorf("token = %q, want %q", got, want)
		}
	}
	write := func(path, token string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	expect("") // The api can be up before the broker has made the file.
	write(file, "generated")
	expect("generated")
	write(secret, "docker-secret")
	expect("docker-secret")
	t.Setenv("ARS0N_BROKER_TOKEN", "from-env")
	expect("from-env")
}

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
