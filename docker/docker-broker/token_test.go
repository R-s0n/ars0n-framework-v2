package main

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"testing"
)

func TestFirstStartMakesARandomTokenAndKeepsIt(t *testing.T) {
	noSecret := filepath.Join(t.TempDir(), "none")
	t.Setenv("ARS0N_BROKER_TOKEN", "")
	seen := map[string]bool{}
	for range 2 {
		dir := t.TempDir()
		file := filepath.Join(dir, "token")
		t.Setenv("ARS0N_BROKER_TOKEN_FILE", file)
		first, _, err := loadBrokerToken(noSecret)
		if err != nil || len(first) != 64 {
			t.Fatalf("token %q, error %v", first, err)
		}
		again, _, err := loadBrokerToken(noSecret)
		if err != nil || again != first {
			t.Errorf("a restart changed the token: %v", err)
		}
		if info, err := os.Stat(file); err != nil {
			t.Error(err)
		} else if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Errorf("others can read the token: %v", info.Mode())
		}
		if left, _ := os.ReadDir(dir); len(left) != 1 {
			t.Errorf("a temporary file was left behind: %v", left)
		}
		seen[first] = true
	}
	if len(seen) != 2 {
		t.Error("two installs got the same token")
	}
}

func TestASetTokenWins(t *testing.T) {
	dir := t.TempDir()
	secret, file := filepath.Join(dir, "secret"), filepath.Join(dir, "token")
	for path, token := range map[string]string{secret: "from-the-docker-secret", file: "from-the-generated-file"} {
		if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("ARS0N_BROKER_TOKEN_FILE", file)
	t.Setenv("ARS0N_BROKER_TOKEN", "from-the-environment")
	if got, _, err := loadBrokerToken(secret); err != nil || got != "from-the-environment" {
		t.Errorf("got %q, %v", got, err)
	}
	t.Setenv("ARS0N_BROKER_TOKEN", "")
	if got, _, err := loadBrokerToken(secret); err != nil || got != "from-the-docker-secret" {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestUnusableTokensStopTheStart(t *testing.T) {
	dir := t.TempDir()
	noSecret := filepath.Join(dir, "none")
	short := filepath.Join(dir, "short")
	if err := os.WriteFile(short, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, env := range map[string][2]string{
		"short variable": {"short", filepath.Join(dir, "unused")},
		"short file":     {"", short},
		"no such folder": {"", filepath.Join(dir, "missing", "token")},
		"nothing is set": {"", ""},
	} {
		t.Setenv("ARS0N_BROKER_TOKEN", env[0])
		t.Setenv("ARS0N_BROKER_TOKEN_FILE", env[1])
		if got, _, err := loadBrokerToken(noSecret); err == nil {
			t.Errorf("%s: started with token %q", name, got)
		}
	}
}

// A default in the public compose file is a token that everybody knows.
func TestComposeHasNoDefaultToken(t *testing.T) {
	compose, err := os.ReadFile(filepath.Join("..", "..", "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	values := regexp.MustCompile(`(?m)^\s+ARS0N_BROKER_TOKEN: *(.*?)\s*$`).FindAllSubmatch(compose, -1)
	if len(values) != 2 {
		t.Fatalf("expected the broker and the api to get ARS0N_BROKER_TOKEN, found %d", len(values))
	}
	for _, v := range values {
		if string(v[1]) != "${ARS0N_BROKER_TOKEN:-}" {
			t.Errorf("docker-compose.yml sets the token to %s", v[1])
		}
	}
}
