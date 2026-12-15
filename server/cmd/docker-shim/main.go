package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

func readBrokerToken() string {
	if p := strings.TrimSpace(os.Getenv("ARS0N_BROKER_TOKEN_FILE")); p != "" {
		if b, err := os.ReadFile(p); err == nil && strings.TrimSpace(string(b)) != "" {
			return strings.TrimSpace(string(b))
		}
	}
	if b, err := os.ReadFile("/run/secrets/ars0n_broker_token"); err == nil && strings.TrimSpace(string(b)) != "" {
		return strings.TrimSpace(string(b))
	}
	return strings.TrimSpace(os.Getenv("ARS0N_BROKER_TOKEN"))
}

func hasInteractiveFlag(args []string) bool {
	for _, a := range args {
		if a == "-i" || a == "--interactive" {
			return true
		}
	}
	return false
}

func main() {
	args := os.Args[1:]
	if len(args) == 1 && (args[0] == "--version" || args[0] == "-v") {
		fmt.Println("Ars0n Docker Broker Client 2.0.0")
		os.Exit(0)
	}

	brokerURL := strings.TrimRight(strings.TrimSpace(os.Getenv("ARS0N_BROKER_URL")), "/")
	if brokerURL == "" {
		brokerURL = "http://docker-broker:23750"
	}
	token := readBrokerToken()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if len(args) >= 3 && args[0] == "cp" {
		os.Exit(runCopy(ctx, brokerURL, token, args[1], args[2]))
	}
	os.Exit(runExec(ctx, brokerURL, token, args))
}

func runCopy(ctx context.Context, brokerURL, token, src, dst string) int {
	srcColon := strings.IndexByte(src, ':')
	dstColon := strings.IndexByte(dst, ':')

	payload := map[string]string{}
	var localDst string

	switch {
	case dstColon > 0 && srcColon < 0:
		raw, err := os.ReadFile(src)
		if err != nil {
			fmt.Fprintf(os.Stderr, "docker-shim cp: cannot read %s: %v\n", src, err)
			return 1
		}
		payload["direction"] = "to_container"
		payload["container"] = dst[:dstColon]
		payload["container_path"] = dst[dstColon+1:]
		payload["data_b64"] = base64.StdEncoding.EncodeToString(raw)

	case srcColon > 0 && dstColon < 0:
		payload["direction"] = "from_container"
		payload["container"] = src[:srcColon]
		payload["container_path"] = src[srcColon+1:]
		localDst = dst

	default:
		fmt.Fprintln(os.Stderr, "docker-shim cp: requires one local path and one container:path")
		return 1
	}

	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, brokerURL+"/v1/cp", bytes.NewReader(body))
	if err != nil {
		fmt.Fprintf(os.Stderr, "docker-shim cp: %v\n", err)
		return 1
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "docker-shim cp broker error: %v\n", err)
		return 1
	}
	defer resp.Body.Close()

	var out struct {
		ExitCode  int    `json:"exit_code"`
		DataB64   string `json:"data_b64"`
		StderrB64 string `json:"stderr_b64"`
		Message   string `json:"message"`
		Error     string `json:"error"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "docker-shim cp denied (%d): %s %s\n", resp.StatusCode, out.Error, out.Message)
		return 1
	}
	if out.StderrB64 != "" {
		if sb, derr := base64.StdEncoding.DecodeString(out.StderrB64); derr == nil {
			_, _ = os.Stderr.Write(sb)
		}
	}
	if out.ExitCode == 0 && localDst != "" {
		raw, derr := base64.StdEncoding.DecodeString(out.DataB64)
		if derr != nil {
			fmt.Fprintf(os.Stderr, "docker-shim cp decode failed: %v\n", derr)
			return 1
		}
		if werr := os.WriteFile(localDst, raw, 0600); werr != nil {
			fmt.Fprintf(os.Stderr, "docker-shim cp write failed: %v\n", werr)
			return 1
		}
	}
	return out.ExitCode
}

func runExec(ctx context.Context, brokerURL, token string, args []string) int {
	var stdinB64 string
	if hasInteractiveFlag(args) {
		if raw, err := io.ReadAll(io.LimitReader(os.Stdin, 32<<20)); err == nil && len(raw) > 0 {
			stdinB64 = base64.StdEncoding.EncodeToString(raw)
		}
	}
	body, _ := json.Marshal(map[string]interface{}{
		"args":      args,
		"stdin_b64": stdinB64,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, brokerURL+"/v1/exec", bytes.NewReader(body))
	if err != nil {
		fmt.Fprintf(os.Stderr, "docker-shim: %v\n", err)
		return 1
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "docker-shim broker error: %v\n", err)
		return 1
	}
	defer resp.Body.Close()

	var out struct {
		ExitCode  int    `json:"exit_code"`
		StdoutB64 string `json:"stdout_b64"`
		StderrB64 string `json:"stderr_b64"`
		Error     string `json:"error"`
		Message   string `json:"message"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "docker-shim denied (%d): %s %s\n", resp.StatusCode, out.Error, out.Message)
		return 1
	}
	if out.StdoutB64 != "" {
		if b, derr := base64.StdEncoding.DecodeString(out.StdoutB64); derr == nil {
			_, _ = os.Stdout.Write(b)
		}
	}
	if out.StderrB64 != "" {
		if b, derr := base64.StdEncoding.DecodeString(out.StderrB64); derr == nil {
			_, _ = os.Stderr.Write(b)
		}
	}
	return out.ExitCode
}
