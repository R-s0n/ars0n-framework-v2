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

const secretTokenFile = "/run/secrets/ars0n_broker_token"

// readBrokerToken looks where the broker looks, in the same order (docker/docker-broker/token.go). It
// runs for every command, so a token that the broker makes after the api has started is found too.
func readBrokerToken(secretFile string) string {
	if token := strings.TrimSpace(os.Getenv("ARS0N_BROKER_TOKEN")); token != "" {
		return token
	}
	for _, p := range []string{secretFile, strings.TrimSpace(os.Getenv("ARS0N_BROKER_TOKEN_FILE"))} {
		if p == "" {
			continue
		}
		if b, err := os.ReadFile(p); err == nil && strings.TrimSpace(string(b)) != "" {
			return strings.TrimSpace(string(b))
		}
	}
	fmt.Fprintln(os.Stderr, "docker-shim: there is no broker token yet. Check that the docker-broker container runs.")
	return ""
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
	token := readBrokerToken(secretTokenFile)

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

// maxStdinBytes is what fits in the broker's request limit once it is base64.
const maxStdinBytes = 40 << 20

// streamMediaType asks the broker for output while the tool runs. See docker/docker-broker/run.go.
const streamMediaType = "application/x-ndjson"

func runExec(ctx context.Context, brokerURL, token string, args []string) int {
	var stdinB64 string
	if hasInteractiveFlag(args) {
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, maxStdinBytes+1))
		if err != nil {
			fmt.Fprintf(os.Stderr, "docker-shim: cannot read stdin: %v\n", err)
			return 1
		}
		if len(raw) > maxStdinBytes {
			// Refused, not cut: a target list or wordlist missing its end looks like a clean scan.
			fmt.Fprintf(os.Stderr, "docker-shim: input is larger than %d MB\n", maxStdinBytes>>20)
			return 1
		}
		if len(raw) > 0 {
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
	req.Header.Set("Accept", streamMediaType)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "docker-shim broker error: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK && strings.HasPrefix(resp.Header.Get("Content-Type"), streamMediaType) {
		return copyStream(resp.Body, os.Stdout, os.Stderr)
	}

	// A broker from before streaming, or a refusal: one JSON object.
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

// copyStream writes a streamed reply out as it arrives and returns the tool's exit code. A reply that
// ends without an exit code was cut off, which is an error and not an empty success.
func copyStream(body io.Reader, stdout, stderr io.Writer) int {
	dec := json.NewDecoder(body)
	for {
		var frame struct {
			Stdout   []byte `json:"o"`
			Stderr   []byte `json:"e"`
			ExitCode *int   `json:"exit_code"`
		}
		if err := dec.Decode(&frame); err != nil {
			fmt.Fprintf(stderr, "docker-shim: the broker connection ended before the command did: %v\n", err)
			return 1
		}
		if len(frame.Stdout) > 0 {
			if _, err := stdout.Write(frame.Stdout); err != nil {
				return 1
			}
		}
		if len(frame.Stderr) > 0 {
			_, _ = stderr.Write(frame.Stderr)
		}
		if frame.ExitCode != nil {
			return *frame.ExitCode
		}
	}
}
