package utils

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	defaultBrokerBaseURL  = "http://docker-broker:23750"
	brokerSecretTokenPath = "/run/secrets/ars0n_broker_token"
	brokerStreamMediaType = "application/x-ndjson"
)

// CustomToolsEnabled returns true ONLY when ARS0N_CUSTOM_TOOLS=1.
// If missing or any other value, all custom-tool routes answer 404.
func CustomToolsEnabled() bool {
	return strings.TrimSpace(os.Getenv("ARS0N_CUSTOM_TOOLS")) == "1"
}

type BrokerPullResult struct {
	Image       string   `json:"image"`
	PinnedImage string   `json:"pinned_image"`
	Digest      string   `json:"digest"`
	Registry    string   `json:"registry"`
	SizeBytes   int64    `json:"size_bytes"`
	Platform    string   `json:"platform"`
	Entrypoint  []string `json:"entrypoint"`
	Command     []string `json:"command"`
}

type BrokerCustomRunReq struct {
	ScanID  string   `json:"scan_id"`
	Image   string   `json:"image"`
	Program string   `json:"program,omitempty"`
	Args    []string `json:"args"`
	FileB64 string   `json:"file_b64,omitempty"`
	Seconds int      `json:"seconds"`
}

type brokerStreamFrame struct {
	Stdout   []byte `json:"o,omitempty"`
	Stderr   []byte `json:"e,omitempty"`
	ExitCode *int   `json:"exit_code,omitempty"`
}

// Overridable hooks for deterministic unit and database tests without live Docker pulls.
var (
	brokerCustomPullFunc = defaultBrokerCustomPull
	brokerCustomRunFunc  = defaultBrokerCustomRun
)

// SetBrokerCustomHooksForTest swaps the broker pull/run clients during tests and returns a restorer.
func SetBrokerCustomHooksForTest(
	pullFn func(ctx context.Context, image string) (*BrokerPullResult, error),
	runFn func(ctx context.Context, req BrokerCustomRunReq, onOut, onErr func([]byte)) (int, error),
) func() {
	prevPull := brokerCustomPullFunc
	prevRun := brokerCustomRunFunc
	if pullFn != nil {
		brokerCustomPullFunc = pullFn
	}
	if runFn != nil {
		brokerCustomRunFunc = runFn
	}
	return func() {
		brokerCustomPullFunc = prevPull
		brokerCustomRunFunc = prevRun
	}
}

func brokerBaseURL() string {
	u := strings.TrimRight(strings.TrimSpace(os.Getenv("ARS0N_BROKER_URL")), "/")
	if u == "" {
		return defaultBrokerBaseURL
	}
	return u
}

func readBrokerAPIToken() string {
	if tok := strings.TrimSpace(os.Getenv("ARS0N_BROKER_TOKEN")); tok != "" {
		return tok
	}
	if raw, err := os.ReadFile(brokerSecretTokenPath); err == nil {
		if tok := strings.TrimSpace(string(raw)); tok != "" {
			return tok
		}
	}
	if f := strings.TrimSpace(os.Getenv("ARS0N_BROKER_TOKEN_FILE")); f != "" {
		if raw, err := os.ReadFile(f); err == nil {
			if tok := strings.TrimSpace(string(raw)); tok != "" {
				return tok
			}
		}
	}
	return ""
}

func defaultBrokerCustomPull(ctx context.Context, image string) (*BrokerPullResult, error) {
	body, err := json.Marshal(map[string]string{"image": image})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, brokerBaseURL()+"/v1/custom/pull", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if tok := readBrokerAPIToken(); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	client := &http.Client{Timeout: 10*time.Minute + 30*time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("could not reach docker-broker: %w", err)
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusNotFound {
		return nil, errors.New("custom tools are turned off in docker-broker (ARS0N_CUSTOM_TOOLS is not set)")
	}
	if resp.StatusCode != http.StatusOK {
		var errBody struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		if json.Unmarshal(raw, &errBody) == nil && errBody.Message != "" {
			return nil, errors.New(errBody.Message)
		}
		return nil, fmt.Errorf("image lookup failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	var out BrokerPullResult
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("invalid broker lookup response: %w", err)
	}
	return &out, nil
}

func defaultBrokerCustomRun(
	ctx context.Context,
	reqPayload BrokerCustomRunReq,
	onOut func([]byte),
	onErr func([]byte),
) (int, error) {
	body, err := json.Marshal(reqPayload)
	if err != nil {
		return 1, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, brokerBaseURL()+"/v1/custom/run", bytes.NewReader(body))
	if err != nil {
		return 1, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", brokerStreamMediaType)
	if tok := readBrokerAPIToken(); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	// No http.Client.Timeout because ctx enforces the tool's time limit and cancellation.
	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		return 1, fmt.Errorf("could not reach docker-broker: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return 1, errors.New("custom tools are turned off in docker-broker (ARS0N_CUSTOM_TOOLS is not set)")
	}
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		var errBody struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(raw, &errBody) == nil && errBody.Message != "" {
			return 1, errors.New(errBody.Message)
		}
		return 1, fmt.Errorf("tool run refused (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	if strings.HasPrefix(resp.Header.Get("Content-Type"), brokerStreamMediaType) {
		dec := json.NewDecoder(resp.Body)
		for {
			var frame brokerStreamFrame
			if derr := dec.Decode(&frame); derr != nil {
				if errors.Is(derr, io.EOF) {
					return 1, errors.New("tool output stream ended before an exit code arrived")
				}
				return 1, derr
			}
			if len(frame.Stdout) > 0 && onOut != nil {
				onOut(frame.Stdout)
			}
			if len(frame.Stderr) > 0 && onErr != nil {
				onErr(frame.Stderr)
			}
			if frame.ExitCode != nil {
				return *frame.ExitCode, nil
			}
		}
	}

	// Fallback for non-streaming JSON replies.
	var reply struct {
		ExitCode  int    `json:"exit_code"`
		StdoutB64 string `json:"stdout_b64"`
		StderrB64 string `json:"stderr_b64"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&reply); err != nil {
		return 1, err
	}
	if reply.StdoutB64 != "" && onOut != nil {
		if b, derr := base64.StdEncoding.DecodeString(reply.StdoutB64); derr == nil && len(b) > 0 {
			onOut(b)
		}
	}
	if reply.StderrB64 != "" && onErr != nil {
		if b, derr := base64.StdEncoding.DecodeString(reply.StderrB64); derr == nil && len(b) > 0 {
			onErr(b)
		}
	}
	return reply.ExitCode, nil
}
