package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

const (
	dockerSocket      = "/var/run/docker.sock"
	defaultListenAddr = ":23750"
	maxExecBodyBytes  = 64 << 20 // 64 MiB max stdin/file transfer
)

var brokerTokenHash [32]byte

func loadBrokerToken() error {
	secretFile := strings.TrimSpace(os.Getenv("ARS0N_BROKER_TOKEN_FILE"))
	if secretFile == "" {
		secretFile = "/run/secrets/ars0n_broker_token"
	}
	if raw, err := os.ReadFile(secretFile); err == nil {
		tok := strings.TrimSpace(string(raw))
		if len(tok) >= 16 {
			brokerTokenHash = sha256.Sum256([]byte(tok))
			log.Printf("[BROKER] Loaded shared token from %s", secretFile)
			return nil
		}
	}
	if tok := strings.TrimSpace(os.Getenv("ARS0N_BROKER_TOKEN")); len(tok) >= 16 {
		brokerTokenHash = sha256.Sum256([]byte(tok))
		log.Printf("[BROKER] Loaded shared token from ARS0N_BROKER_TOKEN")
		return nil
	}
	return errors.New("ARS0N_BROKER_TOKEN (min 16 chars) or /run/secrets/ars0n_broker_token is required")
}

func checkAuth(r *http.Request) bool {
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authz) <= 7 || !strings.EqualFold(authz[:7], "Bearer ") {
		return false
	}
	cand := sha256.Sum256([]byte(strings.TrimSpace(authz[7:])))
	return subtle.ConstantTimeCompare(cand[:], brokerTokenHash[:]) == 1
}

// checkDockerSocket returns why the Docker socket cannot be used, or nil.
func checkDockerSocket(path string) error {
	conn, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		return err
	}
	return conn.Close()
}

func writeJSON(w http.ResponseWriter, status int, payload interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func verifyContainerHasScanLabel(ctx context.Context, containerID string) error {
	out, err := exec.CommandContext(ctx, "docker", "inspect", "--format", `{{index .Config.Labels "ars0n.scan_id"}}`, containerID).Output()
	if err != nil {
		return errors.New("failed inspecting container label before removal")
	}
	if strings.TrimSpace(string(out)) == "" {
		return errors.New("container does not carry ars0n.scan_id label")
	}
	return nil
}

// ensureScannerContainerRunning checks whether an allowlisted scanner container is running and
// starts it automatically if stopped (for example after a host reboot or light-profile startup).
// Only docker compose can create a container, so a missing one gets an error that says how.
func ensureScannerContainerRunning(ctx context.Context, container string) error {
	if container == "" || !isAllowedScannerContainer(container) {
		return nil
	}
	checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(checkCtx, "docker", "inspect", "--format", "{{.State.Running}}", container).Output()
	if err != nil {
		return inspectProblem(container, err)
	}
	if strings.TrimSpace(string(out)) == "true" {
		return nil
	}
	log.Printf("[BROKER] Auto-starting stopped scanner container %s", container)
	startCtx, startCancel := context.WithTimeout(ctx, 20*time.Second)
	defer startCancel()
	if startOut, serr := exec.CommandContext(startCtx, "docker", "start", container).CombinedOutput(); serr != nil {
		return errors.New("failed auto-starting scanner container " + container + ": " + strings.TrimSpace(string(startOut)))
	}
	// Briefly confirm running state before exec so sleep-infinity entrypoint is ready.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		st, ierr := exec.CommandContext(startCtx, "docker", "inspect", "--format", "{{.State.Running}}", container).Output()
		if ierr == nil && strings.TrimSpace(string(st)) == "true" {
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return nil
}

// inspectProblem explains a failed docker inspect. Anything but a missing container is left to the
// docker exec that follows, which reports the exact daemon error.
func inspectProblem(container string, err error) error {
	var ee *exec.ExitError
	if !errors.As(err, &ee) || !strings.Contains(strings.ToLower(string(ee.Stderr)), "no such object") {
		return nil
	}
	return errors.New("the container " + container + " does not exist. Create it with: docker compose --profile full up --no-start")
}

func handleExec(w http.ResponseWriter, r *http.Request) {
	if !checkAuth(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxExecBodyBytes)
	var req struct {
		Args     []string `json:"args"`
		StdinB64 string   `json:"stdin_b64"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}

	vc, err := ValidateDockerCommand(req.Args)
	if err != nil {
		log.Printf("[BROKER][DENY] %v (args=%v)", err, req.Args)
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "policy_denied", "message": err.Error()})
		return
	}

	for _, cid := range vc.RequireScanLabelOnIDs {
		if lerr := verifyContainerHasScanLabel(r.Context(), cid); lerr != nil {
			log.Printf("[BROKER][DENY] label check failed for %s: %v", cid, lerr)
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "policy_denied", "message": lerr.Error()})
			return
		}
	}

	if vc.TargetContainer != "" {
		if aerr := ensureScannerContainerRunning(r.Context(), vc.TargetContainer); aerr != nil {
			log.Printf("[BROKER][WARN] %v", aerr)
			writeCommandFailure(w, r, aerr.Error())
			return
		}
	}

	var stdinBytes []byte
	if req.StdinB64 != "" {
		var derr error
		stdinBytes, derr = base64.StdEncoding.DecodeString(req.StdinB64)
		if derr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_stdin_b64"})
			return
		}
	}

	release, aerr := acquireToolSlot(r.Context(), vc.Args)
	if aerr != nil {
		return // The caller went away while waiting for a free slot.
	}
	defer release()

	cmd := dockerCommand(r.Context(), vc.Args...)
	if len(stdinBytes) > 0 {
		cmd.Stdin = bytes.NewReader(stdinBytes)
	}
	if wantsStream(r) {
		streamCommand(w, cmd)
		return
	}
	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	exitCode, startErr := exitCodeOf(cmd.Run())
	if startErr != nil && stderrBuf.Len() == 0 {
		stderrBuf.WriteString(startErr.Error())
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"exit_code":  exitCode,
		"stdout_b64": base64.StdEncoding.EncodeToString(stdoutBuf.Bytes()),
		"stderr_b64": base64.StdEncoding.EncodeToString(stderrBuf.Bytes()),
	})
}

func handleCopy(w http.ResponseWriter, r *http.Request) {
	if !checkAuth(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxExecBodyBytes)
	var req struct {
		Direction     string `json:"direction"` // to_container | from_container
		Container     string `json:"container"`
		ContainerPath string `json:"container_path"`
		DataB64       string `json:"data_b64"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	if err := ValidateCopyTarget(req.Container, req.ContainerPath); err != nil {
		log.Printf("[BROKER][DENY] cp %s:%s -> %v", req.Container, req.ContainerPath, err)
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "policy_denied", "message": err.Error()})
		return
	}

	if aerr := ensureScannerContainerRunning(r.Context(), req.Container); aerr != nil {
		log.Printf("[BROKER][WARN] %v", aerr)
		writeCommandFailure(w, r, aerr.Error())
		return
	}

	switch req.Direction {
	case "to_container":
		raw, derr := base64.StdEncoding.DecodeString(req.DataB64)
		if derr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_data_b64"})
			return
		}
		var stderrBuf bytes.Buffer
		cmd := dockerCommand(r.Context(), copyInArgs(req.Container, req.ContainerPath)...)
		cmd.Stdin = bytes.NewReader(raw)
		cmd.Stderr = &stderrBuf
		if cerr := cmd.Run(); cerr != nil {
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"exit_code":  1,
				"stderr_b64": base64.StdEncoding.EncodeToString(stderrBuf.Bytes()),
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"exit_code": 0})

	case "from_container":
		var stdoutBuf, stderrBuf bytes.Buffer
		cmd := dockerCommand(r.Context(), copyOutArgs(req.Container, req.ContainerPath)...)
		cmd.Stdout = &stdoutBuf
		cmd.Stderr = &stderrBuf
		if cerr := cmd.Run(); cerr != nil {
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"exit_code":  1,
				"stderr_b64": base64.StdEncoding.EncodeToString(stderrBuf.Bytes()),
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"exit_code": 0,
			"data_b64":  base64.StdEncoding.EncodeToString(stdoutBuf.Bytes()),
		})

	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_direction"})
	}
}

func main() {
	if err := dropPrivileges(dockerSocket); err != nil {
		log.Fatalf("[BROKER] Startup refused, could not give up root: %v", err)
	}
	if err := checkDockerSocket(dockerSocket); err != nil {
		log.Printf("[BROKER] Cannot use the Docker socket, so no scan can run: %v", err)
	}
	if err := loadBrokerToken(); err != nil {
		log.Fatalf("[BROKER] Startup refused: %v", err)
	}
	addr := strings.TrimSpace(os.Getenv("BROKER_LISTEN_ADDR"))
	if addr == "" {
		addr = defaultListenAddr
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/healthz", func(w http.ResponseWriter, r *http.Request) {
		socket := "ok"
		if err := checkDockerSocket(dockerSocket); err != nil {
			socket = err.Error()
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "docker_socket": socket})
	})
	mux.HandleFunc("/v1/exec", handleExec)
	mux.HandleFunc("/v1/cp", handleCopy)

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Printf("[BROKER] Ars0n Docker Execution Broker listening on %s", addr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("[BROKER] Listen error: %v", err)
		}
	}()

	<-ctx.Done()
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutCtx)
	log.Println("[BROKER] Stopped cleanly")
}
