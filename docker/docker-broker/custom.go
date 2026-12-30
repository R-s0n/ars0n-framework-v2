package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	maxPullBodyBytes      = 8 << 10   // 8 KiB
	maxCustomFileBytes    = 16 << 20  // 16 MiB decoded targets file
	maxCustomArgs         = 200
	maxCustomArgBytes     = 8 << 10   // 8 KiB per argument
	maxCustomSeconds      = 21600     // 6 hours
	customPullTimeout     = 10 * time.Minute
	customCleanupTimeout  = 15 * time.Second
	defaultCustomBridge   = "br-ars0n-tools"
	defaultProjectName    = "ars0n-framework-v2"
	customSubnetPrefix    = "10.201."
	customSubnetFirstOct  = 50
	customSubnetLastOct   = 59
)

var (
	allowedCustomRegistries = map[string]bool{
		"docker.io": true,
		"ghcr.io":   true,
		"quay.io":   true,
	}

	customUUIDRe      = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	customProgramRe   = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,128}$`)
	customDigestRe    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	customTagRe       = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	customRepoSegRe   = regexp.MustCompile(`^[a-z0-9]+(?:[._-][a-z0-9]+)*$`)
	customPinnedImgRe = regexp.MustCompile(`^(docker\.io|ghcr\.io|quay\.io)/([a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*)@(sha256:[0-9a-f]{64})$`)

	// One pull at a time so concurrent registry pulls do not stampede disk or bandwidth.
	customPullSem = make(chan struct{}, 1)
	customNetMu   sync.Mutex

	// Overridable in unit tests so every edge case runs without needing Docker mutations.
	runDockerCmd = func(ctx context.Context, stdin io.Reader, args ...string) ([]byte, []byte, int, error) {
		cmd := dockerCommand(ctx, args...)
		if stdin != nil {
			cmd.Stdin = stdin
		}
		var stdoutBuf, stderrBuf bytes.Buffer
		cmd.Stdout = &stdoutBuf
		cmd.Stderr = &stderrBuf
		code, err := exitCodeOf(cmd.Run())
		return stdoutBuf.Bytes(), stderrBuf.Bytes(), code, err
	}

	startCustomStream = func(ctx context.Context, containerID string, cleanup func(), w http.ResponseWriter, r *http.Request) {
		cmd := dockerCommand(ctx, "start", "-a", containerID)
		if wantsStream(r) {
			streamCustomCommand(ctx, cleanup, w, cmd)
			return
		}
		var stdoutBuf, stderrBuf bytes.Buffer
		cmd.Stdout = &stdoutBuf
		cmd.Stderr = &stderrBuf
		exitCode, startErr := exitCodeOf(cmd.Run())
		cleanup()
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			exitCode = 124
			if stderrBuf.Len() > 0 && !strings.HasSuffix(stderrBuf.String(), "\n") {
				stderrBuf.WriteByte('\n')
			}
			stderrBuf.WriteString("tool reached its time limit\n")
		} else if startErr != nil && stderrBuf.Len() == 0 {
			stderrBuf.WriteString(startErr.Error())
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"exit_code":  exitCode,
			"stdout_b64": base64.StdEncoding.EncodeToString(stdoutBuf.Bytes()),
			"stderr_b64": base64.StdEncoding.EncodeToString(stderrBuf.Bytes()),
		})
	}
)

func customToolsEnabled() bool {
	return strings.TrimSpace(os.Getenv("ARS0N_CUSTOM_TOOLS")) == "1"
}

func customToolsNetworkName() string {
	if explicit := strings.TrimSpace(os.Getenv("BROKER_CUSTOM_NETWORK")); explicit != "" {
		return explicit
	}
	project := strings.TrimSpace(os.Getenv("COMPOSE_PROJECT_NAME"))
	if project == "" {
		project = defaultProjectName
	}
	return project + "_custom-tools-net"
}

func customToolsBridgeName() string {
	if explicit := strings.TrimSpace(os.Getenv("BROKER_CUSTOM_BRIDGE")); explicit != "" {
		return explicit
	}
	return defaultCustomBridge
}

func decodeStrictJSON(r io.Reader, dst interface{}) error {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing interface{}
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("unexpected trailing data in JSON body")
	}
	return nil
}

// normalizePullImage normalizes shorthand Docker Hub image references and enforces the registry allowlist.
// Allowed registries: docker.io, ghcr.io, quay.io. No ports, no IP addresses, no other hosts.
func normalizePullImage(raw string) (normalized, registry, repo, tag, digest string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 512 {
		return "", "", "", "", "", errors.New("image reference is empty or too long")
	}
	if strings.HasPrefix(s, "-") {
		return "", "", "", "", "", errors.New("image reference must not start with '-'")
	}
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return "", "", "", "", "", errors.New("image reference contains invalid characters")
		}
	}
	if strings.Contains(s, "://") {
		return "", "", "", "", "", errors.New("image reference must not include a URL scheme")
	}

	namePart := s
	if atIdx := strings.IndexByte(s, '@'); atIdx >= 0 {
		digest = s[atIdx+1:]
		namePart = s[:atIdx]
		if !customDigestRe.MatchString(digest) {
			return "", "", "", "", "", errors.New("image digest must be sha256:<64 lowercase hex>")
		}
	}
	if namePart == "" {
		return "", "", "", "", "", errors.New("missing image name")
	}

	slashIdx := strings.IndexByte(namePart, '/')
	var host, pathAndTag string
	if slashIdx < 0 {
		host = "docker.io"
		pathAndTag = "library/" + namePart
	} else {
		first := namePart[:slashIdx]
		rest := namePart[slashIdx+1:]
		if first == "" || rest == "" {
			return "", "", "", "", "", errors.New("invalid image path")
		}
		if strings.Contains(first, ":") {
			return "", "", "", "", "", errors.New("registry ports are not allowed")
		}
		trimmedHost := strings.Trim(first, "[]")
		if net.ParseIP(trimmedHost) != nil {
			return "", "", "", "", "", errors.New("IP address registries are not allowed")
		}
		if strings.Contains(first, ".") || first == "localhost" {
			host = strings.ToLower(first)
			pathAndTag = rest
		} else {
			host = "docker.io"
			pathAndTag = namePart
		}
	}

	if !allowedCustomRegistries[host] {
		return "", "", "", "", "", fmt.Errorf("registry %q is not allowed; only docker.io, ghcr.io and quay.io are permitted", host)
	}

	repoPart := pathAndTag
	if colonIdx := strings.IndexByte(pathAndTag, ':'); colonIdx >= 0 {
		repoPart = pathAndTag[:colonIdx]
		tag = pathAndTag[colonIdx+1:]
		if !customTagRe.MatchString(tag) {
			return "", "", "", "", "", errors.New("invalid image tag")
		}
	}
	if repoPart == "" {
		return "", "", "", "", "", errors.New("missing repository path")
	}
	segs := strings.Split(repoPart, "/")
	if len(segs) > 6 {
		return "", "", "", "", "", errors.New("image repository path has too many segments")
	}
	for _, seg := range segs {
		if !customRepoSegRe.MatchString(seg) {
			return "", "", "", "", "", fmt.Errorf("invalid repository segment %q", seg)
		}
	}
	if host == "docker.io" && len(segs) == 1 {
		repoPart = "library/" + repoPart
	}

	if tag == "" && digest == "" {
		tag = "latest"
	}

	normalized = host + "/" + repoPart
	if tag != "" {
		normalized += ":" + tag
	}
	if digest != "" {
		normalized += "@" + digest
	}
	return normalized, host, repoPart, tag, digest, nil
}

// validatePinnedImage enforces that /v1/custom/run only ever executes host/path@sha256:<64 hex>.
func validatePinnedImage(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if len(s) == 0 || len(s) > 512 {
		return "", errors.New("image must be host/path@sha256:<64 hex>")
	}
	m := customPinnedImgRe.FindStringSubmatch(s)
	if m == nil {
		return "", errors.New("image must be pinned by digest (docker.io, ghcr.io or quay.io host/path@sha256:<64 hex>); tags alone are refused")
	}
	host := m[1]
	repo := m[2]
	if !allowedCustomRegistries[host] {
		return "", fmt.Errorf("registry %q is not allowed", host)
	}
	if len(strings.Split(repo, "/")) > 6 {
		return "", errors.New("image repository path has too many segments")
	}
	return s, nil
}

type customPullRequest struct {
	Image string `json:"image"`
}

type customPullResponse struct {
	Image       string   `json:"image"`
	PinnedImage string   `json:"pinned_image"`
	Digest      string   `json:"digest"`
	Registry    string   `json:"registry"`
	SizeBytes   int64    `json:"size_bytes"`
	Platform    string   `json:"platform"`
	Entrypoint  []string `json:"entrypoint"`
	Command     []string `json:"command"`
}

func extractRepoDigest(repoDigests []string, host, repo string) string {
	// Docker normalizes docker.io/library/X -> X@sha256:... and docker.io/org/X -> org/X@sha256:... in RepoDigests.
	candidates := []string{
		host + "/" + repo + "@",
	}
	if host == "docker.io" {
		candidates = append(candidates, repo+"@")
		if strings.HasPrefix(repo, "library/") {
			candidates = append(candidates, strings.TrimPrefix(repo, "library/")+"@")
		}
	}
	for _, rd := range repoDigests {
		for _, pref := range candidates {
			if strings.HasPrefix(rd, pref) {
				dig := strings.TrimPrefix(rd, pref)
				if customDigestRe.MatchString(dig) {
					return dig
				}
			}
		}
	}
	for _, rd := range repoDigests {
		if idx := strings.LastIndexByte(rd, '@'); idx >= 0 {
			dig := rd[idx+1:]
			if customDigestRe.MatchString(dig) {
				return dig
			}
		}
	}
	return ""
}

func handleCustomPull(w http.ResponseWriter, r *http.Request) {
	if !customToolsEnabled() {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	if !checkAuth(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxPullBodyBytes)
	var req customPullRequest
	if err := decodeStrictJSON(r.Body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json", "message": err.Error()})
		return
	}

	normalized, registry, repo, _, reqDigest, err := normalizePullImage(req.Image)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_image", "message": err.Error()})
		return
	}

	// One pull at a time.
	select {
	case customPullSem <- struct{}{}:
		defer func() { <-customPullSem }()
	case <-r.Context().Done():
		return
	}

	pullCtx, cancel := context.WithTimeout(r.Context(), customPullTimeout)
	defer cancel()

	_, stderr, code, runErr := runDockerCmd(pullCtx, nil, "pull", normalized)
	if runErr != nil || code != 0 {
		msg := strings.TrimSpace(string(stderr))
		if msg == "" && runErr != nil {
			msg = runErr.Error()
		}
		if msg == "" {
			msg = "docker pull failed"
		}
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "pull_failed", "message": msg})
		return
	}

	inspOut, inspErr, inspCode, iErr := runDockerCmd(pullCtx, nil, "image", "inspect", normalized)
	if iErr != nil || inspCode != 0 {
		msg := strings.TrimSpace(string(inspErr))
		if msg == "" && iErr != nil {
			msg = iErr.Error()
		}
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "inspect_failed", "message": msg})
		return
	}

	var inspected []struct {
		RepoDigests  []string `json:"RepoDigests"`
		Size         int64    `json:"Size"`
		Os           string   `json:"Os"`
		Architecture string   `json:"Architecture"`
		Config       struct {
			Entrypoint []string `json:"Entrypoint"`
			Cmd        []string `json:"Cmd"`
		} `json:"Config"`
	}
	if jerr := json.Unmarshal(inspOut, &inspected); jerr != nil || len(inspected) == 0 {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "inspect_parse_failed", "message": "could not read docker image inspect output"})
		return
	}

	info := inspected[0]
	digest := extractRepoDigest(info.RepoDigests, registry, repo)
	if digest == "" && reqDigest != "" {
		digest = reqDigest
	}
	if !customDigestRe.MatchString(digest) {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "missing_digest", "message": "pulled image has no verifiable sha256 repository digest"})
		return
	}
	if reqDigest != "" && digest != reqDigest {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "digest_mismatch", "message": "pulled image digest did not match the requested digest"})
		return
	}

	platform := strings.TrimSpace(info.Os)
	if arch := strings.TrimSpace(info.Architecture); arch != "" {
		if platform != "" {
			platform += "/" + arch
		} else {
			platform = arch
		}
	}

	pinned := registry + "/" + repo + "@" + digest
	writeJSON(w, http.StatusOK, customPullResponse{
		Image:       normalized,
		PinnedImage: pinned,
		Digest:      digest,
		Registry:    registry,
		SizeBytes:   info.Size,
		Platform:    platform,
		Entrypoint:  info.Config.Entrypoint,
		Command:     info.Config.Cmd,
	})
}

type customRunRequest struct {
	ScanID  string   `json:"scan_id"`
	Image   string   `json:"image"`
	Program string   `json:"program,omitempty"`
	Args    []string `json:"args"`
	FileB64 string   `json:"file_b64,omitempty"`
	Seconds int      `json:"seconds"`
}

func validateCustomRunRequest(req *customRunRequest) ([]byte, error) {
	if !customUUIDRe.MatchString(strings.TrimSpace(req.ScanID)) {
		return nil, errors.New("scan_id must be a valid UUID")
	}
	if _, err := validatePinnedImage(req.Image); err != nil {
		return nil, err
	}
	if req.Program != "" {
		if strings.HasPrefix(req.Program, "-") || strings.Contains(req.Program, "..") || !customProgramRe.MatchString(req.Program) {
			return nil, errors.New("program must match ^[A-Za-z0-9._/-]{1,128}$ and cannot start with '-' or contain '..'")
		}
	}
	if len(req.Args) > maxCustomArgs {
		return nil, fmt.Errorf("args has %d entries; limit is %d", len(req.Args), maxCustomArgs)
	}
	for i, a := range req.Args {
		if len(a) > maxCustomArgBytes {
			return nil, fmt.Errorf("arg %d exceeds %d bytes", i, maxCustomArgBytes)
		}
		if strings.IndexByte(a, 0) >= 0 {
			return nil, fmt.Errorf("arg %d contains a NUL byte", i)
		}
	}
	if req.Seconds < 1 || req.Seconds > maxCustomSeconds {
		return nil, fmt.Errorf("seconds must be between 1 and %d", maxCustomSeconds)
	}
	var fileBytes []byte
	if req.FileB64 != "" {
		var err error
		fileBytes, err = base64.StdEncoding.DecodeString(req.FileB64)
		if err != nil {
			return nil, errors.New("file_b64 is not valid base64")
		}
		if len(fileBytes) > maxCustomFileBytes {
			return nil, fmt.Errorf("targets file exceeds %d bytes", maxCustomFileBytes)
		}
	}
	return fileBytes, nil
}

func newCustomContainerName() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "ars0n-ct-" + hex.EncodeToString(b[:])
}

// buildCustomCreateArgs builds the locked-down docker create command. Every security flag is fixed
// here in the broker; caller-provided arguments only appear after the pinned image name.
func buildCustomCreateArgs(networkName, containerName string, req *customRunRequest) []string {
	args := []string{
		"create",
		"--name", containerName,
		"--pull=never",
		"--network=" + networkName,
		"--user=1000:1000",
		"-e", "HOME=/tmp",
		"--tmpfs", "/tmp:rw,nosuid,nodev,mode=1777,size=256m",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges:true",
		"--pids-limit=256",
		"--memory=1g",
		"--memory-swap=1g",
		"--cpus=2",
		"--log-driver=none",
		"--no-healthcheck",
		"--label", "ars0n.scan_id=" + strings.TrimSpace(req.ScanID),
		"--label", "ars0n.custom=1",
	}
	if req.Program != "" {
		args = append(args, "--entrypoint="+req.Program)
	}
	args = append(args, strings.TrimSpace(req.Image))
	args = append(args, req.Args...)
	return args
}

// buildTargetsTar creates a tar archive containing /ars0n (0755) and /ars0n/targets.txt (0444)
// owned by uid/gid 0 so container user 1000 can read the list but cannot modify /ars0n.
func buildTargetsTar(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	now := time.Now().UTC()
	if err := tw.WriteHeader(&tar.Header{
		Name:     "ars0n/",
		Mode:     0o755,
		Uid:      0,
		Gid:      0,
		Typeflag: tar.TypeDir,
		ModTime:  now,
	}); err != nil {
		return nil, err
	}
	if err := tw.WriteHeader(&tar.Header{
		Name:     "ars0n/targets.txt",
		Mode:     0o444,
		Uid:      0,
		Gid:      0,
		Size:     int64(len(data)),
		Typeflag: tar.TypeReg,
		ModTime:  now,
	}); err != nil {
		return nil, err
	}
	if _, err := tw.Write(data); err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func customSubnetCandidates() ([]string, error) {
	if explicit := strings.TrimSpace(os.Getenv("ARS0N_TOOLS_SUBNET")); explicit != "" {
		if _, _, err := net.ParseCIDR(explicit); err != nil {
			return nil, fmt.Errorf("ARS0N_TOOLS_SUBNET %q is not a valid CIDR range", explicit)
		}
		return []string{explicit}, nil
	}
	out := make([]string, 0, customSubnetLastOct-customSubnetFirstOct+1)
	for i := customSubnetFirstOct; i <= customSubnetLastOct; i++ {
		out = append(out, fmt.Sprintf("%s%d.0/24", customSubnetPrefix, i))
	}
	return out, nil
}

func ensureCustomToolsNetwork(ctx context.Context) (string, error) {
	customNetMu.Lock()
	defer customNetMu.Unlock()

	netName := customToolsNetworkName()
	bridgeName := customToolsBridgeName()

	inspectCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	_, _, code, err := runDockerCmd(inspectCtx, nil, "network", "inspect", netName)
	cancel()
	if err == nil && code == 0 {
		return netName, nil
	}

	candidates, cerr := customSubnetCandidates()
	if cerr != nil {
		return "", cerr
	}

	var lastErr string
	for _, subnet := range candidates {
		createCtx, cCancel := context.WithTimeout(ctx, 15*time.Second)
		_, stderr, cCode, cErr := runDockerCmd(
			createCtx,
			nil,
			"network", "create",
			"--driver", "bridge",
			"--subnet", subnet,
			"-o", "com.docker.network.bridge.enable_icc=false",
			"-o", "com.docker.network.bridge.name="+bridgeName,
			netName,
		)
		cCancel()
		if cErr == nil && cCode == 0 {
			log.Printf("[BROKER] Created isolated custom tools network %s (%s on %s)", netName, subnet, bridgeName)
			return netName, nil
		}
		lastErr = strings.TrimSpace(string(stderr))
		if lastErr == "" && cErr != nil {
			lastErr = cErr.Error()
		}
		// If another call created the same network concurrently, confirm with inspect.
		if strings.Contains(strings.ToLower(lastErr), "already exists") {
			reCtx, rCancel := context.WithTimeout(ctx, 5*time.Second)
			_, _, rCode, rErr := runDockerCmd(reCtx, nil, "network", "inspect", netName)
			rCancel()
			if rErr == nil && rCode == 0 {
				return netName, nil
			}
		}
	}

	return "", fmt.Errorf("could not create custom tools network %s: no free subnet in 10.201.50.0/24-10.201.59.0/24 (set ARS0N_TOOLS_SUBNET to a free /24 range): %s", netName, lastErr)
}

func removeCustomContainer(containerID string) {
	if strings.TrimSpace(containerID) == "" {
		return
	}
	// Always use a fresh context so cleanup runs even after timeout or caller cancellation.
	cleanCtx, cancel := context.WithTimeout(context.Background(), customCleanupTimeout)
	defer cancel()
	_, stderr, code, err := runDockerCmd(cleanCtx, nil, "rm", "-f", "-v", containerID)
	if err != nil || code != 0 {
		msg := strings.TrimSpace(string(stderr))
		if msg != "" && !strings.Contains(strings.ToLower(msg), "no such container") {
			log.Printf("[BROKER][WARN] Failed removing custom container %s: %s", containerID, msg)
		}
	}
}

func cleanupLeftoverCustomContainers(ctx context.Context) {
	listCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, _, code, err := runDockerCmd(listCtx, nil, "ps", "-a", "-q", "--filter", "label=ars0n.custom=1")
	if err != nil || code != 0 {
		return
	}
	var ids []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		id := strings.TrimSpace(line)
		if id != "" {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return
	}
	rmCtx, rmCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer rmCancel()
	args := append([]string{"rm", "-f", "-v"}, ids...)
	_, stderr, rmCode, rmErr := runDockerCmd(rmCtx, nil, args...)
	if rmErr != nil || rmCode != 0 {
		log.Printf("[BROKER][WARN] Leftover custom container cleanup failed: %s", strings.TrimSpace(string(stderr)))
		return
	}
	log.Printf("[BROKER] Removed %d leftover custom tool container(s) on startup", len(ids))
}

func streamCustomCommand(ctx context.Context, cleanup func(), w http.ResponseWriter, cmd *exec.Cmd) {
	w.Header().Set("Content-Type", streamMediaType)
	w.WriteHeader(http.StatusOK)
	flush := func() {}
	if fl, ok := w.(http.Flusher); ok {
		flush = fl.Flush
	}
	flush()

	mu := &sync.Mutex{}
	enc := json.NewEncoder(w)
	stderr := frameWriter{mu: mu, enc: enc, flush: flush, err: true}
	cmd.Stdout = frameWriter{mu: mu, enc: enc, flush: flush}
	cmd.Stderr = stderr
	code, startErr := exitCodeOf(cmd.Run())
	cleanup()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		code = 124
		_, _ = stderr.Write([]byte("tool reached its time limit\n"))
	} else if startErr != nil {
		_, _ = stderr.Write([]byte(startErr.Error() + "\n"))
	}
	mu.Lock()
	defer mu.Unlock()
	_ = enc.Encode(streamFrame{ExitCode: &code})
	flush()
}

func handleCustomRun(w http.ResponseWriter, r *http.Request) {
	if !customToolsEnabled() {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	if !checkAuth(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxExecBodyBytes)
	var req customRunRequest
	if err := decodeStrictJSON(r.Body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json", "message": err.Error()})
		return
	}

	fileBytes, verr := validateCustomRunRequest(&req)
	if verr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request", "message": verr.Error()})
		return
	}

	release, aerr := acquireToolSlot(r.Context(), []string{"run"})
	if aerr != nil {
		return
	}
	defer release()

	networkName, nerr := ensureCustomToolsNetwork(r.Context())
	if nerr != nil {
		writeCommandFailure(w, r, nerr.Error())
		return
	}

	if r.Context().Err() != nil {
		return
	}
	containerName := newCustomContainerName()
	var cleanOnce sync.Once
	cleanup := func() {
		cleanOnce.Do(func() {
			removeCustomContainer(containerName)
		})
	}
	// Register cleanup BEFORE docker create, and do not interrupt docker create mid-flight so
	// docker rm -f -v always sees the created container and cleans its anonymous volumes cleanly.
	defer cleanup()

	createCtx, createCancel := context.WithTimeout(context.Background(), 30*time.Second)
	createOut, createErr, createCode, cErr := runDockerCmd(createCtx, nil, buildCustomCreateArgs(networkName, containerName, &req)...)
	createCancel()
	if cErr != nil || createCode != 0 {
		msg := strings.TrimSpace(string(createErr))
		if msg == "" && cErr != nil {
			msg = cErr.Error()
		}
		if msg == "" {
			msg = "docker create failed"
		}
		writeCommandFailure(w, r, msg)
		return
	}
	if r.Context().Err() != nil {
		return
	}

	containerID := strings.TrimSpace(string(createOut))
	if nl := strings.IndexByte(containerID, '\n'); nl >= 0 {
		containerID = strings.TrimSpace(containerID[:nl])
	}
	if containerID == "" {
		containerID = containerName
	}

	if req.FileB64 != "" {
		tarData, terr := buildTargetsTar(fileBytes)
		if terr != nil {
			writeCommandFailure(w, r, "could not package targets file: "+terr.Error())
			return
		}
		cpCtx, cpCancel := context.WithTimeout(r.Context(), 30*time.Second)
		_, cpErr, cpCode, err := runDockerCmd(cpCtx, bytes.NewReader(tarData), "cp", "-", containerID+":/")
		cpCancel()
		if err != nil || cpCode != 0 {
			msg := strings.TrimSpace(string(cpErr))
			if msg == "" && err != nil {
				msg = err.Error()
			}
			writeCommandFailure(w, r, "could not copy targets file into container: "+msg)
			return
		}
	}

	if r.Context().Err() != nil {
		return
	}

	runCtx, runCancel := context.WithTimeout(r.Context(), time.Duration(req.Seconds)*time.Second)
	defer runCancel()

	startCustomStream(runCtx, containerID, cleanup, w, r)
}
