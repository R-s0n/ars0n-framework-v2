package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const testBrokerToken = "test-broker-secret-token"
const validDigest = "sha256:6ee6a07c5a633149d5e0482c6df654c9975be97bb7733ec91faaa72a7940295b"
const validPinnedImg = "docker.io/projectdiscovery/tlsx@" + validDigest
const validScanUUID = "11111111-2222-4333-8444-555555555555"

func setupBrokerAuth(t *testing.T) {
	t.Helper()
	prev := brokerTokenHash
	brokerTokenHash = sha256.Sum256([]byte(testBrokerToken))
	t.Cleanup(func() { brokerTokenHash = prev })
}

func authedReq(method, target, body string) *http.Request {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+testBrokerToken)
	r.Header.Set("Content-Type", "application/json")
	return r
}

func TestCustomToolsDisabledReturns404(t *testing.T) {
	setupBrokerAuth(t)
	t.Setenv("ARS0N_CUSTOM_TOOLS", "")

	for _, tc := range []struct {
		path    string
		handler http.HandlerFunc
		body    string
	}{
		{"/v1/custom/pull", handleCustomPull, `{"image":"docker.io/projectdiscovery/tlsx:v1.5.0"}`},
		{"/v1/custom/run", handleCustomRun, `{"scan_id":"` + validScanUUID + `","image":"` + validPinnedImg + `","args":[],"seconds":10}`},
	} {
		rec := httptest.NewRecorder()
		tc.handler(rec, authedReq(http.MethodPost, tc.path, tc.body))
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s with ARS0N_CUSTOM_TOOLS unset answered %d, want 404", tc.path, rec.Code)
		}
	}
}

func TestNormalizePullImageAllowlistAndValidation(t *testing.T) {
	good := []struct {
		in   string
		want string
		reg  string
	}{
		{"nginx:1", "docker.io/library/nginx:1", "docker.io"},
		{"nginx", "docker.io/library/nginx:latest", "docker.io"},
		{"tlsx/tlsx", "docker.io/tlsx/tlsx:latest", "docker.io"},
		{"projectdiscovery/tlsx:v1.5.0", "docker.io/projectdiscovery/tlsx:v1.5.0", "docker.io"},
		{"docker.io/projectdiscovery/tlsx:v1.5.0", "docker.io/projectdiscovery/tlsx:v1.5.0", "docker.io"},
		{"ghcr.io/northwind/scanner:v2.1", "ghcr.io/northwind/scanner:v2.1", "ghcr.io"},
		{"quay.io/northwind/tool:1.0@" + validDigest, "quay.io/northwind/tool:1.0@" + validDigest, "quay.io"},
	}
	for _, tc := range good {
		norm, reg, _, _, _, err := normalizePullImage(tc.in)
		if err != nil {
			t.Errorf("normalizePullImage(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if norm != tc.want || reg != tc.reg {
			t.Errorf("normalizePullImage(%q) = (%q, %q), want (%q, %q)", tc.in, norm, reg, tc.want, tc.reg)
		}
	}

	bad := []string{
		"",
		"-evil",
		"gcr.io/proj/tool:v1",
		"registry.example.com/tool:v1",
		"docker.io:443/projectdiscovery/tlsx:v1.5.0",
		"ghcr.io:5000/org/tool:v1",
		"localhost:5000/tool:v1",
		"localhost/tool:v1",
		"127.0.0.1/tool:v1",
		"10.0.0.5/tool:v1",
		"[::1]/tool:v1",
		"http://docker.io/library/nginx:1",
		"docker.io/library/nginx@sha256:short",
		"docker.io/library/nginx@md5:6ee6a07c5a633149d5e0482c6df654c9975be97bb7733ec91faaa72a7940295b",
		"docker.io/UpperCase/tool:v1",
		"docker.io/org/tool:v1 extra",
	}
	for _, in := range bad {
		if norm, _, _, _, _, err := normalizePullImage(in); err == nil {
			t.Errorf("normalizePullImage(%q) succeeded with %q, want error", in, norm)
		}
	}
}

func TestValidatePinnedImageAndRunRequestLimits(t *testing.T) {
	setupBrokerAuth(t)
	t.Setenv("ARS0N_CUSTOM_TOOLS", "1")

	badBodies := []struct {
		name string
		body string
	}{
		{"extra field", `{"scan_id":"` + validScanUUID + `","image":"` + validPinnedImg + `","args":[],"seconds":10,"privileged":true}`},
		{"tag without digest", `{"scan_id":"` + validScanUUID + `","image":"docker.io/projectdiscovery/tlsx:v1.5.0","args":[],"seconds":10}`},
		{"tag plus digest instead of host/path@digest", `{"scan_id":"` + validScanUUID + `","image":"docker.io/projectdiscovery/tlsx:v1.5.0@` + validDigest + `","args":[],"seconds":10}`},
		{"wrong digest length", `{"scan_id":"` + validScanUUID + `","image":"docker.io/projectdiscovery/tlsx@sha256:deadbeef","args":[],"seconds":10}`},
		{"other registry", `{"scan_id":"` + validScanUUID + `","image":"gcr.io/org/tool@` + validDigest + `","args":[],"seconds":10}`},
		{"registry port", `{"scan_id":"` + validScanUUID + `","image":"docker.io:443/org/tool@` + validDigest + `","args":[],"seconds":10}`},
		{"bad uuid", `{"scan_id":"not-a-uuid","image":"` + validPinnedImg + `","args":[],"seconds":10}`},
		{"seconds too large", `{"scan_id":"` + validScanUUID + `","image":"` + validPinnedImg + `","args":[],"seconds":21601}`},
		{"seconds zero", `{"scan_id":"` + validScanUUID + `","image":"` + validPinnedImg + `","args":[],"seconds":0}`},
		{"bad program flag", `{"scan_id":"` + validScanUUID + `","image":"` + validPinnedImg + `","program":"--privileged","args":[],"seconds":10}`},
		{"arg with NUL", `{"scan_id":"` + validScanUUID + `","image":"` + validPinnedImg + `","args":["a\u0000b"],"seconds":10}`},
	}

	for _, tc := range badBodies {
		rec := httptest.NewRecorder()
		handleCustomRun(rec, authedReq(http.MethodPost, "/v1/custom/run", tc.body))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: got %d (%s), want 400", tc.name, rec.Code, rec.Body.String())
		}
	}

	// Over 200 args.
	tooMany := make([]string, maxCustomArgs+1)
	for i := range tooMany {
		tooMany[i] = "x"
	}
	b, _ := json.Marshal(customRunRequest{ScanID: validScanUUID, Image: validPinnedImg, Args: tooMany, Seconds: 10})
	rec := httptest.NewRecorder()
	handleCustomRun(rec, authedReq(http.MethodPost, "/v1/custom/run", string(b)))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("too many args: got %d, want 400", rec.Code)
	}

	// Single arg over 8 KB.
	bigArg := strings.Repeat("a", maxCustomArgBytes+1)
	b2, _ := json.Marshal(customRunRequest{ScanID: validScanUUID, Image: validPinnedImg, Args: []string{bigArg}, Seconds: 10})
	rec2 := httptest.NewRecorder()
	handleCustomRun(rec2, authedReq(http.MethodPost, "/v1/custom/run", string(b2)))
	if rec2.Code != http.StatusBadRequest {
		t.Errorf("oversized arg: got %d, want 400", rec2.Code)
	}

	// Extra field on pull.
	rec3 := httptest.NewRecorder()
	handleCustomPull(rec3, authedReq(http.MethodPost, "/v1/custom/pull", `{"image":"nginx:1","extra":true}`))
	if rec3.Code != http.StatusBadRequest {
		t.Errorf("extra field on pull: got %d, want 400", rec3.Code)
	}
}

func TestCustomRunArgsLookLikeDockerFlagsArriveAfterImage(t *testing.T) {
	req := &customRunRequest{
		ScanID:  validScanUUID,
		Image:   validPinnedImg,
		Program: "/usr/local/bin/tlsx",
		Args:    []string{"--privileged", "-v", "/:/host", "--network=host", "-u", "0:0"},
		Seconds: 30,
	}
	argv := buildCustomCreateArgs("proj_custom-tools-net", "ars0n-ct-test1234", req)
	imgIdx := -1
	for i, a := range argv {
		if a == validPinnedImg {
			imgIdx = i
			break
		}
	}
	if imgIdx < 0 {
		t.Fatalf("pinned image not found in argv: %v", argv)
	}
	// Every fixed flag must appear before the image; caller args must only appear after the image.
	before := strings.Join(argv[:imgIdx], " ")
	for _, must := range []string{
		"--pull=never",
		"--network=proj_custom-tools-net",
		"--user=1000:1000",
		"-e HOME=/tmp",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges:true",
		"--pids-limit=256",
		"--memory=1g",
		"--memory-swap=1g",
		"--cpus=2",
		"--log-driver=none",
		"--no-healthcheck",
		"--label ars0n.scan_id=" + validScanUUID,
		"--label ars0n.custom=1",
		"--entrypoint=/usr/local/bin/tlsx",
	} {
		if !strings.Contains(before, must) {
			t.Errorf("missing fixed flag %q in create args: %s", must, before)
		}
	}
	if strings.Contains(before, "--privileged") || strings.Contains(before, "/:/host") {
		t.Errorf("caller flags leaked before image: %s", before)
	}
	after := argv[imgIdx+1:]
	if len(after) != len(req.Args) || after[0] != "--privileged" || after[2] != "/:/host" {
		t.Errorf("caller args after image = %v, want %v", after, req.Args)
	}
}

func TestBuildTargetsTarPermissions(t *testing.T) {
	payload := []byte("www.northwind.example\napi.northwind.example\n")
	raw, err := buildTargetsTar(payload)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(bytes.NewReader(raw))
	h1, err := tr.Next()
	if err != nil || h1.Name != "ars0n/" || h1.Typeflag != tar.TypeDir || h1.Mode != 0o755 || h1.Uid != 0 {
		t.Fatalf("dir header = %+v (err=%v)", h1, err)
	}
	h2, err := tr.Next()
	if err != nil || h2.Name != "ars0n/targets.txt" || h2.Typeflag != tar.TypeReg || h2.Mode != 0o444 || h2.Uid != 0 {
		t.Fatalf("file header = %+v (err=%v)", h2, err)
	}
	got, err := io.ReadAll(tr)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("tar payload = %q (err=%v)", got, err)
	}
}

func TestEnsureCustomToolsNetworkNoFreeSubnetNamesEnvVar(t *testing.T) {
	prev := runDockerCmd
	defer func() { runDockerCmd = prev }()
	t.Setenv("ARS0N_TOOLS_SUBNET", "")
	t.Setenv("BROKER_CUSTOM_NETWORK", "testproj_custom-tools-net")

	var tried []string
	runDockerCmd = func(ctx context.Context, stdin io.Reader, args ...string) ([]byte, []byte, int, error) {
		if len(args) >= 2 && args[0] == "network" && args[1] == "inspect" {
			return nil, []byte("Error: No such network"), 1, nil
		}
		if len(args) >= 2 && args[0] == "network" && args[1] == "create" {
			for i := 0; i < len(args)-1; i++ {
				if args[i] == "--subnet" {
					tried = append(tried, args[i+1])
				}
			}
			return nil, []byte("Error response from daemon: Pool overlaps with other one on this address space"), 1, nil
		}
		return nil, nil, 0, nil
	}

	_, err := ensureCustomToolsNetwork(context.Background())
	if err == nil || !strings.Contains(err.Error(), "ARS0N_TOOLS_SUBNET") {
		t.Fatalf("expected error naming ARS0N_TOOLS_SUBNET, got: %v", err)
	}
	if len(tried) != 10 || tried[0] != "10.201.50.0/24" || tried[9] != "10.201.59.0/24" {
		t.Fatalf("tried subnets = %v, want 10.201.50.0/24..10.201.59.0/24", tried)
	}
}

func TestCustomRunCleanupRunsOnSuccessErrorTimeoutAndCancel(t *testing.T) {
	setupBrokerAuth(t)
	t.Setenv("ARS0N_CUSTOM_TOOLS", "1")
	t.Setenv("BROKER_CUSTOM_NETWORK", "testproj_custom-tools-net")

	for _, mode := range []string{"success", "error", "timeout", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			prevCmd := runDockerCmd
			prevStart := startCustomStream
			defer func() {
				runDockerCmd = prevCmd
				startCustomStream = prevStart
			}()

			var mu sync.Mutex
			var rmCalled bool
			var rmUsedFreshCtx bool
			var cpTarSeen bool

			runDockerCmd = func(ctx context.Context, stdin io.Reader, args ...string) ([]byte, []byte, int, error) {
				mu.Lock()
				defer mu.Unlock()
				if len(args) >= 2 && args[0] == "network" && args[1] == "inspect" {
					return []byte("[]"), nil, 0, nil
				}
				if len(args) >= 1 && args[0] == "create" {
					return []byte("abcdef1234567890\n"), nil, 0, nil
				}
				if len(args) >= 1 && args[0] == "cp" {
					if stdin != nil {
						data, _ := io.ReadAll(stdin)
						if len(data) > 0 {
							cpTarSeen = true
						}
					}
					return nil, nil, 0, nil
				}
				if len(args) >= 4 && args[0] == "rm" && args[1] == "-f" && args[2] == "-v" && strings.HasPrefix(args[3], "ars0n-ct-") {
					rmCalled = true
					rmUsedFreshCtx = ctx.Err() == nil
					return nil, nil, 0, nil
				}
				return nil, nil, 0, nil
			}

			reqCtx, reqCancel := context.WithCancel(context.Background())
			defer reqCancel()

			startCustomStream = func(ctx context.Context, containerID string, cleanup func(), w http.ResponseWriter, r *http.Request) {
				switch mode {
				case "success":
					cleanup()
					writeJSON(w, http.StatusOK, map[string]interface{}{"exit_code": 0})
				case "error":
					cleanup()
					writeJSON(w, http.StatusOK, map[string]interface{}{"exit_code": 2})
				case "timeout":
					time.Sleep(50 * time.Millisecond)
					cleanup()
					writeJSON(w, http.StatusOK, map[string]interface{}{"exit_code": 124})
				case "cancel":
					reqCancel()
					cleanup()
				}
			}

			body, _ := json.Marshal(customRunRequest{
				ScanID:  validScanUUID,
				Image:   validPinnedImg,
				Args:    []string{"-l", "/ars0n/targets.txt"},
				FileB64: base64.StdEncoding.EncodeToString([]byte("a.northwind.example\n")),
				Seconds: 1,
			})
			req := authedReq(http.MethodPost, "/v1/custom/run", string(body)).WithContext(reqCtx)
			rec := httptest.NewRecorder()
			handleCustomRun(rec, req)

			mu.Lock()
			defer mu.Unlock()
			if !cpTarSeen {
				t.Errorf("%s: docker cp tar was not invoked", mode)
			}
			if !rmCalled {
				t.Errorf("%s: docker rm -f -v was not invoked", mode)
			}
			if !rmUsedFreshCtx {
				t.Errorf("%s: docker rm -f -v ran with a cancelled context", mode)
			}
		})
	}
}
