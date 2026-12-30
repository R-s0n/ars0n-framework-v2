package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const probeMainGo = `package main

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

func main() {
	fmt.Printf("UID=%d GID=%d\n", os.Getuid(), os.Getgid())
	fmt.Printf("ARGS=%s\n", strings.Join(os.Args[1:], "|"))
	if raw, err := os.ReadFile("/ars0n/targets.txt"); err == nil {
		fmt.Printf("TARGETS=%s\n", strings.TrimSpace(string(raw)))
	} else {
		fmt.Printf("TARGETS_ERR=%v\n", err)
	}
	if err := os.WriteFile("/tmp/ok.txt", []byte("ok"), 0o600); err == nil {
		fmt.Println("TMP_WRITE=ok")
	} else {
		fmt.Printf("TMP_WRITE=err:%v\n", err)
	}
	if err := os.WriteFile("/ars0n/nope.txt", []byte("no"), 0o600); err == nil {
		fmt.Println("ARS0N_WRITE=ok")
	} else {
		fmt.Println("ARS0N_WRITE=blocked")
	}

	var listenPort string
	var sleepSec int
	var exitCode int
	for _, a := range os.Args[1:] {
		switch {
		case strings.HasPrefix(a, "-listen="):
			listenPort = strings.TrimPrefix(a, "-listen=")
		case strings.HasPrefix(a, "-sleep="):
			sleepSec, _ = strconv.Atoi(strings.TrimPrefix(a, "-sleep="))
		case strings.HasPrefix(a, "-exit="):
			exitCode, _ = strconv.Atoi(strings.TrimPrefix(a, "-exit="))
		case strings.HasPrefix(a, "-dial="):
			addr := strings.TrimPrefix(a, "-dial=")
			conn, err := net.DialTimeout("tcp", addr, 1500*time.Millisecond)
			if err == nil {
				_ = conn.Close()
				fmt.Printf("DIAL:%s=ok\n", addr)
			} else {
				fmt.Printf("DIAL:%s=blocked\n", addr)
			}
		}
	}
	if listenPort != "" {
		ln, err := net.Listen("tcp", ":"+listenPort)
		if err != nil {
			os.Exit(2)
		}
		fmt.Printf("LISTENING=%s\n", listenPort)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}
	if sleepSec > 0 {
		time.Sleep(time.Duration(sleepSec) * time.Second)
	}
	if exitCode != 0 {
		os.Exit(exitCode)
	}
}
`

// TestCustomRunRealContainerIsolation runs a real scratch container (no shell, no cat, with a VOLUME)
// through handleCustomRun against the local Docker daemon when ARS0N_BROKER_DOCKER_TEST=1 is set.
func TestCustomRunRealContainerIsolation(t *testing.T) {
	if os.Getenv("ARS0N_BROKER_DOCKER_TEST") != "1" {
		t.Skip("set ARS0N_BROKER_DOCKER_TEST=1 to run live Docker container isolation tests")
	}
	setupBrokerAuth(t)

	const (
		testToolsNet  = "fw-owntools-broker-test-net"
		testToolsBr   = "br-ars0n-tb1"
		testToolsCIDR = "10.201.58.0/24"
		testScanNet   = "fw-owntools-broker-scan-net"
		testScanCIDR  = "10.201.59.0/24"
		probeRepo     = "docker.io/library/ars0n-custom-probe"
		probeTag      = probeRepo + ":test"
	)

	t.Setenv("ARS0N_CUSTOM_TOOLS", "1")
	t.Setenv("BROKER_CUSTOM_NETWORK", testToolsNet)
	t.Setenv("BROKER_CUSTOM_BRIDGE", testToolsBr)
	t.Setenv("ARS0N_TOOLS_SUBNET", testToolsCIDR)

	tmpDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmpDir, "main.go"), []byte(probeMainGo), 0o600); err != nil {
		t.Fatal(err)
	}
	buildBin := exec.Command("go", "build", "-o", filepath.Join(tmpDir, "probe"), filepath.Join(tmpDir, "main.go"))
	buildBin.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
	if out, err := buildBin.CombinedOutput(); err != nil {
		t.Fatalf("compile static linux probe failed: %v\n%s", err, out)
	}
	dockerfile := "FROM scratch\nVOLUME /anonvol\nCOPY probe /probe\nENTRYPOINT [\"/probe\"]\n"
	if err := os.WriteFile(filepath.Join(tmpDir, "Dockerfile"), []byte(dockerfile), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("docker", "build", "-t", probeTag, tmpDir).CombinedOutput(); err != nil {
		t.Fatalf("docker build probe failed: %v\n%s", err, out)
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "rmi", "-f", probeTag).Run()
	})

	idOut, err := exec.Command("docker", "image", "inspect", "--format", "{{.Id}}", probeTag).Output()
	if err != nil {
		t.Fatalf("inspect probe image id: %v", err)
	}
	digest := strings.TrimSpace(string(idOut))
	if !customDigestRe.MatchString(digest) {
		t.Fatalf("unexpected image digest %q", digest)
	}
	pinnedImg := probeRepo + "@" + digest

	// Create our own test network first via ensureCustomToolsNetwork so we can attach a neighbor.
	netName, err := ensureCustomToolsNetwork(context.Background())
	if err != nil {
		t.Fatalf("ensureCustomToolsNetwork: %v", err)
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "network", "rm", testToolsNet).Run()
	})

	// Create a separate simulated scanner/db network with a fixed subnet.
	if out, err := exec.Command("docker", "network", "create", "--driver", "bridge", "--subnet", testScanCIDR, testScanNet).CombinedOutput(); err != nil {
		t.Fatalf("create test scan net: %v\n%s", err, out)
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "network", "rm", testScanNet).Run()
	})

	// Start a neighbor container on testToolsNet (must be unreachable due to enable_icc=false)
	// and a listener container on testScanNet (must be unreachable from testToolsNet).
	neighborOut, err := exec.Command("docker", "run", "-d", "--rm", "--network", netName, probeTag, "-listen=9901").CombinedOutput()
	if err != nil {
		t.Fatalf("start neighbor: %v\n%s", err, neighborOut)
	}
	neighborID := strings.TrimSpace(string(neighborOut))
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", "-v", neighborID).Run() })

	scannerOut, err := exec.Command("docker", "run", "-d", "--rm", "--network", testScanNet, probeTag, "-listen=9902").CombinedOutput()
	if err != nil {
		t.Fatalf("start scanner listener: %v\n%s", err, scannerOut)
	}
	scannerID := strings.TrimSpace(string(scannerOut))
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", "-v", scannerID).Run() })

	getIP := func(cid, net string) string {
		out, ierr := exec.Command("docker", "inspect", "--format", "{{(index .NetworkSettings.Networks \""+net+"\").IPAddress}}", cid).Output()
		if ierr != nil {
			t.Fatalf("inspect ip of %s: %v", cid, ierr)
		}
		return strings.TrimSpace(string(out))
	}
	neighborIP := getIP(neighborID, netName)
	scannerIP := getIP(scannerID, testScanNet)

	countVolumes := func() int {
		out, _ := exec.Command("docker", "volume", "ls", "-q").Output()
		n := 0
		for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if strings.TrimSpace(l) != "" {
				n++
			}
		}
		return n
	}
	countCustomContainers := func() int {
		out, _ := exec.Command("docker", "ps", "-a", "-q", "--filter", "label=ars0n.custom=1").Output()
		n := 0
		for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if strings.TrimSpace(l) != "" {
				n++
			}
		}
		return n
	}
	volsBefore := countVolumes()

	// 1. Success run: verifies no shell, uid 1000, /ars0n/targets.txt, /tmp writable, /ars0n read-only,
	// Docker-flag-shaped args arrive as tool args, and neighbor + scanner-net listener are blocked.
	runBroker := func(ctx context.Context, args []string, seconds int) (string, string, int) {
		body, _ := json.Marshal(customRunRequest{
			ScanID:  validScanUUID,
			Image:   pinnedImg,
			Args:    args,
			FileB64: base64.StdEncoding.EncodeToString([]byte("a.northwind.example\nb.northwind.example\n")),
			Seconds: seconds,
		})
		req := authedReq(http.MethodPost, "/v1/custom/run", string(body)).WithContext(ctx)
		req.Header.Set("Accept", streamMediaType)
		rec := httptest.NewRecorder()
		handleCustomRun(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("handleCustomRun status %d: %s", rec.Code, rec.Body.String())
		}
		var stdout, stderr bytes.Buffer
		code := -1
		dec := json.NewDecoder(rec.Body)
		for dec.More() {
			var f streamFrame
			if derr := dec.Decode(&f); derr != nil {
				t.Fatalf("decode frame: %v", derr)
			}
			stdout.Write(f.Stdout)
			stderr.Write(f.Stderr)
			if f.ExitCode != nil {
				code = *f.ExitCode
			}
		}
		return stdout.String(), stderr.String(), code
	}

	stdout, stderr, code := runBroker(context.Background(), []string{
		"--privileged",
		"-dial=" + neighborIP + ":9901",
		"-dial=" + scannerIP + ":9902",
	}, 20)
	if code != 0 {
		t.Fatalf("success run exit=%d stderr=%q stdout=%q", code, stderr, stdout)
	}
	for _, want := range []string{
		"UID=1000 GID=1000",
		"ARGS=--privileged|-dial=" + neighborIP + ":9901|-dial=" + scannerIP + ":9902",
		"TARGETS=a.northwind.example\nb.northwind.example",
		"TMP_WRITE=ok",
		"ARS0N_WRITE=blocked",
		"DIAL:" + neighborIP + ":9901=blocked",
		"DIAL:" + scannerIP + ":9902=blocked",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("missing %q in stdout:\n%s", want, stdout)
		}
	}

	// 2. Non-zero exit run.
	_, _, errCode := runBroker(context.Background(), []string{"-exit=7"}, 10)
	if errCode != 7 {
		t.Errorf("error run exit = %d, want 7", errCode)
	}

	// 3. Timeout run.
	_, tStderr, tCode := runBroker(context.Background(), []string{"-sleep=10"}, 1)
	if tCode != 124 || !strings.Contains(tStderr, "time limit") {
		t.Errorf("timeout run code=%d stderr=%q, want 124 with time limit", tCode, tStderr)
	}

	// 4. Cancelled run.
	cancelCtx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(400 * time.Millisecond)
		cancel()
	}()
	runBroker(cancelCtx, []string{"-sleep=10"}, 15)

	if got := countCustomContainers(); got != 0 {
		t.Errorf("leftover ars0n.custom=1 containers = %d, want 0", got)
	}
	if volsAfter := countVolumes(); volsAfter > volsBefore {
		t.Errorf("anonymous volumes leaked: before=%d after=%d", volsBefore, volsAfter)
	}
}
