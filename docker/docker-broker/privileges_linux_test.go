package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// TestDropPrivilegesHelper is the child process of the test below. It never runs on its own.
func TestDropPrivilegesHelper(t *testing.T) {
	socket := os.Getenv("BROKER_TEST_SOCKET")
	if socket == "" {
		t.Skip("only runs as a child process")
	}
	if err := dropPrivileges(socket); err != nil {
		t.Fatal(err)
	}
	groups, _ := os.Getgroups()
	fmt.Printf("ids=%d:%d groups=%v root=%v socket=%v\n",
		os.Getuid(), os.Getgid(), groups, syscall.Setuid(0) == nil, checkDockerSocket(socket))
}

// A Linux host gives the socket to its docker group, whose id the image cannot know.
func TestDropPrivilegesJoinsTheSocketGroup(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root, run it in a container")
	}
	dir, err := os.MkdirTemp("/tmp", "broker")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "docker.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	run := func(gid int) string {
		if err := os.Chown(socket, 0, gid); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(socket, 0o660); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("/proc/self/exe", "-test.run=^TestDropPrivilegesHelper$", "-test.v")
		cmd.Env = append(os.Environ(), "BROKER_TEST_SOCKET="+socket)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("child failed: %v\n%s", err, out)
		}
		return string(out)
	}
	for _, gid := range []int{0, 998, 2375} {
		want := fmt.Sprintf("ids=1000:1000 groups=[%d] root=false socket=<nil>", gid)
		if out := run(gid); !strings.Contains(out, want) {
			t.Errorf("socket group %d: want %q in\n%s", gid, want, out)
		}
	}
}
