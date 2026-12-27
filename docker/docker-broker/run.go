package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
)

// streamMediaType is what the api's docker client asks for to get a tool's output while the tool is
// still running. Before this the broker sent everything after the tool ended, so a scan that was
// cancelled or reached its time limit lost all it had found: the client was gone before the reply.
const streamMediaType = "application/x-ndjson"

// defaultToolSlots is how many docker commands run at once. Each docker client holds about a dozen
// threads and the container has a pids_limit; past it a new command dies with a Go runtime error, so
// extra commands wait for a slot instead.
const defaultToolSlots = 96

var toolSlots = make(chan struct{}, toolSlotCount())

func toolSlotCount() int {
	if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv("BROKER_MAX_COMMANDS"))); err == nil && n > 0 {
		return n
	}
	return defaultToolSlots
}

// acquireToolSlot waits for a slot. Only exec and run wait: kill, rm, ps and inspect are what a
// cancel uses, and a cancel has to work when every slot is taken.
func acquireToolSlot(ctx context.Context, args []string) (func(), error) {
	if len(args) == 0 || (args[0] != "exec" && args[0] != "run") || isProcessControl(args) {
		return func() {}, nil
	}
	select {
	case toolSlots <- struct{}{}:
		return func() { <-toolSlots }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// isProcessControl recognises the api's kill script (discoveryKillScript): an `exec <container> sh -c`
// whose script walks /proc and calls kill.
func isProcessControl(args []string) bool {
	return len(args) >= 5 && args[0] == "exec" && args[2] == "sh" && args[3] == "-c" &&
		strings.Contains(args[4], "/proc/") && strings.Contains(args[4], "kill")
}

// dockerCommand builds a docker client call. Two scheduler threads are enough for a client that only
// moves bytes, and keep many of them inside the container's pids_limit.
func dockerCommand(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Env = append(os.Environ(), "GOMAXPROCS=2")
	return cmd
}

// copyInArgs and copyOutArgs move a file with `cat` inside the container, not with `docker cp`.
// docker cp works on the container's disk layer: for a path on a tmpfs (/tmp in most tool containers)
// it reports success and the file never appears, which failed every Nuclei scan.
func copyInArgs(container, path string) []string {
	return []string{"exec", "-i", container, "sh", "-c", `cat > "$1"`, "_", path}
}

func copyOutArgs(container, path string) []string {
	return []string{"exec", container, "sh", "-c", `cat < "$1"`, "_", path}
}

// exitCodeOf returns the command's exit code, and the error when the command never ran.
func exitCodeOf(err error) (int, error) {
	if err == nil {
		return 0, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), nil
	}
	return 1, err
}

func wantsStream(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), streamMediaType)
}

// streamFrame is one line of a streamed reply. []byte is base64 in JSON. The last line, and only the
// last, carries exit_code: a reply without one was cut off.
type streamFrame struct {
	Stdout   []byte `json:"o,omitempty"`
	Stderr   []byte `json:"e,omitempty"`
	ExitCode *int   `json:"exit_code,omitempty"`
}

type frameWriter struct {
	mu    *sync.Mutex
	enc   *json.Encoder
	flush func()
	err   bool
}

func (f frameWriter) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	frame := streamFrame{Stdout: p}
	if f.err {
		frame = streamFrame{Stderr: p}
	}
	if err := f.enc.Encode(frame); err != nil {
		return 0, err
	}
	f.flush()
	return len(p), nil
}

// streamCommand runs cmd and sends its output line by line as it arrives.
func streamCommand(w http.ResponseWriter, cmd *exec.Cmd) {
	w.Header().Set("Content-Type", streamMediaType)
	w.WriteHeader(http.StatusOK)
	flush := func() {}
	if fl, ok := w.(http.Flusher); ok {
		flush = fl.Flush
	}
	flush()
	runStreamed(w, flush, cmd)
}

// writeCommandFailure answers as if the command had printed message and failed, in the form the caller
// asked for, so the reason shows up in the scan like any other tool error.
func writeCommandFailure(w http.ResponseWriter, r *http.Request, message string) {
	code, stderr := 1, []byte(message+"\n")
	if !wantsStream(r) {
		writeJSON(w, http.StatusOK, map[string]interface{}{"exit_code": code, "stderr_b64": stderr})
		return
	}
	w.Header().Set("Content-Type", streamMediaType)
	enc := json.NewEncoder(w)
	_ = enc.Encode(streamFrame{Stderr: stderr})
	_ = enc.Encode(streamFrame{ExitCode: &code})
}

func runStreamed(w io.Writer, flush func(), cmd *exec.Cmd) {
	mu := &sync.Mutex{}
	enc := json.NewEncoder(w)
	stderr := frameWriter{mu: mu, enc: enc, flush: flush, err: true}
	cmd.Stdout = frameWriter{mu: mu, enc: enc, flush: flush}
	cmd.Stderr = stderr
	code, startErr := exitCodeOf(cmd.Run())
	if startErr != nil {
		_, _ = stderr.Write([]byte(startErr.Error() + "\n"))
	}
	mu.Lock()
	defer mu.Unlock()
	_ = enc.Encode(streamFrame{ExitCode: &code})
	flush()
}
