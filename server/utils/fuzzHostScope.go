package utils

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"
)

// Steps that try names for the host itself.
//
// The Host line decides where ffuf connects, so when a position stands in it every value of the wordlist is
// a destination of its own. Checking the request as it is marked says nothing about them: a value such as
// "other.example.com/" ends the host name early and moves the request to another host. So each value is put
// in place and checked, and ffuf is given a list with only those that are in scope.

// maxFuzzHostValues and maxFuzzHostBytes are how much of a wordlist is read for that check. A step is
// rendered several times on its way to a run, and the operator waits for each.
const (
	maxFuzzHostValues = 250_000
	maxFuzzHostBytes  = 16 << 20
)

// fuzzHostLine is the value of the Host header as it is written, with the marks in it.
func fuzzHostLine(raw string) string {
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			break
		}
		if name, value, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(name), "host") {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// readFuzzWordlist reads a list the way ffuf does, one value per line. It is a variable so a test needs no
// container.
var readFuzzWordlist = func(ctx context.Context, path string) ([]string, error) {
	if !IsSafeContainerPath(path) {
		return nil, fmt.Errorf("unsafe wordlist path: %q", path)
	}
	runCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, "docker", "exec", ffufContainer, "cat", "--", path)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	data, readErr := io.ReadAll(io.LimitReader(out, maxFuzzHostBytes+1))
	if len(data) > maxFuzzHostBytes {
		cancel()
		_ = cmd.Wait()
		return nil, errFuzzListTooLarge
	}
	if err := cmd.Wait(); err != nil {
		return nil, err
	}
	if readErr != nil {
		return nil, readErr
	}
	var words []string
	lines := bufio.NewScanner(bytes.NewReader(data))
	lines.Buffer(nil, maxFuzzHostBytes+1)
	for lines.Scan() {
		if words = append(words, lines.Text()); len(words) > maxFuzzHostValues {
			return nil, errFuzzListTooLarge
		}
	}
	return words, lines.Err()
}

var errFuzzListTooLarge = errors.New("too large")

// checkedFuzzHosts is the outcome of that check. paths has the list of every active position, in order, and
// lists the contents of those that ffuf must read instead of the original.
type checkedFuzzHosts struct {
	paths          []string
	lists          map[string][]string
	total, refused int
}

func checkFuzzHosts(ctx context.Context, step FuzzStep, mode string, active []FuzzPosition, hostTokens []string,
	paths []string, scope *ScanScope, reqFile string) (checkedFuzzHosts, error) {

	out := checkedFuzzHosts{paths: slices.Clone(paths), lists: map[string][]string{}}
	outside := func(what string) error {
		return fmt.Errorf("%s is outside this scope target (%s).", what, scope.Describe())
	}

	resting := map[string]string{}
	inHost := -1 // the position whose list decides the host
	for i, p := range active {
		resting[p.Token] = p.RestingValue
		if !slices.Contains(hostTokens, p.Token) {
			continue
		}
		if inHost >= 0 && mode != "sniper" {
			return out, errors.New("Two positions are marked in the host name, so the names they make together " +
				"cannot be checked against the scope. Mark one position there and put the whole names in its wordlist.")
		}
		if strings.TrimSpace(p.Encoder) != "" && mode != "sniper" {
			return out, fmt.Errorf("%s is in the host name and has an encoder, so what is sent cannot be checked "+
				"against the scope. Remove the encoder.", p.Token)
		}
		inHost = i
	}

	host, path := fuzzHostLine(step.RawRequest), strings.Fields(step.RawRequest)[1]
	inScope := func(host, path string) bool {
		return scope.AllowsURL(fuzzRequestURL("GET "+path+"\nHost: "+host+"\n", step.Scheme))
	}
	allows := func(value string) bool {
		token := active[inHost].Token
		return inScope(strings.ReplaceAll(host, token, value), strings.ReplaceAll(path, token, value))
	}
	if mode == "sniper" {
		// Sniper tries one mark at a time and sends the others as they are, so the host is tried once for
		// every mark in it, and is as written while a mark elsewhere is tried.
		atRest := func(s string) string {
			for token, value := range resting {
				s = strings.ReplaceAll(s, token, value)
			}
			return s
		}
		if !inScope(atRest(host), atRest(path)) {
			return out, outside(atRest(host))
		}
		marks := fuzzTokenRe.FindAllStringIndex(host, -1)
		allows = func(value string) bool {
			for _, m := range marks {
				if !inScope(atRest(host[:m[0]])+value+atRest(host[m[1]:]), atRest(path)) {
					return false
				}
			}
			return true
		}
	}

	read := map[string][]string{}
	for i, p := range active {
		// Pitchfork pairs its lists line by line, so a line left out of one is left out of all of them.
		if read[paths[i]] != nil || (i != inHost && mode != "pitchfork") {
			continue
		}
		words, err := readFuzzWordlist(ctx, paths[i])
		if errors.Is(err, errFuzzListTooLarge) {
			return out, fmt.Errorf("The wordlist of %s is too large to check against the scope, and it decides "+
				"which hosts are contacted. Use a list of at most %d values.", p.Token, maxFuzzHostValues)
		}
		if err != nil {
			return out, fmt.Errorf("The wordlist of %s could not be read, so the hosts in it could not be checked "+
				"against the scope.", p.Token)
		}
		read[paths[i]] = words
	}

	var kept []int
	for i, value := range read[paths[inHost]] {
		if strings.TrimSpace(value) == "" {
			continue
		}
		out.total++
		// ffuf fills in the other positions after this one, so a value may not hold one of their names.
		if strings.ContainsAny(value, " \t") || strings.Contains(value, "FUZZP") || !allows(value) {
			out.refused++
			continue
		}
		kept = append(kept, i)
	}
	if len(kept) == 0 {
		return out, outside("Every host in the wordlist of " + active[inHost].Token)
	}

	for i, p := range active {
		words, ok := read[paths[i]]
		if !ok || (i != inHost && mode == "clusterbomb") {
			continue
		}
		list := make([]string, 0, len(kept))
		for _, line := range kept {
			if line < len(words) {
				list = append(list, words[line])
			}
		}
		out.paths[i] = strings.TrimSuffix(reqFile, ".req") + "-" + strings.Trim(p.Token, "{}") + ".txt"
		out.lists[out.paths[i]] = list
	}
	return out, nil
}

// writeFuzzLists puts the checked lists where the command line of a rendered step looks for them.
func writeFuzzLists(rendered RenderedFuzzStep) error {
	for path, words := range rendered.Lists {
		if err := os.WriteFile(path, []byte(strings.Join(words, "\n")+"\n"), 0o644); err != nil {
			return err
		}
	}
	return nil
}
