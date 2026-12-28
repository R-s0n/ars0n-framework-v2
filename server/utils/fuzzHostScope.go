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

// Steps that try addresses.
//
// The Host line decides where ffuf connects, so when a position stands in it every value of the wordlist is
// a destination of its own. Checking the request as it is marked says nothing about them: a value such as
// "other.example.com/" ends the host name early and moves the request to another host. So each value is put
// in place and checked, and ffuf is given a list with only those that are in scope. The same goes for a
// position in the path when a scope rule names a path.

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

// checkedFuzzLists is the outcome of that check. paths has the list of every active position, in order, and
// lists the contents of those that ffuf must read instead of the original.
type checkedFuzzLists struct {
	paths          []string
	lists          map[string][]string
	total, refused int
	outOfScope     bool
}

// howToAllowNames is HowToAllow for a wordlist that tries many host names.
func (s *ScanScope) howToAllowNames() string {
	switch domain := WholeDomainOf(s.primary); {
	case s.HasAllowRules():
		return "Change the scope rules if your program covers them."
	case domain != "":
		return "If your program covers all of " + domain + ", include the whole domain in the scope of this target."
	}
	return "If your program covers them, allow the hosts in the results of Manual crawling, under Hosts."
}

// decidingPositions names the positions whose values decide where a request goes: those in the host name,
// and those in the path when a scope rule names a path of that host.
func decidingPositions(step FuzzStep, host string, scope *ScanScope) (deciding []string, inHost bool) {
	deciding = fuzzTokenRe.FindAllString(fuzzHostLine(step.RawRequest), -1)
	if inHost = len(deciding) > 0; inHost {
		host = ""
	}
	if fields := strings.Fields(step.RawRequest); len(fields) > 1 && scope.hasPathRules(host) {
		path, _, _ := strings.Cut(fields[1], "?")
		for _, token := range fuzzTokenRe.FindAllString(path, -1) {
			if !slices.Contains(deciding, token) {
				deciding = append(deciding, token)
			}
		}
	}
	return deciding, inHost
}

func checkFuzzLists(ctx context.Context, step FuzzStep, mode string, active []FuzzPosition, deciding []string,
	paths []string, scope *ScanScope, reqFile string) (checkedFuzzLists, error) {

	out := checkedFuzzLists{paths: slices.Clone(paths), lists: map[string][]string{}}
	host, target := fuzzHostLine(step.RawRequest), strings.Fields(step.RawRequest)[1]

	resting := map[string]string{}
	var positions []int // those that decide
	hostMarks := 0
	for i, p := range active {
		resting[p.Token] = p.RestingValue
		if !slices.Contains(deciding, p.Token) {
			continue
		}
		where := "path"
		if strings.Contains(host, p.Token) {
			where = "host name"
			hostMarks++
		}
		if hostMarks > 1 && mode != "sniper" {
			return out, errors.New("Two positions are marked in the host name, so the names they make together " +
				"cannot be checked against the scope. Mark one position there and put the whole names in its wordlist.")
		}
		if strings.TrimSpace(p.Encoder) != "" && mode != "sniper" {
			return out, fmt.Errorf("%s is in the %s and has an encoder, so what is sent cannot be checked "+
				"against the scope. Remove the encoder.", p.Token, where)
		}
		positions = append(positions, i)
	}

	inScope := func(host, target string) bool {
		return scope.AllowsURL(fuzzRequestURL("GET "+strings.ReplaceAll(target, " ", "%20")+"\nHost: "+host+"\n", step.Scheme))
	}
	// usable leaves out what never belongs in a host name. ffuf fills in the other positions after this one,
	// so a value may not hold one of their names either.
	usable := func(i int, value string) bool {
		return !strings.Contains(value, "FUZZP") &&
			(!strings.Contains(host, active[i].Token) || !strings.ContainsAny(value, " \t"))
	}

	words := make([][]string, len(active))
	read := map[string][]string{}
	for i, p := range active {
		// Pitchfork pairs its lists line by line, so a line left out of one is left out of all of them.
		if !slices.Contains(positions, i) && mode != "pitchfork" {
			continue
		}
		if read[paths[i]] == nil {
			list, err := readFuzzWordlist(ctx, paths[i])
			if errors.Is(err, errFuzzListTooLarge) {
				return out, fmt.Errorf("The wordlist of %s is too large to check against the scope, and it decides "+
					"which addresses are requested. Use a list of at most %d values.", p.Token, maxFuzzHostValues)
			}
			if err != nil {
				return out, fmt.Errorf("The wordlist of %s could not be read, so the addresses it leads to could not "+
					"be checked against the scope.", p.Token)
			}
			read[paths[i]] = list
		}
		words[i] = read[paths[i]]
	}
	// An empty line in a list of hosts asks no host, so it is not counted.
	blank := func(i int, value string) bool {
		return strings.TrimSpace(value) == "" && strings.Contains(host, active[i].Token)
	}

	keep := make([]map[int]bool, len(active)) // the lines of each list that may be sent
	switch mode {
	case "sniper":
		// Sniper tries one mark at a time and sends the others as they are, so an address is tried once for
		// every mark in it, and is as written while a mark elsewhere is tried.
		atRest := func(s string) string {
			for token, value := range resting {
				s = strings.ReplaceAll(s, token, value)
			}
			return s
		}
		if !inScope(atRest(host), atRest(target)) {
			out.outOfScope = true
			return out, errors.New(notSentTo(scope, atRest(host)+atRest(target),
				fuzzRequestURL("GET "+atRest(target)+"\nHost: "+atRest(host)+"\n", step.Scheme)))
		}
		path, query, asked := strings.Cut(target, "?")
		if asked {
			query = "?" + query
		}
		first := positions[0]
		lines := map[int]bool{}
		for line, value := range words[first] {
			if blank(first, value) {
				continue
			}
			ok := usable(first, value)
			for _, m := range fuzzTokenRe.FindAllStringIndex(host, -1) {
				ok = ok && inScope(atRest(host[:m[0]])+value+atRest(host[m[1]:]), atRest(target))
			}
			for _, m := range fuzzTokenRe.FindAllStringIndex(path, -1) {
				ok = ok && inScope(atRest(host), atRest(path[:m[0]])+value+atRest(path[m[1]:]+query))
			}
			out.count(lines, line, ok)
		}
		for i := range active {
			keep[i], words[i] = lines, words[first]
		}
	case "pitchfork":
		first := positions[0]
		lines := map[int]bool{}
		for line, value := range words[first] {
			if blank(first, value) {
				continue
			}
			ok := true
			var pairs []string
			for _, i := range positions {
				if ok = ok && line < len(words[i]) && usable(i, words[i][line]); ok {
					pairs = append(pairs, active[i].Token, words[i][line])
				}
			}
			at := strings.NewReplacer(pairs...)
			out.count(lines, line, ok && inScope(at.Replace(host), at.Replace(target)))
		}
		for i := range active {
			keep[i] = lines
		}
	default:
		combinations := 1
		for _, i := range positions {
			keep[i] = map[int]bool{}
			combinations = min(combinations*max(len(words[i]), 1), maxFuzzHostValues+1)
		}
		if combinations > maxFuzzHostValues {
			// Too many to try each. Values that cannot climb stay below the path in front of the first mark.
			if hostMarks > 0 || !scope.settledBelow(fuzzRequestURL("GET "+target+"\nHost: "+host+"\n", step.Scheme)) {
				return out, errors.New("The marked positions make too many addresses to check against the scope. " +
					"Use shorter wordlists, pitchfork, or one position in the address.")
			}
			for _, i := range positions {
				for line, value := range words[i] {
					out.count(keep[i], line, usable(i, value) && !strings.ContainsAny(value, `%\`) &&
						!strings.Contains(value, "..") && !strings.HasSuffix(value, "."))
				}
			}
			break
		}
		// each calls try with every combination of the lines that pass, one line for each position.
		each := func(pass func(i, line int) bool, try func(chosen map[int]int, address string, ok bool)) {
			chosen := map[int]int{}
			var next func(at int, pairs []string)
			next = func(at int, pairs []string) {
				if at == len(positions) {
					r := strings.NewReplacer(pairs...)
					h, t := r.Replace(host), r.Replace(target)
					try(chosen, h+t, inScope(h, t))
					return
				}
				i := positions[at]
				for line, value := range words[i] {
					if !blank(i, value) && pass(i, line) {
						chosen[i] = line
						next(at+1, append(pairs[:len(pairs):len(pairs)], active[i].Token, value))
					}
				}
			}
			next(0, nil)
		}
		each(func(i, line int) bool { return usable(i, words[i][line]) },
			func(chosen map[int]int, _ string, ok bool) {
				for i, line := range chosen {
					if ok {
						keep[i][line] = true
					}
				}
			})
		for _, i := range positions {
			for line, value := range words[i] {
				if !blank(i, value) {
					out.count(keep[i], line, keep[i][line])
				}
			}
		}
		refused := ""
		if len(positions) > 1 {
			each(func(i, line int) bool { return keep[i][line] },
				func(_ map[int]int, address string, ok bool) {
					if !ok {
						refused = address
					}
				})
		}
		if refused != "" {
			out.outOfScope = true
			return out, fmt.Errorf("Some values lead out of scope only together, for example %s, and clusterbomb "+
				"tries every combination. Use pitchfork, or one position in the address.", refused)
		}
	}

	for _, i := range positions {
		if len(keep[i]) == 0 {
			out.outOfScope = true
			if strings.Contains(host, active[i].Token) {
				return out, fmt.Errorf("No host in the wordlist of %s is in scope, so nothing was sent. %s",
					active[i].Token, scope.howToAllowNames())
			}
			return out, fmt.Errorf("No address that the wordlist of %s leads to is in scope, so nothing was sent. "+
				"Change the scope rules if your program covers them.", active[i].Token)
		}
	}
	for i, p := range active {
		if keep[i] == nil {
			continue
		}
		list := make([]string, 0, len(keep[i]))
		for line, value := range words[i] {
			if keep[i][line] {
				list = append(list, value)
			}
		}
		out.paths[i] = strings.TrimSuffix(reqFile, ".req") + "-" + strings.Trim(p.Token, "{}") + ".txt"
		out.lists[out.paths[i]] = list
	}
	return out, nil
}

// count records whether a line of a list may be sent.
func (c *checkedFuzzLists) count(lines map[int]bool, line int, ok bool) {
	c.total++
	if ok {
		lines[line] = true
	} else {
		c.refused++
	}
}

// settledBelow reports whether every address below the fixed start of this one is in scope. The start ends
// at the last slash before the first mark.
func (s *ScanScope) settledBelow(address string) bool {
	address = untilQuery(address)
	marks := fuzzTokenRe.FindAllStringIndex(address, -1)
	if len(marks) == 0 {
		return s.AllowsURL(address)
	}
	for _, m := range marks {
		if strings.HasSuffix(address[:m[0]], ".") {
			return false // a value could turn this into two dots
		}
	}
	start := address[:strings.LastIndex(address[:marks[0][0]], "/")+1]
	subject, ok := NormalizeAuthority(start, "")
	if !ok || !s.AllowsURL(start) {
		return false
	}
	for _, r := range s.pathRulesOn(subject.Host) {
		if r.Effect == EffectDeny && strings.HasPrefix(strings.ToLower(r.Path)+"/", strings.ToLower(strings.TrimSuffix(subject.Path, "/"))+"/") {
			return false
		}
	}
	return true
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
