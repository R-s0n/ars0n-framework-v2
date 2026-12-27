package utils

import (
	"context"
	_ "embed"
	"fmt"
	"maps"
	"os/exec"
	"slices"
	"strings"
)

// A login page of somebody else is one redirect away from most applications. An attack tool that follows it
// sends its requests there, so every tool needs a line in toolRedirects, or
// TestEveryAttackToolStaysOnItsHost fails.

type redirectsOf struct {
	// off are the settings that make the tool follow redirects to any host. on is the one against it.
	off []string
	on  string
	// python is set when the tool runs with the scope guard, which follows redirects on the same host.
	python bool
	// ask is set when nothing can stop the tool: it only runs on an address that stays on its host.
	ask bool
	// never is how we know that the tool follows no redirect by itself.
	never string
}

var toolRedirects = map[string]redirectsOf{
	"nomore403": {off: []string{"redirect"}},
	"forbidden": {python: true},

	"wcvs":      {never: "tried against a redirect"},
	"cacheboom": {python: true},

	"commix":  {on: "ignoreRedirects"},
	"sstimap": {python: true},
	"tinja":   {ask: true},

	"graphql-cop":  {python: true},
	"clairvoyance": {python: true},
	"graphw00f":    {python: true},

	"snallygaster": {python: true},
	"mantra":       {ask: true},
	"trufflehog":   {ask: true},
	"git-dumper":   {python: true},
	"gittools":     {never: "curlWithTargetHeaders"},

	"lfimap":  {python: true},
	"lfihunt": {python: true},

	"upload-bypass": {python: true},
	"jwt-tool":      {python: true},
	"pphack":        {ask: true},

	"nuclei-dast": {off: []string{"followRedirects"}},
	"recollapse":  {never: "the framework sends, and reads the redirect itself"},
	"ssrfmap":     {python: true},

	"smugglex":   {never: "tried against a redirect"},
	"http2smugl": {never: "sends raw requests"},

	"sqlmap":       {on: "ignoreRedirects"},
	"ghauri":       {python: true},
	"sqlidetector": {python: true},

	"dalfox":  {off: []string{"followRedirects"}},
	"domdig":  {ask: true},
	"xssfuzz": {python: true},
}

// settings are the tool's settings without a redirect to another host.
func (r redirectsOf) settings(settings map[string]any) map[string]any {
	if r.on == "" && len(r.off) == 0 {
		return settings
	}
	if settings = maps.Clone(settings); settings == nil {
		settings = map[string]any{}
	}
	for _, key := range r.off {
		delete(settings, key)
	}
	if r.on != "" {
		settings[r.on] = true
	}
	return settings
}

// stayOnHost is the shared step of all attack tools that keeps their redirects on the host of the vector. It
// returns the settings to use and the arguments for docker exec.
func stayOnHost(ctx context.Context, scopeTargetID string, tool VectorTool, v VectorInput, settings map[string]any, folder string) (map[string]any, []string, error) {
	how := toolRedirects[tool.Key]
	if !how.ask && !how.python {
		return how.settings(settings), nil, nil
	}
	scope := LoadScanScope(scopeTargetID)
	method := strings.ToUpper(strings.TrimSpace(v.Method))
	if how.ask && (method == "" || method == "GET") {
		address := v.TargetURL()
		auth := resolveCrawlAuth(scopeTargetID, extractDomain(address), true)
		if next := redirectsElsewhere(ctx, scope, address, auth); next != "" {
			return nil, nil, fmt.Errorf("Not tested: this address redirects to %s, and %s would follow it there", untilQuery(next), tool.Name)
		}
	}
	if !how.python {
		return settings, nil, nil
	}
	args, err := pythonScopeGuard(ctx, scope, tool.Container, folder, false)
	if err != nil {
		return nil, nil, fmt.Errorf("UNTESTED: %w", err)
	}
	return settings, args, nil
}

//go:embed scopeguard/sitecustomize.py
var scopeGuard string

// pythonScopeGuard puts the scope guard in a container, in a folder of its own, and returns the arguments
// for docker exec that load it. anyHost lets the tool follow redirects to other hosts that no rule denies.
func pythonScopeGuard(ctx context.Context, scope *ScanScope, container, folder string, anyHost bool) ([]string, error) {
	if !IsSafeContainerPath(folder) {
		return nil, fmt.Errorf("unsafe container path: %q", folder)
	}
	own, err := exec.CommandContext(ctx, "docker", "exec", container,
		"sh", "-c", `mkdir -p "$1" && printf %s "$PYTHONPATH"`, "_", folder).Output()
	if err == nil {
		err = writeContainerFile(ctx, container, folder+"/sitecustomize.py", scopeGuard)
	}
	if err != nil {
		return nil, fmt.Errorf("the scope rules could not be given to the tool: %w", err)
	}
	_, deny, _ := scope.URLPatterns()
	args := []string{"-e", "PYTHONPATH=" + strings.TrimSuffix(folder+":"+string(own), ":"), "-e", "SCOPE_DENY=" + deny}
	if anyHost {
		args = append(args, "-e", "SCOPE_REDIRECTS=any")
	}
	return args, nil
}

// withExecArgs puts arguments of docker exec in a command that starts with "docker exec".
func withExecArgs(command, args []string) []string {
	return slices.Concat(command[:2], args, command[2:])
}

// redirectsElsewhere is where an address redirects to when that is another host or out of scope, or "".
func redirectsElsewhere(ctx context.Context, scope *ScanScope, address string, auth crawlAuth) string {
	host := extractDomain(address)
	for hop := 0; hop < 5; hop++ {
		_, next, err := seedAnswer(ctx, address, auth)
		if err != nil || next == "" || next == address {
			return ""
		}
		if !strings.EqualFold(extractDomain(next), host) || !scope.AllowsURL(next) {
			return next
		}
		address = next
	}
	return ""
}
