package utils

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

// Bug bounty programs ask for a header or User-Agent that names the tester, and some treat traffic
// without it as an attack. This file puts the values of ResolveEngagementConfig on everything the
// framework sends to a target. A new tool that sends requests to a target needs a line in httpTools, or
// TestEveryContainerIsClassified fails.

// TargetHTTP is what a person set for the traffic to one target. An empty field was not set.
type TargetHTTP struct {
	HeaderName  string
	HeaderValue string
	UserAgent   string
	// Tag is the part that has to follow a User-Agent a request already has, in append mode.
	Tag    string
	MaxRPS float64
}

func (t TargetHTTP) headerLine() string {
	if t.HeaderName == "" {
		return ""
	}
	return t.HeaderName + ": " + t.HeaderValue
}

func (t TargetHTTP) isEmpty() bool { return t == TargetHTTP{} }

// LoadTargetHTTP reads the values for a target. An empty id gives those of Settings alone.
func LoadTargetHTTP(scopeTargetID string) (TargetHTTP, error) {
	if dbPool == nil {
		return TargetHTTP{}, nil
	}
	var cfg ResolvedEngagementConfig
	if scopeTargetID == "" {
		glob, err := LoadEngagementGlobals()
		if err != nil {
			return TargetHTTP{}, targetHTTPError(err)
		}
		cfg = ResolveEngagementFrom(nil, glob)
	} else {
		var err error
		if cfg, err = ResolveEngagementConfig(scopeTargetID); err != nil {
			return TargetHTTP{}, targetHTTPError(err)
		}
	}
	var out TargetHTTP
	for name, value := range cfg.HeaderMap() {
		out.HeaderName, out.HeaderValue = name, value
	}
	if cfg.IsSet("custom_user_agent") && validateEngagementHeaderValue(cfg.EffectiveUserAgent) == nil {
		out.UserAgent = cfg.EffectiveUserAgent
		if cfg.UserAgentMode == "append" {
			out.Tag = strings.TrimSpace(cfg.CustomUserAgent)
		}
	}
	if cfg.IsFromTarget("max_rps") {
		out.MaxRPS = cfg.MaxRPS
	}
	return out, nil
}

func targetHTTPError(err error) error {
	return fmt.Errorf("nothing was sent, because the custom header and User-Agent for this target could not be read: %w", err)
}

// ---------------------------------------------------------------------------
// One run, one set of values
// ---------------------------------------------------------------------------

type targetHTTPKey struct{}

// targetHTTPSource reads the values once. A failed read is tried again at the next request.
type targetHTTPSource struct {
	targetID func() (string, error)

	mu     sync.Mutex
	loaded bool
	value  TargetHTTP
	clock  *targetClock
}

// targetClock spaces out the requests the framework itself sends to one target, over all scans together.
type targetClock struct {
	mu   sync.Mutex
	next time.Time
}

var targetClocks sync.Map

// wait holds a request until the target's requests per second allow it.
func (s *targetHTTPSource) wait(ctx context.Context) error {
	target, err := s.get()
	if err != nil || target.MaxRPS <= 0 {
		return err
	}
	s.clock.mu.Lock()
	at := time.Now()
	if s.clock.next.After(at) {
		at = s.clock.next
	}
	s.clock.next = at.Add(time.Duration(float64(time.Second) / target.MaxRPS))
	s.clock.mu.Unlock()
	return sleepCtx(ctx, time.Until(at))
}

func newTargetHTTPSource(scopeTargetID string) *targetHTTPSource {
	return &targetHTTPSource{targetID: func() (string, error) { return scopeTargetID, nil }}
}

func (s *targetHTTPSource) get() (TargetHTTP, error) {
	if s == nil || s.targetID == nil {
		return LoadTargetHTTP("")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loaded {
		return s.value, nil
	}
	id, err := s.targetID()
	if err != nil {
		return TargetHTTP{}, targetHTTPError(err)
	}
	if s.value, err = LoadTargetHTTP(id); err != nil {
		return TargetHTTP{}, err
	}
	clock, _ := targetClocks.LoadOrStore(id, &targetClock{})
	s.clock, s.loaded = clock.(*targetClock), true
	return s.value, nil
}

// WithTargetHTTP makes everything started from the context carry the values of this target.
func WithTargetHTTP(ctx context.Context, scopeTargetID string) context.Context {
	return context.WithValue(ctx, targetHTTPKey{}, newTargetHTTPSource(scopeTargetID))
}

// withRunTargetHTTP does the same for a scan, whose row says which target it belongs to.
func withRunTargetHTTP(ctx context.Context, kind, runID string) context.Context {
	return context.WithValue(ctx, targetHTTPKey{}, &targetHTTPSource{targetID: func() (string, error) {
		_, id, err := scanRunRowFn(context.Background(), kind, runID)
		if errors.Is(err, pgx.ErrNoRows) {
			return "", nil
		}
		return id, err
	}})
}

func targetHTTPOf(ctx context.Context) *targetHTTPSource {
	source, _ := ctx.Value(targetHTTPKey{}).(*targetHTTPSource)
	return source
}

// ---------------------------------------------------------------------------
// Requests the framework sends itself
// ---------------------------------------------------------------------------

// addToRequest labels a request the framework makes up. The User-Agent replaces the framework's own.
func (t TargetHTTP) addToRequest(req *http.Request) {
	if t.HeaderName != "" && len(req.Header.Values(t.HeaderName)) == 0 {
		req.Header.Set(t.HeaderName, t.HeaderValue)
	}
	if t.UserAgent != "" {
		req.Header.Set("User-Agent", t.UserAgent)
	}
}

// labelRequest is for the framework's own clients that have only the context. It also keeps the rate.
func labelRequest(ctx context.Context, req *http.Request) error {
	source := targetHTTPOf(ctx)
	target, err := source.get()
	if err != nil {
		return err
	}
	target.addToRequest(req)
	return source.wait(req.Context())
}

// paceRedirects makes a client that follows redirects keep the rate on every hop. The header and
// User-Agent need nothing here: net/http repeats them on each hop.
func paceRedirects(ctx context.Context, client *http.Client) *http.Client {
	check, source := client.CheckRedirect, targetHTTPOf(ctx)
	paced := *client
	paced.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if check != nil {
			if err := check(req, via); err != nil {
				return err
			}
		} else if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return source.wait(ctx)
	}
	return &paced
}

// addToRawRequest labels a request a person recorded or wrote. What it already carries stays as it is,
// because that is the request they are testing. Append mode adds the tag to their User-Agent.
func (t TargetHTTP) addToRawRequest(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return raw
	}
	if t.HeaderName != "" {
		if _, ok := getRawRequestHeader(raw, t.HeaderName); !ok {
			raw = setRawRequestHeader(raw, t.HeaderName, t.HeaderValue)
		}
	}
	current, ok := getRawRequestHeader(raw, "User-Agent")
	switch {
	case !ok && t.UserAgent != "":
		raw = setRawRequestHeader(raw, "User-Agent", t.UserAgent)
	case ok && t.Tag != "" && !strings.Contains(current, t.Tag):
		raw = setRawRequestHeader(raw, "User-Agent", strings.TrimSpace(current+" "+t.Tag))
	}
	return raw
}

// addToTemplate labels the recorded request a triage run builds its probes from. The run makes up those
// probes, so a User-Agent a person set replaces the recorded one.
func (t TargetHTTP) addToTemplate(template *RequestTemplate) {
	if t.HeaderName != "" {
		if _, ok := template.HeaderValue(t.HeaderName); !ok {
			template.SetHeader(t.HeaderName, t.HeaderValue)
		}
	}
	current, _ := template.HeaderValue("User-Agent")
	switch {
	case t.UserAgent == "":
	case t.Tag == "" || current == "":
		template.SetHeader("User-Agent", t.UserAgent)
	case !strings.Contains(current, t.Tag):
		template.SetHeader("User-Agent", current+" "+t.Tag)
	}
}

// sendRawRequestFor is sendRawRequestWithNote with the header, User-Agent and rate of the target.
func sendRawRequestFor(scopeTargetID, raw, baseURL string, jar http.CookieJar) (int, map[string][]string, string, string, float64, error) {
	source := newTargetHTTPSource(scopeTargetID)
	target, err := source.get()
	if err == nil {
		err = source.wait(context.Background())
	}
	if err != nil {
		return 0, nil, "", "", 0, err
	}
	return sendRawRequestWithNote(target.addToRawRequest(raw), baseURL, jar)
}

// targetHTTPAddedNote tells the person at the repeater what goes out besides the request they see.
func targetHTTPAddedNote(scopeTargetID, raw string) string {
	target, err := LoadTargetHTTP(scopeTargetID)
	if err != nil || target.addToRawRequest(raw) == raw {
		return ""
	}
	return "Your custom header settings for this target were added to the request"
}

// ---------------------------------------------------------------------------
// Command line tools
// ---------------------------------------------------------------------------

// httpTool says how one tool in a container takes a header, a User-Agent and a rate. The first flag of a
// list is the one the framework writes, the others are different spellings a person can have used.
type httpTool struct {
	container string
	// program is the word the flags go after.
	program string
	headers []string
	// joined is set when one flag holds all headers: "\n" between them, or " " for separate values.
	joined string
	// agents is empty for a tool that takes the User-Agent as a header.
	agents []string
	// limit keeps the tool at or under the rate. Nil when it has no option for one.
	limit func(args *toolArgs, rps float64)
	// refuses gives the reason a header cannot be sent, or "".
	refuses func(line string) string
	// also passes the User-Agent on where the flags above do not reach.
	also func(args *toolArgs, userAgent string)
}

var httpTools = []httpTool{
	{container: "katana", program: "katana", headers: []string{"-H", "-headers"}, limit: limitKatana},
	{container: "httpx", program: "httpx", headers: []string{"-H", "-header"}, limit: limitHttpx},
	{container: "nuclei", program: "nuclei", headers: []string{"-H", "-header"}, limit: limitNuclei, also: nameScreenshotAgent},
	{container: "gospider", program: "gospider", headers: []string{"-H", "--header"}, agents: []string{"-u", "--user-agent"}},
	{container: "cewl", program: "cewl.rb", headers: []string{"--header", "-H"}, agents: []string{"--ua", "-u"}, refuses: cewlRefuses},
	{container: "ffuf", program: "ffuf", headers: []string{"-H"}, limit: limitFfuf},
	{container: "arjun", program: "arjun", headers: []string{"--headers"}, joined: "\n", limit: limitArjun},
	{container: "x8", program: "x8", headers: []string{"-H"}, joined: " ", limit: limitX8},
	{container: "linkfinder", program: "linkfinder.py", headers: []string{"-H", "--header"}},
	{container: "subdomainizer", program: "SubDomainizer.py", refuses: func(string) string {
		return "it has no option for one"
	}},
}

// CeWL splits a header at every colon and drops one that has more than one.
func cewlRefuses(line string) string {
	if strings.Count(line, ":") > 1 {
		return "it cannot send a value that contains a colon"
	}
	return ""
}

// The screenshot template sets a User-Agent of its own on every request. Our image lets a variable replace it.
func nameScreenshotAgent(a *toolArgs, userAgent string) {
	if _, template, _ := a.find("-t"); path.Base(template) == "screenshot.yaml" && !slices.Contains(*a, "agent="+userAgent) {
		a.add("-V", "agent="+userAgent)
	}
}

// toolArgs is what follows the program name on a command line.
type toolArgs []string

// find returns where the value of a flag is, or -1. at is the flag itself.
func (a toolArgs) find(flags ...string) (at int, value string, ok bool) {
	for i, arg := range a {
		for _, flag := range flags {
			if arg == flag {
				if i+1 < len(a) {
					return i, a[i+1], true
				}
				return i, "", true
			}
			if v, found := strings.CutPrefix(arg, flag+"="); found {
				return i, v, true
			}
		}
	}
	return -1, "", false
}

func (a toolArgs) number(fallback float64, flags ...string) float64 {
	_, value, ok := a.find(flags...)
	n, err := strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(value), "s"), 64)
	if !ok || err != nil {
		return fallback
	}
	return n
}

func (a *toolArgs) remove(flags ...string) {
	for {
		at, _, ok := a.find(flags...)
		if !ok {
			return
		}
		width := 2
		if !slices.Contains(flags, (*a)[at]) {
			width = 1
		}
		*a = slices.Delete(slices.Clone(*a), at, min(at+width, len(*a)))
	}
}

func (a *toolArgs) add(args ...string) { *a = append(slices.Clone(args), *a...) }

func (a *toolArgs) set(value string, flags ...string) {
	a.remove(flags...)
	a.add(flags[0], value)
}

// lower sets a flag to value unless the flag already asks for less. unset is what the tool does when the
// flag is missing. Zero means no limit in all of these tools.
func (a *toolArgs) lower(value, unset float64, flags ...string) {
	if now := a.number(unset, flags...); now <= 0 || now > value {
		a.set(formatNumber(value), flags...)
	}
}

// raise is the opposite, for a wait between requests.
func (a *toolArgs) raise(value float64, flags ...string) {
	if a.number(0, flags...) < value {
		a.set(formatNumber(value), flags...)
	}
}

func formatNumber(n float64) string { return strconv.FormatFloat(n, 'f', -1, 64) }

// The three ProjectDiscovery tools count whole requests per second. Their limits per minute let the
// whole minute go out at once, so under one per second they get a single worker that waits.

func limitKatana(a *toolArgs, rps float64) {
	rps = a.takePerMinute(rps, "-rlm", "-rate-limit-minute")
	if rps < 1 {
		a.set("1", "-c", "-concurrency")
		a.set("1", "-p", "-parallelism")
		a.raise(math.Ceil(1/rps), "-rd", "-delay")
	}
	a.lower(math.Max(1, math.Floor(rps)), 150, "-rl", "-rate-limit")
}

func limitHttpx(a *toolArgs, rps float64) {
	rps = a.takePerMinute(rps, "-rlm", "-rate-limit-minute")
	if rps < 1 {
		a.set("1", "-t", "-threads")
		a.set(formatNumber(math.Ceil(1/rps))+"s", "-delay")
	}
	a.lower(math.Max(1, math.Floor(rps)), 150, "-rl", "-rate-limit")
}

// takePerMinute drops a limit per minute and returns the lower of the two in requests per second.
func (a *toolArgs) takePerMinute(rps float64, flags ...string) float64 {
	if perMinute := a.number(0, flags...); perMinute > 0 {
		rps = math.Min(rps, perMinute/60)
	}
	a.remove(flags...)
	return rps
}

func limitNuclei(a *toolArgs, rps float64) {
	seconds := 1.0
	if _, value, ok := a.find("-rld", "-rate-limit-duration"); ok {
		if every, err := time.ParseDuration(value); err == nil && every > 0 {
			seconds = every.Seconds()
		}
	}
	if now := a.number(150, "-rl", "-rate-limit"); now > 0 && now/seconds <= rps {
		return
	}
	a.remove("-rld", "-rate-limit-duration")
	if rps < 1 {
		a.add("-rld", formatNumber(math.Ceil(1/rps))+"s")
	}
	a.set(formatNumber(math.Max(1, math.Floor(rps))), "-rl", "-rate-limit")
}

func limitFfuf(a *toolArgs, rps float64) {
	if rps < 1 {
		a.set("1", "-t")
		a.raise(math.Ceil(1/rps), "-p")
	}
	a.lower(math.Max(1, math.Floor(rps)), 0, "-rate")
}

// Arjun uses one thread as soon as it has a delay.
func limitArjun(a *toolArgs, rps float64) {
	if rps < 1 {
		a.raise(math.Ceil(1/rps), "-d")
	}
	a.lower(math.Max(1, math.Floor(rps)), 0, "--rate-limit")
}

// x8 has no rate, only a wait in milliseconds that every worker keeps by itself.
func limitX8(a *toolArgs, rps float64) {
	workers := math.Max(1, a.number(1, "-W", "--workers"))
	a.raise(math.Ceil(1000*workers/rps), "--delay", "-d")
}

// headerNames lists the headers a command line already sets, in lower case.
func (tool httpTool) headerNames(args toolArgs) map[string]bool {
	names := map[string]bool{}
	add := func(line string) {
		if name, _, ok := strings.Cut(line, ":"); ok {
			names[strings.ToLower(strings.TrimSpace(name))] = true
		}
	}
	for rest := args; len(tool.headers) > 0; {
		at, value, ok := rest.find(tool.headers...)
		if !ok {
			break
		}
		for _, line := range strings.Split(value, "\n") {
			add(line)
		}
		rest = rest[at+1:]
		if tool.joined == " " {
			for _, line := range rest {
				if strings.HasPrefix(line, "-") {
					break
				}
				add(line)
			}
		}
	}
	return names
}

func (tool httpTool) addHeader(args *toolArgs, line string) {
	at, value, ok := args.find(tool.headers...)
	switch {
	case ok && tool.joined == "\n":
		args.set(line+"\n"+value, tool.headers...)
	case ok && tool.joined == " ":
		*args = slices.Insert(slices.Clone(*args), at+1, line)
	default:
		args.add(tool.headers[0], line)
	}
}

// apply writes the values into a command line. What a person set for the tool itself stays: a header of
// the same name, a User-Agent, a lower rate. Applying it twice changes nothing.
func (tool httpTool) apply(args toolArgs, target TargetHTTP) (toolArgs, []string) {
	var notes []string
	names := tool.headerNames(args)
	send := func(line string) {
		if tool.refuses != nil {
			if why := tool.refuses(line); why != "" {
				name, _, _ := strings.Cut(line, ":")
				notes = append(notes, fmt.Sprintf("Your %s was not sent, because %s.", name, why))
				return
			}
		}
		tool.addHeader(&args, line)
	}
	if target.HeaderName != "" && !names[strings.ToLower(target.HeaderName)] {
		send(target.headerLine())
	}
	if target.UserAgent != "" && !names["user-agent"] {
		if len(tool.agents) == 0 {
			send("User-Agent: " + target.UserAgent)
		} else if _, _, set := args.find(tool.agents...); !set {
			args.add(tool.agents[0], target.UserAgent)
		}
		if tool.also != nil {
			tool.also(&args, target.UserAgent)
		}
	}
	if target.MaxRPS > 0 && tool.limit != nil {
		tool.limit(&args, target.MaxRPS)
	}
	return args, notes
}

// httpToolFor recognises a tool by its container and its program. at is where its flags start.
func httpToolFor(argv []string) (tool httpTool, at int, ok bool) {
	for i, arg := range argv {
		name, isTool := strings.CutPrefix(arg, "ars0n-framework-v2-")
		if !isTool {
			continue
		}
		for _, tool := range httpTools {
			if name != tool.container+"-1" {
				continue
			}
			for j := i + 1; j < len(argv) && !strings.HasPrefix(argv[j], "-"); j++ {
				if path.Base(argv[j]) == tool.program {
					return tool, j + 1, true
				}
			}
		}
		return httpTool{}, 0, false
	}
	return httpTool{}, 0, false
}

// targetHTTPCommand is the one place that puts the values on a tool's command line. Every command goes
// through it in newTaggedDockerCommand. A runner that stores its command calls it first, so the stored
// command is the one that ran.
func targetHTTPCommand(ctx context.Context, argv []string) ([]string, []string, error) {
	tool, at, ok := httpToolFor(argv)
	if !ok {
		return argv, nil, nil
	}
	target, err := targetHTTPOf(ctx).get()
	if err != nil {
		return argv, nil, err
	}
	if target.isEmpty() {
		return argv, nil, nil
	}
	args, notes := tool.apply(toolArgs(slices.Clone(argv[at:])), target)
	return append(slices.Clone(argv[:at]), args...), notes, nil
}

// withTargetHTTPArgs is targetHTTPCommand for a runner that only wants to store the command. An error is
// left to newTaggedDockerCommand, which refuses to start the tool.
func withTargetHTTPArgs(ctx context.Context, argv []string) []string {
	argv, _, _ = targetHTTPCommand(ctx, argv)
	return argv
}
