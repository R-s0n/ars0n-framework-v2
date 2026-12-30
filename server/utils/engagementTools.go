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
	// AskFor is the name to ask the server at AskAt for. That server has several sites and shows none of them
	// to a request that only names its address. See serverIdentity.go.
	AskFor string
	AskAt  string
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
	if scopeTargetID != "" {
		var address string
		err := dbPool.QueryRow(context.Background(),
			`SELECT ask_for_host, scope_target FROM scope_targets WHERE id = $1`, scopeTargetID).Scan(&out.AskFor, &address)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return TargetHTTP{}, targetHTTPError(err)
		}
		if out.AskFor != "" {
			out.AskAt = hostFromScopeTarget(address)
		}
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

type askForKey struct{}

// withAskFor makes everything started from the context ask the server at address for this name.
func withAskFor(ctx context.Context, address, name string) context.Context {
	if name == "" {
		return ctx
	}
	return context.WithValue(ctx, askForKey{}, [2]string{hostFromURL(address), name})
}

// targetHTTPFor is what the traffic of this context carries.
func targetHTTPFor(ctx context.Context) (TargetHTTP, error) {
	target, err := targetHTTPOf(ctx).get()
	if ask, ok := ctx.Value(askForKey{}).([2]string); ok {
		target.AskAt, target.AskFor = ask[0], ask[1]
	}
	return target, err
}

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
	if t.AskFor != "" && (req.Host == "" || req.Host == req.URL.Host) && strings.EqualFold(req.URL.Hostname(), t.AskAt) {
		req.Host = t.AskFor
	}
}

// labelRequest is for the framework's own clients that have only the context. It also keeps the rate.
func labelRequest(ctx context.Context, req *http.Request) error {
	source := targetHTTPOf(ctx)
	target, err := targetHTTPFor(ctx)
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
	if t.AskFor != "" {
		host, ok := template.HeaderValue("Host")
		if !ok {
			host = template.URL
		}
		if strings.EqualFold(hostOf(host), t.AskAt) {
			template.SetHeader("Host", t.AskFor)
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
	// rate are the flags with which a person can have typed a rate, and limit writes the one of the target.
	// Both are empty when the tool has no option for it. slider is its key in Settings > Rate limits.
	rate   []string
	limit  func(args *toolArgs, rps float64)
	slider string
	// refuses gives the reason a header cannot be sent, or "".
	refuses func(line string) string
	// also passes the User-Agent on where the flags above do not reach.
	also func(args *toolArgs, userAgent string)
}

var httpTools = []httpTool{
	{container: "katana", program: "katana", headers: []string{"-H", "-headers"},
		rate: []string{"-rl", "-rate-limit", "-rlm", "-rate-limit-minute"}, limit: limitKatana, slider: "katana"},
	{container: "httpx", program: "httpx", headers: []string{"-H", "-header"},
		rate: []string{"-rl", "-rate-limit", "-rlm", "-rate-limit-minute"}, limit: limitHttpx, slider: "httpx"},
	{container: "nuclei", program: "nuclei", headers: []string{"-H", "-header"}, also: nameScreenshotAgent,
		rate: []string{"-rl", "-rate-limit"}, limit: limitNuclei, slider: "nuclei"},
	{container: "gospider", program: "gospider", headers: []string{"-H", "--header"}, agents: []string{"-u", "--user-agent"}, refuses: gospiderRefuses},
	{container: "cewl", program: "cewl.rb", headers: []string{"--header", "-H"}, agents: []string{"--ua", "-u"}, refuses: cewlRefuses},
	{container: "ffuf", program: "ffuf", headers: []string{"-H"},
		rate: []string{"-rate"}, limit: limitFfuf, slider: "ffuf"},
	{container: "arjun", program: "arjun", headers: []string{"--headers"}, joined: "\n",
		rate: []string{"--rate-limit"}, limit: limitArjun},
	{container: "x8", program: "x8", headers: []string{"-H"}, joined: " ",
		rate: []string{"--delay", "-d"}, limit: limitX8},
	{container: "linkfinder", program: "linkfinder.py", headers: []string{"-H", "--header"}},
	{container: "subdomainizer", program: "SubDomainizer.py", refuses: func(string) string {
		return "it has no option for one"
	}},
}

// GoSpider asks for the address on its command line, whatever Host header it is given (measured).
func gospiderRefuses(line string) string {
	if strings.HasPrefix(line, "Host:") {
		return "it always asks for the address itself. A server that only shows its page by name looks empty to it"
	}
	return ""
}

// CeWL splits a header at every colon and drops one that has more than one.
func cewlRefuses(line string) string {
	if strings.Count(line, ":") > 1 {
		return "it cannot send a value that contains a colon"
	}
	return ""
}

// The template for pages by name sets a User-Agent of its own on every request. A variable replaces it.
func nameScreenshotAgent(a *toolArgs, userAgent string) {
	if _, template, _ := a.find("-t"); template == screenshotByNameTemplate && !slices.Contains(*a, "agent="+userAgent) {
		a.add("-V", "agent="+userAgent)
	}
}

func (a toolArgs) takesScreenshots() bool {
	_, template, _ := a.find("-t")
	return path.Base(template) == "screenshot.yaml" || template == screenshotByNameTemplate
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

// names reports whether the command line is about this host. One that reads its addresses from a file is
// taken to be: the file holds what is in scope, and for a target that is asked for a name that is its address.
func (a toolArgs) names(host string) bool {
	if host == "" || slices.ContainsFunc(a, func(arg string) bool { return strings.Contains(arg, host) }) {
		return true
	}
	return !slices.ContainsFunc(a, func(arg string) bool { return strings.Contains(arg, "://") })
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

// raise sets a wait between requests, unless the wait is longer already.
func (a *toolArgs) raise(value float64, flags ...string) {
	if a.number(0, flags...) < value {
		a.set(formatNumber(value), flags...)
	}
}

func formatNumber(n float64) string { return strconv.FormatFloat(n, 'f', -1, 64) }

// pickRate is the one rule for how fast a tool goes, in requests per second: the rate typed in the tool's
// own settings, then the one of the target, then the slider in Settings > Rate limits, then the tool's own.
// 0 means that nothing was set. A slider nobody moved does not replace a tool's own rate.
func pickRate(typed, target float64, slider string, own float64) float64 {
	switch {
	case typed > 0:
		return typed
	case target > 0:
		return target
	case slider == "":
		return own
	}
	if set := GetRateLimit(slider); set != rateSliderDefaults[slider] || own == 0 {
		return float64(set)
	}
	return own
}

type ownRateKey struct{}

// withOwnRate is for a runner that starts a tool slower than the slider does by default.
func withOwnRate(ctx context.Context, rps float64) context.Context {
	return context.WithValue(ctx, ownRateKey{}, rps)
}

// setRate writes the rate that pickRate chose. Nuclei opens the pages of a screenshot run without looking at
// its rate, as measured, so for those the slider sets how many are open at once. See screenshotPages.
func (tool httpTool) setRate(args *toolArgs, target, own float64) {
	if tool.limit == nil || args.takesScreenshots() {
		return
	}
	typed := 0.0
	for _, flag := range tool.rate {
		typed = math.Max(typed, args.number(0, flag))
	}
	switch rate := pickRate(typed, target, tool.slider, own); {
	case typed > 0 || rate <= 0:
	case target > 0:
		tool.limit(args, rate)
	default:
		args.set(formatNumber(rate), tool.rate...)
	}
}

// rateNote tells about a rate that was typed for the tool and is higher than the one of the target. It wins,
// but a program that has a limit bans people for it.
func (tool httpTool) rateNote(args toolArgs, target float64) string {
	if target <= 0 || tool.program == "x8" {
		return ""
	}
	typed := args.number(0, tool.rate...)
	if _, _, ok := args.find("-rlm", "-rate-limit-minute"); ok {
		typed = math.Max(args.number(0, "-rlm", "-rate-limit-minute")/60, args.number(0, "-rl", "-rate-limit"))
	}
	if _, window, ok := args.find("-rld", "-rate-limit-duration"); ok {
		if d, err := time.ParseDuration(window); err == nil && d > 0 {
			typed /= d.Seconds()
		}
	}
	// Below one per second the limit functions write a rate of 1 and a pause.
	if typed <= math.Max(1, target) {
		return ""
	}
	return fmt.Sprintf("The tool's own settings allow %s requests per second. That is more than the %s you set for this target.",
		formatNumber(math.Round(typed*10)/10), formatNumber(target))
}

// withFfufRate is for HTTP request flows, which write the headers into the request themselves.
func withFfufRate(argv []string, target float64) []string {
	args := toolArgs(argv)
	httpTools[slices.IndexFunc(httpTools, func(tool httpTool) bool { return tool.program == "ffuf" })].setRate(&args, target, 0)
	return args
}

// The three ProjectDiscovery tools count whole requests per second. Their limits per minute let the
// whole minute go out at once, so under one per second they get a single worker that waits.

func limitKatana(a *toolArgs, rps float64) {
	if rps < 1 {
		a.set("1", "-c", "-concurrency")
		a.set("1", "-p", "-parallelism")
		a.raise(math.Ceil(1/rps), "-rd", "-delay")
	}
	a.set(wholeRate(rps), "-rl", "-rate-limit", "-rlm", "-rate-limit-minute")
}

func limitHttpx(a *toolArgs, rps float64) {
	if rps < 1 {
		a.set("1", "-t", "-threads")
		a.set(formatNumber(math.Ceil(1/rps))+"s", "-delay")
	}
	a.set(wholeRate(rps), "-rl", "-rate-limit", "-rlm", "-rate-limit-minute")
}

func wholeRate(rps float64) string { return formatNumber(math.Max(1, math.Floor(rps))) }

func limitNuclei(a *toolArgs, rps float64) {
	a.remove("-rld", "-rate-limit-duration")
	if rps < 1 {
		a.add("-rld", formatNumber(math.Ceil(1/rps))+"s")
	}
	a.set(wholeRate(rps), "-rl", "-rate-limit")
}

func limitFfuf(a *toolArgs, rps float64) {
	if rps < 1 {
		a.set("1", "-t")
		a.raise(math.Ceil(1/rps), "-p")
	}
	a.set(wholeRate(rps), "-rate")
}

// Arjun uses one thread as soon as it has a delay.
func limitArjun(a *toolArgs, rps float64) {
	if rps < 1 {
		a.raise(math.Ceil(1/rps), "-d")
	}
	a.set(wholeRate(rps), "--rate-limit")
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
// the same name, a User-Agent, a rate. Applying it twice changes nothing.
func (tool httpTool) apply(args toolArgs, target TargetHTTP, ownRate float64) (toolArgs, []string) {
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
	if target.AskFor != "" && !names["host"] && args.names(target.AskAt) {
		if _, _, browser := args.find("-headless", "-hl", "-hybrid", "-hh"); browser {
			// Chromium opens no page at all with a Host header of its own (measured with Katana and Nuclei).
			notes = append(notes, "A browser cannot ask for "+target.AskFor+", so this run saw what the address itself shows.")
		} else {
			send("Host: " + target.AskFor)
		}
	}
	userAgent := target.UserAgent
	if userAgent == "" && args.takesScreenshots() {
		// Nuclei picks an old browser at random, and some sites then only say that they do not support it.
		userAgent = browserUserAgent
	}
	if userAgent != "" && !names["user-agent"] {
		if len(tool.agents) == 0 {
			send("User-Agent: " + userAgent)
		} else if _, _, set := args.find(tool.agents...); !set {
			args.add(tool.agents[0], userAgent)
		}
		if tool.also != nil {
			tool.also(&args, userAgent)
		}
	}
	if note := tool.rateNote(args, target.MaxRPS); note != "" && tool.limit != nil {
		notes = append(notes, note)
	}
	tool.setRate(&args, target.MaxRPS, ownRate)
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
	target, err := targetHTTPFor(ctx)
	if err != nil {
		return argv, nil, err
	}
	ownRate, _ := ctx.Value(ownRateKey{}).(float64)
	args, notes := tool.apply(toolArgs(slices.Clone(argv[at:])), target, ownRate)
	return append(slices.Clone(argv[:at]), args...), notes, nil
}

// withTargetHTTPArgs is targetHTTPCommand for a runner that only wants to store the command. An error is
// left to newTaggedDockerCommand, which refuses to start the tool.
func withTargetHTTPArgs(ctx context.Context, argv []string) []string {
	argv, _, _ = targetHTTPCommand(ctx, argv)
	return argv
}
