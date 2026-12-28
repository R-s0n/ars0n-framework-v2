package utils

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"
)

// Running Katana and GoSpider across every host an operator selected.
//
// The archive tools got the same ability first (urlArchiveRun.go) and the shape is deliberately
// the same, but the reasons are different and only one of them carries over.
//
// These crawlers SEND REQUESTS. That changes two things. Admission stops being a formality: a host
// the operator excluded must never receive traffic, so ScanScope decides per host and a refusal
// skips that host rather than the run. And credentials stop being safe to hoist: the material that
// unlocks the target is not material an adjacent host is entitled to, and an adjacent host can sit
// on a completely different registrable domain.
//
// One process per host, and that is forced rather than chosen. katana's -H and gospider's
// --cookie/-H are process-global flags: a single process seeded with several hosts sends the same
// Authorization and Cookie headers to all of them. There is no way to vary them within one process,
// so the per-host answer has nowhere to live except a per-host process.

// crawlAuth is the credential material approved for ONE host, and nothing else.
//
// It exists because ffufAuthMaterial returns a flat (headers, cookie) pair with no host attached,
// which is safe only while a crawl has exactly one seed. Resolving that once and passing it to
// every host would hand the target's session to third-party origins, which is precisely what
// ScopedAuthContext.For refuses to do. Withheld records WHY nothing is being sent, so a host that
// crawled a login wall is not later read as an application with nothing on it.
type crawlAuth struct {
	Headers  []NameVal
	Cookie   string
	Source   string
	Withheld string
	// HostOnly means part of this belongs to this one host, so not even a sibling subdomain may see it.
	HostOnly bool
	// TypedHeaders and TypedCookie come from the tool's own settings. They are set only for a host that
	// TypedCredentialsGoTo names, whose hosts TypedFor describes as a pattern.
	TypedHeaders []NameVal
	TypedCookie  string
	TypedFor     string
}

func (a crawlAuth) sends() bool { return len(a.Headers) > 0 || strings.TrimSpace(a.Cookie) != "" }

func (a crawlAuth) sendsTyped() bool {
	return len(a.TypedHeaders) > 0 || strings.TrimSpace(a.TypedCookie) != ""
}

// addTyped adds the headers and the cookie typed into a tool's settings, when host is one they are for.
func (a crawlAuth) addTyped(targetHost, host string, headers []NameVal, cookie string) crawlAuth {
	if len(headers) == 0 && strings.TrimSpace(cookie) == "" {
		return a
	}
	if !TypedCredentialsGoTo(targetHost, host) {
		a.Withheld = strings.TrimPrefix(a.Withheld+"; "+typedCredentialsNote(host), "; ")
		return a
	}
	a.TypedHeaders, a.TypedCookie = headers, cookie
	a.TypedFor, _ = scopeRuleHostPattern(ScopeRule{Kind: KindSubtree, Value: targetHost})
	return a
}

// resolveCrawlAuth answers "what may this host be sent" using the same helper every other scanner
// in this codebase uses, rather than a second implementation of cookie scoping.
//
// The rule it inherits: headers travel only to the exact host they were captured from or that the
// operator explicitly declared, and cookies travel only across one registrable domain, the way a
// browser would scope them. TestCredentialsAreScopedToTheirHost pins it.
func resolveCrawlAuth(scopeTargetID, host string, useSavedSession bool) crawlAuth {
	if !useSavedSession {
		return crawlAuth{Withheld: "the tool's saved-session switch is off"}
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return crawlAuth{Withheld: "no host to scope credentials to"}
	}

	saved := LoadScopedAuthContext(scopeTargetID)
	material, reason := saved.For(host)
	if material == nil {
		if reason == "" {
			reason = "no_credentials_for_host"
		}
		return crawlAuth{Withheld: reason}
	}

	out := crawlAuth{Cookie: material.Cookies, Source: authMaterialSource(material)}
	// A cookie that a made-up neighbour on the same domain would not be given is this host's alone.
	sibling, _ := saved.For("neighbour." + RegistrableDomain(host))
	out.HostOnly = material.Cookies != "" && (sibling == nil || sibling.Cookies != material.Cookies)
	for name, value := range material.Headers {
		if strings.TrimSpace(name) == "" {
			continue
		}
		if sibling == nil || sibling.Headers[name] != value {
			out.HostOnly = true
		}
		out.Headers = append(out.Headers, NameVal{Name: name, Value: value})
	}
	// Go randomises map iteration, so two identical runs would otherwise produce two different
	// command lines. The command is stored and compared by operators; it should not shuffle.
	sort.Slice(out.Headers, func(i, j int) bool { return out.Headers[i].Name < out.Headers[j].Name })
	return out
}

// crawlHostOutcome is one host's crawl, before its URLs are folded into the run.
type crawlHostRun struct {
	Command  []string
	Stdout   string
	Stderr   string
	Err      error
	Elapsed  time.Duration
	TimedOut bool
	Auth     crawlAuth
}

// crawlSeedURL decides what to actually point the crawler at for one host.
//
// The baseUrl override belongs to the DIRECT host alone. It is the probe's redirect-corrected
// origin for the scope target, so applying it to every host would crawl the same origin N times
// under N different host labels and report the results as if they came from the adjacent hosts.
func crawlSeedURL(t ScanHostTarget, baseURL string) string {
	if t.IsDirect && strings.TrimSpace(baseURL) != "" {
		return strings.TrimSpace(baseURL)
	}
	return t.URL
}

// signOutAddress matches a page that ends the session. A crawl that sends one leaves these pages out, or
// every page after them would be the sign-in page.
const signOutAddress = `(?i)^[a-z]+://[^/?#]+/(?:[^?#]*/)?(?:log|sign)[-_]?(?:out|off)(?:[./?#;]|$)`

// confineKatana keeps a Katana crawl inside the target's scope, and one host's credentials on that host.
//
// Katana's own field scope is the registrable domain, so on its own it walks from the crawled host to
// every sibling it finds a link to: past the operator's deny rules, and with the crawled host's headers
// attached. The scope goes along as URL patterns. When a pattern cannot say it, or when the headers
// belong to one host only, the crawl stays on that host and -do still reports the links to the others.
//
// Redirects are off, because Katana checks its limits on links only: a redirect took it to any host at all,
// along with every header that Go's client does not know to be a credential. crawlStart follows the first
// page's redirects for it.
func confineKatana(cfg KatanaURLConfig, seedURL string, auth crawlAuth, scope *ScanScope) (KatanaURLConfig, []string) {
	var args []string
	allow, deny, exact := scope.URLPatterns()
	if auth.HostOnly || !exact {
		cfg.FieldScope = "fqdn"
		args = append(args, "-do")
	}
	args = append(args, "-dr")
	if auth.sendsTyped() && cfg.FieldScope != "fqdn" {
		cfg.FieldScope = "(?i)^" + auth.TypedFor + "$"
	}
	cfg.FieldScope = katanaFieldScope(cfg.FieldScope, extractDomain(seedURL))
	if allow != "" && exact {
		args = append(args, "-cs", allow)
	} else if _, all := scope.allowedPathsOn(extractDomain(seedURL)); !all {
		args = append(args, "-cs", scope.HostURLPattern(extractDomain(seedURL)))
	}
	// Katana splits this value on commas, which only a regex rule can contain. Such a rule is not exact,
	// so the crawl already stays on one host that passed it.
	if strings.Contains(deny, ",") {
		deny = ""
	}
	if auth.sends() || auth.sendsTyped() {
		deny = eitherPattern(deny, signOutAddress)
	}
	if deny != "" {
		args = append(args, "-cos", deny)
	}
	return cfg, args
}

// katanaInScope is where a crawl that sends no credentials starts, and what keeps it in scope.
func katanaInScope(ctx context.Context, address string, scope *ScanScope) (start string, args []string) {
	start, auth, _ := crawlStart(ctx, address, scope, func(string) crawlAuth { return crawlAuth{} })
	cfg, args := confineKatana(KatanaURLConfig{FieldScope: "rdn"}, start, auth, scope)
	return start, append([]string{"-fs", cfg.FieldScope}, args...)
}

// katanaCompanyInScope does the same for a finished command of the company crawl, whose settings can hold
// a field scope.
func katanaCompanyInScope(ctx context.Context, argv []string, address string, scope *ScanScope) []string {
	start, auth, _ := crawlStart(ctx, address, scope, func(string) crawlAuth { return crawlAuth{} })
	argv = slices.Clone(argv)
	argv[slices.Index(argv, "-u")+1] = start
	cfg := KatanaURLConfig{FieldScope: "rdn"}
	if at := slices.Index(argv, "-fs"); at >= 0 {
		cfg.FieldScope = argv[at+1]
		argv = slices.Delete(argv, at, at+2)
	}
	cfg, args := confineKatana(cfg, start, auth, scope)
	return append(append(argv, "-fs", cfg.FieldScope), args...)
}

// katanaFieldScope turns one of Katana's words for a field scope into the pattern it stands for. Katana
// compares the words with the host a crawl started from, which it does not record for a page out of
// robots.txt or sitemap.xml, so with a word it drops every page those two files name: on a site with a full
// sitemap the crawl ended at the first page.
func katanaFieldScope(word, host string) string {
	domain := RegistrableDomain(host)
	switch {
	case word == "fqdn", isIPLiteralHost(host) && (word == "rdn" || word == "dn"):
		return "(?i)^" + regexp.QuoteMeta(host) + "$"
	case word == "rdn":
		return `(?i)(?:^|\.)` + regexp.QuoteMeta(domain) + "$"
	case word == "dn":
		name, _, _ := strings.Cut(domain, ".")
		return "(?i)" + regexp.QuoteMeta(name)
	}
	return word
}

// confineGoSpider does the same for GoSpider. Its JavaScript reader ignores the host filter unless a
// whitelist is set, so it requested scripts from, and then links on, any host at all. Every script it
// sees is still reported, and LinkFinder reads the ones that are in scope.
//
// A whitelist from the settings is held to the hosts in scope, and to the ones the credentials are for. note
// says so when that cannot be done and the crawl stays on its own host instead.
func confineGoSpider(cfg GoSpiderURLConfig, seedURL string, auth *crawlAuth, scope *ScanScope) (confined GoSpiderURLConfig, note string) {
	cfg.NoRedirect = true
	host := extractDomain(seedURL)
	typed := []string{onHost(cfg.Whitelist, host), onHost(cfg.WhitelistDomain, host)}
	cfg.Whitelist, cfg.WhitelistDomain = scope.HostURLPattern(host), ""
	if typed[0] != "" || typed[1] != "" {
		bound, ok := bindWhitelist(typed, goSpiderHosts(host, *auth, scope))
		if _, everyPath := scope.allowedPathsOn(host); ok && everyPath {
			cfg.Whitelist = bound
		} else {
			note = "The whitelist in the GoSpider settings can lead to addresses that are not in scope, so the crawl stayed on " + host + "."
		}
	}
	_, deny, _ := scope.URLPatterns()
	if auth.sends() || auth.sendsTyped() {
		deny = eitherPattern(deny, signOutAddress)
	}
	cfg.Blacklist = eitherPattern(cfg.Blacklist, deny)
	return cfg, note
}

// goSpiderHosts is a pattern for the hosts a crawl of host may go on to: the ones in scope that its
// credentials are for. A scope that a pattern cannot say leaves only host itself.
func goSpiderHosts(host string, auth crawlAuth, scope *ScanScope) string {
	own, _ := scopeRuleHostPattern(ScopeRule{Kind: KindHost, Value: host})
	levels, _ := scope.rulesByLevel()
	if auth.HostOnly || auth.sendsTyped() || len(levels) != 1 {
		return own
	}
	hosts := []string{own}
	for _, r := range levels[0] {
		named := r.Kind == KindHost || r.Kind == KindSubtree || r.Kind == KindSubdomains
		if pattern, exact := scopeRuleHostPattern(r); named && exact && r.Path == "" &&
			(!auth.sends() || RegistrableDomain(r.Value) == RegistrableDomain(host)) {
			hosts = append(hosts, pattern)
		}
	}
	return "(?:" + strings.Join(hosts, "|") + ")"
}

// onHost reads a whitelist that names a domain above host as being about host. GoSpider finds "example.com"
// in every address of app.example.com, and most hosts below example.com are not in scope.
func onHost(whitelist, host string) string {
	name, path, hasPath := strings.Cut(whitelist, "/")
	name = strings.ReplaceAll(name, `\.`, ".")
	if !plainHostName.MatchString(name) || !strings.Contains(name, ".") || !hostWithinDomain(host, name) {
		return whitelist
	}
	if hasPath {
		return host + "/" + path
	}
	return host
}

// eitherPattern matches what one of two patterns matches. An empty one matches nothing.
func eitherPattern(a, b string) string {
	if a == "" || b == "" {
		return a + b
	}
	return "(?:" + a + ")|(?:" + b + ")"
}

// bindWhitelist limits typed whitelists to the hosts a crawl's credentials are for. GoSpider looks for a
// whitelist anywhere in an address, so "app.example.com" also matches a share link on another site. It
// reports false for one that names hosts in a way that cannot be checked here.
func bindWhitelist(whitelists []string, hosts string) (string, bool) {
	const scheme = `(?i)^[a-z]+://(?:[^/?#@]*@)?`
	allowed := regexp.MustCompile(scopeURLPattern([]string{hosts + `(?:[/?#]|$)`}))
	var out []string
	for _, whitelist := range whitelists {
		if whitelist == "" {
			continue
		}
		name, path, hasPath := strings.Cut(whitelist, "/")
		name = strings.ReplaceAll(name, `\.`, ".")
		switch {
		case plainHostName.MatchString(name) && allowed.MatchString("https://"+name+"/"):
			tail := `(?:[/?#]|$)`
			if hasPath {
				tail = "/(?:" + path + ")"
			}
			out = append(out, scheme+regexp.QuoteMeta(name)+scopePortPattern(0)+tail)
			// The names below it, when those may see the credentials too.
			if allowed.MatchString("https://neighbour." + name + "/") {
				out = append(out, scheme+scopeHostChars+`+\.`+regexp.QuoteMeta(name)+scopePortPattern(0)+tail)
			}
		case strings.ContainsAny(whitelist, "^:") || plainHostName.MatchString(name) && !hasPath && strings.Contains(name, "."):
			return "", false
		default:
			out = append(out, scheme+"(?:"+hosts+`)(?:[/?#].*)?(?:`+whitelist+")")
		}
	}
	pattern := strings.Join(out, "|")
	_, err := regexp.Compile(pattern)
	return pattern, err == nil
}

var plainHostName = regexp.MustCompile(`^[A-Za-z0-9.-]+$`)

// seedAnswer requests the first page of a crawl once, with the credentials the crawl uses, and returns
// its status and where it redirects to.
func seedAnswer(ctx context.Context, seedURL string, auth crawlAuth) (int, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, seedURL, nil)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
	if err := labelRequest(ctx, req); err != nil {
		return 0, "", err
	}
	for _, h := range append(append([]NameVal{}, auth.TypedHeaders...), auth.Headers...) {
		if strings.TrimSpace(h.Name) != "" {
			req.Header.Set(h.Name, h.Value)
		}
	}
	if cookie := firstNonEmpty(auth.TypedCookie, auth.Cookie); cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	resp, err := NewNoFollowClient(&http.Client{Timeout: 15 * time.Second, Transport: statusCheckTransport}).Do(req)
	if err != nil {
		return 0, "", err
	}
	resp.Body.Close()
	if resp.StatusCode < 300 || resp.StatusCode >= 400 {
		return resp.StatusCode, "", nil
	}
	next, err := req.URL.Parse(resp.Header.Get("Location"))
	if err != nil || resp.Header.Get("Location") == "" {
		return resp.StatusCode, "", nil
	}
	next.Fragment = ""
	return resp.StatusCode, next.String(), nil
}

// crawlStart finds the page a crawl begins on when the first address only redirects, since a crawler that
// does not follow redirects would stop there. Each address is checked against the scope before it is
// requested, and authFor says what its host may be sent. refused is where the last page redirects to when
// scope forbids that address: the crawl then has a page without links, and the run has to say why.
func crawlStart(ctx context.Context, seedURL string, scope *ScanScope, authFor func(host string) crawlAuth) (start string, auth crawlAuth, refused string) {
	seedAuth := authFor(extractDomain(seedURL))
	start, auth = seedURL, seedAuth
	for hop := 0; hop < 5; hop++ {
		_, next, err := seedAnswer(ctx, start, auth)
		if err != nil {
			return seedURL, seedAuth, ""
		}
		if next == "" || next == start {
			break
		}
		if !scope.AllowsURL(next) {
			return start, auth, next
		}
		if host := extractDomain(next); host != extractDomain(start) {
			auth = authFor(host)
		}
		start = next
	}
	return start, auth, ""
}

// onlySeedFound reports whether a crawl returned nothing beyond the page it started from.
func onlySeedFound(urls []string, seedURL string) bool {
	seed := strings.TrimSuffix(seedURL, "/")
	for _, u := range urls {
		if !strings.EqualFold(strings.TrimSuffix(u, "/"), seed) {
			return false
		}
	}
	return len(urls) > 0
}

// noAnswerReason turns a connection failure into the few words that explain it.
func noAnswerReason(err error) string {
	var dnsErr *net.DNSError
	var netErr net.Error
	switch {
	case errors.As(err, &dnsErr):
		return "its name does not resolve"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "the connection was refused"
	case errors.As(err, &netErr) && netErr.Timeout():
		return "the request timed out"
	}
	msg := err.Error()
	if i := strings.LastIndex(msg, ": "); i >= 0 {
		msg = msg[i+2:]
	}
	return msg
}

// completeLines drops a last line that has no newline yet. A tool stopped while printing leaves half a
// URL there, which would be stored as a page that does not exist.
func completeLines(out string) string {
	return out[:strings.LastIndex(out, "\n")+1]
}

// executeCrawlerScan is the body of both crawler scans. They differ only in the table they write to
// and how a command line is built.
//
// targetDomain is the SCOPE TARGET's domain and is passed unchanged for every host, for the same
// reason as in the archive runner: processURLsWithParameters decides is_direct by comparing each
// discovered URL's domain against it, so passing the host being crawled would mark every adjacent
// host's findings as direct.
func executeCrawlerScan(
	ctx context.Context,
	kindKey, tool, table, scanID, targetURL, scopeTargetID string,
	targets []ScanHostTarget,
	perHostTimeout time.Duration,
	useSavedSession bool,
	baseURLOverride string,
	typedHeaders []NameVal,
	typedCookie string,
	build func(seedURL string, t ScanHostTarget, auth *crawlAuth) []string,
	update func(scanID, status, result, errorMsg, command, execTime string),
) {
	if ctx == nil {
		ctx = context.Background()
	}
	startTime := time.Now()

	targetDomain := extractDomain(targetURL)
	if targetDomain == "" {
		update(scanID, "error", "", "Failed to extract domain from target URL", "", time.Since(startTime).String())
		return
	}

	scope := LoadScanScope(scopeTargetID)

	var (
		results     []HostRunResult
		allURLs     []string
		allStdout   strings.Builder
		allStderr   strings.Builder
		allCommands []string
		cancelled   bool
		notFollowed []string
		redirected  []string
	)
	found := func(stdout string) []string {
		urls, beyond := crawledURLs(tool, stdout, scope)
		notFollowed = append(notFollowed, beyond...)
		return urls
	}

	hostIdx := 0
	for _, target := range targets {
		i := hostIdx
		hostIdx++
		if ScanStopped(ctx, kindKey, scanID) {
			cancelled = true
			break
		}
		ReportScanProgress(ctx, kindKey, scanID, i, len(targets), fmt.Sprintf("Host %d of %d", i+1, len(targets)), target.Host)
		res := HostRunResult{Host: target.Host, IsDirect: target.IsDirect}

		// Admission first, and separately from credentials. "In scope" and "may receive the session"
		// are different questions about the same host and both have to be asked. Both are asked about the
		// address the crawl starts from, which a configured base URL can move to another host.
		seedURL := crawlSeedURL(target, baseURLOverride)
		if !scope.AllowsURL(seedURL) {
			res.Status = "skipped"
			res.Error = seedURL + " is " + scope.notInScope(seedURL)
			results = append(results, res)
			log.Printf("[INFO] %s skipped out-of-scope host %s", tool, target.Host)
			ReportScanProgress(ctx, kindKey, scanID, i+1, len(targets), fmt.Sprintf("Host %d of %d", i+1, len(targets)), target.Host)
			continue
		}

		startURL, auth, refused := crawlStart(ctx, seedURL, scope, func(host string) crawlAuth {
			return resolveCrawlAuth(scopeTargetID, host, useSavedSession).addTyped(targetDomain, host, typedHeaders, typedCookie)
		})
		if refused != "" {
			res.Note = scope.redirectNote(startURL, refused)
			redirected = append(redirected, refused)
		}
		cmdArgs := build(startURL, target, &auth)
		if auth.Withheld != "" {
			log.Printf("[INFO] %s crawling %s without all credentials: %s", tool, target.Host, auth.Withheld)
		}
		cmdArgs = withTargetHTTPArgs(ctx, cmdArgs)
		res.Command = LoadScopedAuthContext(scopeTargetID).MaskedCommand(cmdArgs)
		res.Authenticated = auth.sends()
		res.AuthNote = auth.Withheld

		start := time.Now()
		hostCtx, cancel := context.WithTimeout(ctx, perHostTimeout)
		cmd, stopWatch := NewTaggedDockerCommand(hostCtx, scanID, cmdArgs)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		log.Printf("[INFO] %s crawling %s: %s", tool, target.Host, res.Command)
		err := cmd.Run()
		timedOut := hostCtx.Err() == context.DeadlineExceeded && ctx.Err() == nil
		stopWatch()
		cancel()

		run := crawlHostRun{
			Command: cmdArgs, Stdout: stdout.String(), Stderr: stderr.String(),
			Err: err, Elapsed: time.Since(start), TimedOut: timedOut, Auth: auth,
		}
		res.Elapsed = run.Elapsed.String()

		allCommands = append(allCommands, res.Command)
		if run.Stdout != "" {
			fmt.Fprintf(&allStdout, "# %s\n%s\n", target.Host, run.Stdout)
		}
		if run.Stderr != "" {
			fmt.Fprintf(&allStderr, "# %s\n%s\n", target.Host, run.Stderr)
		}

		if ScanStopped(ctx, kindKey, scanID) {
			salvaged := found(completeLines(run.Stdout))
			if len(salvaged) > 0 {
				res.URLs = len(salvaged)
				allURLs = append(allURLs, salvaged...)
			}
			res.Status = "cancelled"
			results = append(results, res)
			cancelled = true
			break
		}

		if run.Err != nil {
			res.Status = "error"
			if run.TimedOut {
				// Salvage what the crawler printed before the deadline. The stdout buffer holds every URL
				// it emitted up to the kill; discarding them (the old behaviour) meant a 20-minute crawl of
				// a large site consolidated ZERO endpoints despite thousands of URLs already in its output.
				// The host still reports "error" because it genuinely did not finish - the status is honest
				// and the partial discovery is kept.
				salvaged := found(completeLines(run.Stdout))
				if len(salvaged) > 0 {
					res.URLs = len(salvaged)
					allURLs = append(allURLs, salvaged...)
				}
				res.Error = fmt.Sprintf("the crawl reached its %s time limit. The %d URL(s) found before that were kept",
					perHostTimeout, len(salvaged))
			} else {
				res.Error = strings.TrimSpace(run.Stderr)
				if res.Error == "" {
					res.Error = run.Err.Error()
				}
			}
			results = append(results, res)
			ReportScanProgress(ctx, kindKey, scanID, i+1, len(targets), fmt.Sprintf("Host %d of %d", i+1, len(targets)), target.Host)
			continue
		}

		urls := found(run.Stdout)

		// The same guard the single-host runs used, applied per host. A crawler that reached its
		// target writes something, so a completely silent exit 0 means it never got there.
		if reason := discoveryScanFailure(discoveryRun{
			Tool:             tool,
			Stdout:           run.Stdout,
			Stderr:           run.Stderr,
			URLsFound:        len(urls),
			Elapsed:          run.Elapsed,
			SilenceIsFailure: true,
		}); reason != "" {
			res.Status = "error"
			res.Error = reason
			results = append(results, res)
			ReportScanProgress(ctx, kindKey, scanID, i+1, len(targets), fmt.Sprintf("Host %d of %d", i+1, len(targets)), target.Host)
			continue
		}

		// Katana prints the page it started from for a host that never answered as readily as for one
		// with no links on it.
		if onlySeedFound(urls, startURL) {
			status, _, err := seedAnswer(ctx, startURL, auth)
			if err != nil && ctx.Err() == nil {
				res.Status = "error"
				res.Error = "no response from " + startURL + ": " + noAnswerReason(err)
				results = append(results, res)
				ReportScanProgress(ctx, kindKey, scanID, i+1, len(targets), fmt.Sprintf("Host %d of %d", i+1, len(targets)), target.Host)
				continue
			}
			if status >= 400 {
				res.Note = fmt.Sprintf("%s answered %d to its first page, so there were no links to follow", target.Host, status)
			}
		}

		if startURL != seedURL {
			urls = append(urls, seedURL)
		}
		res.Status = "success"
		res.URLs = len(urls)
		allURLs = append(allURLs, urls...)
		results = append(results, res)
		ReportScanProgress(ctx, kindKey, scanID, i+1, len(targets), fmt.Sprintf("Host %d of %d", i+1, len(targets)), target.Host)
	}

	cancelled = cancelled || ScanStopped(ctx, kindKey, scanID)

	storeDiscoveryScanOutput(table, scanID, allStdout.String(), allStderr.String())
	storeHostRunResults(table, scanID, results)

	command := strings.Join(allCommands, " ; ")
	execTime := time.Since(startTime).String()

	succeeded := 0
	for _, r := range results {
		if r.Status == "success" {
			succeeded++
		}
	}
	if !cancelled && succeeded == 0 && len(allURLs) == 0 {
		update(scanID, "error", "", firstHostError(results), command, execTime)
		return
	}

	// The links that were not followed are stored and never requested, so the hosts they lead to can be allowed.
	left, counted := hostsLeftOut{}, map[string]bool{}
	for _, link := range slices.Concat(allURLs, notFollowed) {
		if !counted[link] && scope.sameDomain(hostOf(link)) {
			left.add(scope, link)
		}
		counted[link] = true
	}
	defer noteOnResult(kindKey, scanID, left.sentence(scope, "link", "not followed"))
	allURLs = slices.Concat(allURLs, someLinksPerHost(scope, notFollowed), redirected)

	var endpoints []DiscoveredEndpoint
	if len(allURLs) > 0 || !cancelled {
		var err error
		endpoints, err = processURLsWithParameters(ctx, allURLs, targetDomain, scanID, tool, scopeTargetID)
		if err != nil {
			if cancelled {
				update(scanID, "cancelled", summariseHostRun(results, 0, 0), "", command, execTime)
				return
			}
			update(scanID, "error", "", fmt.Sprintf("Failed to process URLs: %v", err), command, execTime)
			return
		}
		if err := storeDiscoveredEndpoints(endpoints); err != nil {
			if cancelled {
				update(scanID, "cancelled", summariseHostRun(results, 0, 0), "", command, execTime)
				return
			}
			update(scanID, "error", "", fmt.Sprintf("Failed to store endpoints: %v", err), command, execTime)
			return
		}
	}

	direct, adjacent := 0, 0
	for _, ep := range endpoints {
		if ep.IsDirect {
			direct++
		} else {
			adjacent++
		}
	}

	if cancelled {
		log.Printf("[INFO] %s cancelled in %s across %d hosts for %s (%d direct, %d adjacent salvaged)", tool, execTime, len(results), targetURL, direct, adjacent)
		update(scanID, "cancelled", summariseHostRun(results, direct, adjacent), "", command, execTime)
		return
	}

	if succeeded == 0 {
		log.Printf("[INFO] %s stopped early on every host for %s, kept %d direct and %d adjacent", tool, targetURL, direct, adjacent)
		update(scanID, "partial", summariseHostRun(results, direct, adjacent), firstHostError(results), command, execTime)
		return
	}

	log.Printf("[INFO] %s completed in %s across %d hosts for %s", tool, execTime, len(results), targetURL)
	update(scanID, "success", summariseHostRun(results, direct, adjacent), "", command, execTime)
}

// parseGoSpiderOutput reads GoSpider's --json stream. One JSON object per line, and the URL lives
// in "output"; a line that does not parse is progress noise, not a finding.
func parseGoSpiderOutput(stdout string) []string {
	var out []string
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var row map[string]interface{}
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			continue
		}
		if u, ok := row["output"].(string); ok && u != "" {
			out = append(out, u)
		}
	}
	return out
}

// crawlerURLsFromOutput turns one crawler's stdout into URLs. Katana prints one per line; GoSpider
// prints JSON objects, which the existing single-host parser already knows how to read.
func crawlerURLsFromOutput(tool, stdout string) []string {
	if tool == "gospider" {
		return parseGoSpiderOutput(stdout)
	}
	var out []string
	for _, line := range strings.Split(stdout, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

// crawledURLs is what a crawl contributes to the run. Katana is asked to report the links it was not
// allowed to follow, and beyond holds the ones to hosts that nobody decided about yet. GoSpider always
// reports every link, once for each page it is on.
func crawledURLs(tool, stdout string, scope *ScanScope) (urls, beyond []string) {
	all := crawlerURLsFromOutput(tool, stdout)
	if tool != "katana" {
		return all, nil
	}
	for _, u := range all {
		if scope.AllowsURL(u) {
			urls = append(urls, u)
		} else if scope.undecided(hostOf(u)) {
			beyond = append(beyond, u)
		}
	}
	return urls, beyond
}

// How many of the links that a crawl did not follow are stored. For a host of the target's own domain they
// can be the only addresses anybody finds there, such as the ones of an api. For any other site a few show
// what it is, and a large site links to thousands of those.
const (
	maxLinksPerSisterHost = 500
	maxLinksPerOtherHost  = 20
	maxLinksToOtherHosts  = 1000
)

func someLinksPerHost(scope *ScanScope, links []string) (kept []string) {
	perHost, others := map[string]int{}, 0
	seen := map[string]bool{}
	for _, link := range links {
		host := hostOf(link)
		sister := scope.sameDomain(host)
		if seen[link] || (sister && perHost[host] >= maxLinksPerSisterHost) ||
			(!sister && (perHost[host] >= maxLinksPerOtherHost || others >= maxLinksToOtherHosts)) {
			continue
		}
		seen[link] = true
		perHost[host]++
		if !sister {
			others++
		}
		kept = append(kept, link)
	}
	return kept
}

// firstHostError reports why a run with no successful host failed, preferring a real error over a
// skip so the operator sees the thing that broke rather than the thing that was declined.
func firstHostError(results []HostRunResult) string {
	if len(results) == 0 {
		return "No hosts were selected for this scan. Open Config and choose at least one."
	}
	for _, r := range results {
		if r.Status == "error" && r.Error != "" {
			return fmt.Sprintf("%s: %s", r.Host, r.Error)
		}
	}
	for _, r := range results {
		if r.Error != "" {
			return fmt.Sprintf("%s: %s", r.Host, r.Error)
		}
	}
	return "No host produced a result."
}
