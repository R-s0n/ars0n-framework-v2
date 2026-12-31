package utils

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

type InvestigateStatus struct {
	ID            string           `json:"id"`
	ScanID        string           `json:"scan_id"`
	ScopeTargetID string           `json:"scope_target_id"`
	Status        string           `json:"status"`
	Result        *string          `json:"result"`
	Confirmed     *json.RawMessage `json:"confirmed,omitempty"`
	Error         *string          `json:"error"`
	StdOut        *string          `json:"stdout"`
	StdErr        *string          `json:"stderr"`
	Command       *string          `json:"command"`
	ExecTime      *string          `json:"execution_time"`
	ProgressDone  int              `json:"progress_done,omitempty"`
	ProgressTotal int              `json:"progress_total,omitempty"`
	ProgressLabel string           `json:"progress_label,omitempty"`
	ProgressItem  string           `json:"progress_item,omitempty"`
	FinishedAt    *time.Time       `json:"finished_at,omitempty"`
	CreatedAt     time.Time        `json:"created_at"`
}

// InvestigateConfirmed is the reference domain confirmed for an Investigate run and its
// public registration details, persisted on investigate_scans.confirmed.
type InvestigateConfirmed struct {
	Domain    string `json:"domain"`
	ByUser    bool   `json:"by_user"`
	Owner     string `json:"owner"`
	Registrar string `json:"registrar"`
	Since     string `json:"since"`
}

// InvestigateResult keeps all legacy fields intact for older readers (including
// consolidateAttackSurface.go) and adds public records and visit facts alongside them.
type InvestigateResult struct {
	Domain       string              `json:"domain"`
	IPAddress    string              `json:"ip_address"`
	SSL          *SSLInfo            `json:"ssl"`
	ASN          *InvestigateASN     `json:"asn"`
	HTTP         *HTTPInfo           `json:"http"`
	CompanyMatch bool                `json:"company_match"`
	Records      *InvestigateRecords `json:"records,omitempty"`
	Visit        *InvestigateVisit   `json:"visit,omitempty"`
}

type SSLInfo struct {
	Domain       string    `json:"domain"`
	Issuer       string    `json:"issuer"`
	Expiration   time.Time `json:"expiration"`
	IsExpired    bool      `json:"is_expired"`
	IsSelfSigned bool      `json:"is_self_signed"`
	IsMismatched bool      `json:"is_mismatched"`
}

type InvestigateASN struct {
	Provider string `json:"provider"`
	ASN      string `json:"asn"`
}

type HTTPInfo struct {
	StatusCode int    `json:"status_code"`
	Title      string `json:"title"`
	Server     string `json:"server"`
}

type InvestigateVisit struct {
	Answer        string                `json:"answer"`
	GoesTo        string                `json:"goes_to"`
	SignIn        bool                  `json:"sign_in"`
	CopyrightYear int                   `json:"copyright_year"`
	Tracking      []string              `json:"tracking"`
	Icon          string                `json:"icon"`
	Page          string                `json:"page"`
	Empty         bool                  `json:"empty"`
	Certificate   *InvestigateVisitCert `json:"certificate,omitempty"`
}

type InvestigateVisitCert struct {
	Org   string   `json:"org"`
	Names []string `json:"names"`
	Since string   `json:"since"`
}

const (
	investigateVisitWorkers = 10
	investigateVisitTimeout = 10 * time.Second
	investigatePageMaxBytes = 512 * 1024
	investigateIconMaxBytes = 100 * 1024
	investigateMaxRedirects = 3
)

// Test-only hooks (nil in production).
var (
	investigateVisitTransportOverride func() http.RoundTripper
	investigateASNBaseOverride        func(provider, ip string) string
)

func normalizeConfirmedDomain(raw string) (string, error) {
	host, err := NormalizeCompanyDomain(raw)
	if err != nil {
		return "", err
	}
	root := companyRegistrableDomain(host)
	if root == "" {
		return "", fmt.Errorf("%q could not be reduced to a root domain.", strings.TrimSpace(raw))
	}
	return root, nil
}

func resolveDefaultConfirmedDomain(ctx context.Context, scopeTargetID string) *InvestigateConfirmed {
	if dbPool == nil {
		return nil
	}
	var rawConfirmed []byte
	err := dbPool.QueryRow(ctx, `
		SELECT confirmed
		FROM investigate_scans
		WHERE scope_target_id = $1::uuid AND confirmed IS NOT NULL
		ORDER BY created_at DESC
		LIMIT 1`, scopeTargetID).Scan(&rawConfirmed)
	if err == nil && len(rawConfirmed) > 0 {
		var prev InvestigateConfirmed
		if json.Unmarshal(rawConfirmed, &prev) == nil && strings.TrimSpace(prev.Domain) != "" {
			if norm, nerr := normalizeConfirmedDomain(prev.Domain); nerr == nil {
				return &InvestigateConfirmed{Domain: norm, ByUser: prev.ByUser}
			}
		}
	}

	var ctlResult sql.NullString
	var ctlCerts []byte
	err = dbPool.QueryRow(ctx, `
		SELECT result, certificates
		FROM ctl_company_scans
		WHERE scope_target_id = $1::uuid AND status IN ('success', 'completed')
		ORDER BY created_at DESC
		LIMIT 1`, scopeTargetID).Scan(&ctlResult, &ctlCerts)
	if err == nil {
		suggestions := ctlDomainSuggestions(ctlResult.String, ctlCerts)
		if len(suggestions) > 0 {
			return &InvestigateConfirmed{Domain: suggestions[0].Domain, ByUser: false}
		}
	}
	return nil
}

func RunInvestigateScan(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		ScopeTargetID   string `json:"scope_target_id" binding:"required"`
		ConfirmedDomain string `json:"confirmed_domain,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || strings.TrimSpace(payload.ScopeTargetID) == "" {
		http.Error(w, "Invalid request body. `scope_target_id` is required.", http.StatusBadRequest)
		return
	}

	var confirmed *InvestigateConfirmed
	if trimmed := strings.TrimSpace(payload.ConfirmedDomain); trimmed != "" {
		root, err := normalizeConfirmedDomain(trimmed)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		confirmed = &InvestigateConfirmed{Domain: root, ByUser: true}
	} else {
		confirmed = resolveDefaultConfirmedDomain(r.Context(), payload.ScopeTargetID)
	}

	var confirmedParam interface{}
	if confirmed != nil {
		if raw, err := json.Marshal(confirmed); err == nil {
			confirmedParam = string(raw)
		}
	}

	scanID := uuid.New().String()
	insertQuery := `INSERT INTO investigate_scans (scan_id, scope_target_id, status, confirmed) VALUES ($1, $2, $3, $4::jsonb)`
	_, err := dbPool.Exec(context.Background(), insertQuery, scanID, payload.ScopeTargetID, "pending", confirmedParam)
	if err != nil {
		log.Printf("[ERROR] Failed to create investigate scan record: %v", err)
		http.Error(w, "Failed to create scan record.", http.StatusInternalServerError)
		return
	}

	go ExecuteInvestigateScan(scanID, payload.ScopeTargetID)

	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]string{"scan_id": scanID})
}

func formatActiveDomains(active map[string]bool) string {
	if len(active) == 0 {
		return ""
	}
	names := make([]string, 0, len(active))
	for d := range active {
		names = append(names, d)
	}
	slices.Sort(names)
	if len(names) <= 3 {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:3], ", "), len(names)-3)
}

func scopeAllowsDomain(scope *ScanScope, domain string) bool {
	if scope == nil {
		return true
	}
	return scope.AllowsURL("https://"+domain) || scope.AllowsURL("http://"+domain)
}

// recordsOnlyResult is what is known about a domain before its site is visited.
func recordsOnlyResult(domain string, found domainPhase1Result) InvestigateResult {
	ip := found.IPAddress
	if ip == "" {
		ip = "N/A"
	}
	records := found.Records
	return InvestigateResult{Domain: domain, IPAddress: ip, ASN: found.ASN, Records: &records}
}

func ExecuteInvestigateScan(scanID, scopeTargetID string) {
	log.Printf("[INFO] Starting investigate scan for scope target %s (scan ID: %s)", scopeTargetID, scanID)
	startTime := time.Now()
	ctx, finishRun := BeginScanRun("investigate", scanID)
	defer finishRun()
	if ScanStopped(ctx, "investigate", scanID) {
		return
	}

	// Read consolidated company domains for this scope target.
	var domains []string
	rows, err := dbPool.Query(context.Background(), `
		SELECT domain FROM consolidated_company_domains
		WHERE scope_target_id = $1
		ORDER BY domain`, scopeTargetID)
	if err != nil {
		log.Printf("[ERROR] Failed to get consolidated domains: %v", err)
		UpdateInvestigateScanStatus(scanID, "error", "", fmt.Sprintf("Failed to get domains: %v", err), "", time.Since(startTime).String())
		return
	}
	defer rows.Close()

	for rows.Next() {
		var domain string
		if err := rows.Scan(&domain); err != nil {
			log.Printf("[ERROR] Failed to scan domain: %v", err)
			continue
		}
		if trimmed := strings.TrimSpace(domain); trimmed != "" {
			domains = append(domains, trimmed)
		}
	}

	if len(domains) == 0 {
		log.Printf("[INFO] No consolidated domains found for scope target %s", scopeTargetID)
		UpdateInvestigateScanStatus(scanID, "success", "[]", "", "", time.Since(startTime).String())
		return
	}

	scope := LoadScanScope(scopeTargetID)
	leftOut := 0
	for _, domain := range domains {
		if !scopeAllowsDomain(scope, domain) {
			leftOut++
		}
	}
	if leftOut > 0 {
		defer NoteLeftOut("investigate", scanID, leftOut)
	}

	// Load the confirmed domain saved on this scan row (or resolve the default).
	var confirmed *InvestigateConfirmed
	var rawConfirmed []byte
	if err := dbPool.QueryRow(context.Background(),
		`SELECT confirmed FROM investigate_scans WHERE scan_id = $1`, scanID).Scan(&rawConfirmed); err == nil && len(rawConfirmed) > 0 {
		var parsed InvestigateConfirmed
		if json.Unmarshal(rawConfirmed, &parsed) == nil && parsed.Domain != "" {
			confirmed = &parsed
		}
	}
	if confirmed == nil {
		confirmed = resolveDefaultConfirmedDomain(context.Background(), scopeTargetID)
	}

	// Get company name from scope target (still stored on legacy company_match field).
	var companyName string
	if err := dbPool.QueryRow(context.Background(),
		`SELECT scope_target FROM scope_targets WHERE id = $1`, scopeTargetID).Scan(&companyName); err != nil {
		log.Printf("[ERROR] Failed to get company name: %v", err)
		companyName = ""
	}

	confirmedDomain := ""
	if confirmed != nil {
		confirmedDomain = confirmed.Domain
	}

	// Phase 1: public records (RDAP, DNS NS, IP, and unique-IP ASN). Sends nothing to target sites.
	ReportScanStep(ctx, "investigate", scanID, 0, len(domains), "Public records", "")
	phase1, late := fetchPublicRecordsForDomains(ctx, domains, confirmedDomain, func(done int, domain string) {
		ReportScanProgress(ctx, "investigate", scanID, done, len(domains), "Public records", domain)
	})

	saveConfirmed := func(records InvestigateRecords, known bool) {
		if confirmed == nil || confirmed.Domain == "" {
			return
		}
		if known {
			if !records.OwnerHidden {
				confirmed.Owner = records.Owner
			}
			confirmed.Registrar = records.Registrar
			confirmed.Since = records.Since
		}
		if raw, merr := json.Marshal(confirmed); merr == nil {
			_, _ = dbPool.Exec(context.Background(),
				`UPDATE investigate_scans SET confirmed = $1::jsonb WHERE scan_id = $2`,
				string(raw), scanID)
		}
	}
	confirmedFacts, confirmedKnown := phase1[confirmedDomain]
	saveConfirmed(confirmedFacts.Records, confirmedKnown)

	if ScanStopped(ctx, "investigate", scanID) {
		partial := make([]InvestigateResult, 0, len(phase1))
		for _, domain := range domains {
			if p1, ok := phase1[domain]; ok {
				partial = append(partial, recordsOnlyResult(domain, p1))
			}
		}
		raw, _ := json.Marshal(partial)
		UpdateInvestigateScanStatus(scanID, "cancelled", string(raw), "", "", time.Since(startTime).String())
		return
	}

	ReportScanStep(ctx, "investigate", scanID, len(domains), len(domains), "Public records", "")

	// Some registrars answer a few lookups a minute, so the owners still missing are read during the visits.
	lateRecords := map[string]InvestigateRecords{}
	lateFinished := make(chan struct{})
	var visitsOver atomic.Bool
	slices.SortStableFunc(late.pending, func(a, b rdapPending) int {
		base := companyBaseToken(companyName)
		first := func(p rdapPending) int {
			if p.domain == confirmedDomain {
				return 0
			}
			if base != "" && strings.Contains(p.domain, base) {
				return 1
			}
			return 2
		}
		return first(a) - first(b)
	})
	if len(late.pending) > 0 {
		log.Printf("[INVESTIGATE-RECORDS] [INFO] %d lookups were refused for now and are asked again during the visits", len(late.pending))
	}
	soFar := make(map[string]InvestigateRecords, len(late.pending))
	for _, p := range late.pending {
		soFar[p.domain] = phase1[p.domain].Records
	}
	var ownersRead atomic.Int32
	go func() {
		defer close(lateFinished)
		lateRecords = late.read(ctx, soFar, func(done, total int) {
			ownersRead.Store(int32(done))
			if visitsOver.Load() {
				ReportScanProgress(ctx, "investigate", scanID, done, total, "Owners", "")
			}
		})
	}()

	// Phase 2: one visit to each site, at most 10 at once.
	ReportScanStep(ctx, "investigate", scanID, 0, len(domains), "Visits", "")
	slotResults := make([]*InvestigateResult, len(domains))
	indices := make([]int, len(domains))
	for i := range domains {
		indices[i] = i
	}

	var mu sync.Mutex
	active := make(map[string]bool)
	doneVisits := 0

	eachAtOnce(ctx, indices, investigateVisitWorkers, func(i int) {
		if ScanStopped(ctx, "investigate", scanID) {
			return
		}
		domain := domains[i]
		p1 := phase1[domain]

		mu.Lock()
		active[domain] = true
		activeLine := formatActiveDomains(active)
		doneSoFar := doneVisits
		mu.Unlock()
		ReportScanProgress(ctx, "investigate", scanID, doneSoFar, len(domains), "Visits", activeLine)

		res := recordsOnlyResult(domain, p1)

		if !scopeAllowsDomain(scope, domain) {
			res.Visit = &InvestigateVisit{Answer: "left_out", Tracking: []string{}}
		} else if p1.IPAddress == "" && isDNSNotFound(p1.IPErr) && investigateVisitTransportOverride == nil {
			res.Visit = &InvestigateVisit{Answer: "no_address", Tracking: []string{}}
		} else {
			sslInfo, httpInfo, companyMatch, visit := visitDomain(ctx, scope, domain, companyName)
			res.SSL = sslInfo
			res.HTTP = httpInfo
			res.CompanyMatch = companyMatch
			res.Visit = visit
		}

		mu.Lock()
		if !ScanStopped(ctx, "investigate", scanID) || res.Visit != nil {
			slotResults[i] = &res
		}
		delete(active, domain)
		doneVisits++
		nextDone := doneVisits
		nextActive := formatActiveDomains(active)
		mu.Unlock()

		ReportScanProgress(ctx, "investigate", scanID, nextDone, len(domains), "Visits", nextActive)
	})

	visitsOver.Store(true)
	select {
	case <-lateFinished:
	default:
		ReportScanStep(ctx, "investigate", scanID, int(ownersRead.Load()), len(late.pending), "Owners", "")
		<-lateFinished
	}
	if records, ok := lateRecords[confirmedDomain]; ok {
		saveConfirmed(records, true)
	}

	results := make([]InvestigateResult, 0, len(domains))
	cancelled := ScanStopped(ctx, "investigate", scanID)
	for i, r := range slotResults {
		if r != nil {
			results = append(results, *r)
		} else if p1, ok := phase1[domains[i]]; ok {
			// A cancelled run keeps the public records of the domains it did not visit.
			results = append(results, recordsOnlyResult(domains[i], p1))
		}
	}
	recordsMissing := 0
	for i := range results {
		if records, ok := lateRecords[results[i].Domain]; ok {
			results[i].Records = &records
		}
		if results[i].Records.State == "unknown" || results[i].Records.OwnerUnread {
			recordsMissing++
		}
	}

	resultJSON, err := json.Marshal(results)
	if err != nil {
		log.Printf("[ERROR] Failed to marshal results: %v", err)
		UpdateInvestigateScanStatus(scanID, "error", "", fmt.Sprintf("Failed to marshal results: %v", err), "", time.Since(startTime).String())
		return
	}

	var note string
	if recordsMissing > 0 {
		note = fmt.Sprintf("The registered owner could not be read for %d of %d domains.", recordsMissing, len(domains))
	}

	if cancelled || ScanStopped(ctx, "investigate", scanID) {
		UpdateInvestigateScanStatus(scanID, "cancelled", string(resultJSON), note, "", time.Since(startTime).String())
		log.Printf("[INFO] Investigate scan cancelled for scope target %s (%d partial results saved)", scopeTargetID, len(results))
		return
	}

	UpdateInvestigateScanStatus(scanID, "success", string(resultJSON), note, "", time.Since(startTime).String())
	log.Printf("[INFO] Investigate scan completed for scope target %s (%d domains)", scopeTargetID, len(results))
}

// getASNInfo looks up the ASN/provider of a domain by resolving its first IP and querying
// ipapi.co (falling back to ip-api.com).
func getASNInfo(ctx context.Context, domain string) *InvestigateASN {
	if ctx == nil {
		ctx = context.Background()
	}
	ips, err := lookupDomainIPs(ctx, domain)
	if err != nil || len(ips) == 0 {
		log.Printf("[WARN] Failed to resolve IP for %s: %v", domain, err)
		return nil
	}
	return getASNInfoForIP(ctx, ips[0].IP.String())
}

// getASNInfoForIP queries public ASN APIs once per IP without target headers or cookies.
func getASNInfoForIP(ctx context.Context, ip string) *InvestigateASN {
	if ctx == nil {
		ctx = context.Background()
	}
	ip = strings.TrimSpace(ip)
	if ip == "" || ip == "N/A" {
		return nil
	}

	client := &http.Client{Timeout: 10 * time.Second}

	ipapiURL := fmt.Sprintf("https://ipapi.co/%s/json/", url.PathEscape(ip))
	if investigateASNBaseOverride != nil {
		ipapiURL = investigateASNBaseOverride("ipapi", ip)
	}
	if ipapiURL != "" {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, ipapiURL, nil)
		if reqErr == nil {
			resp, err := client.Do(req)
			if err == nil {
				if resp.StatusCode == http.StatusOK {
					var result struct {
						ASN string `json:"asn"`
						Org string `json:"org"`
					}
					if derr := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result); derr == nil && result.Org != "" {
						resp.Body.Close()
						return &InvestigateASN{ASN: result.ASN, Provider: result.Org}
					}
				}
				resp.Body.Close()
			}
		}
	}
	if ctx.Err() != nil {
		return nil
	}

	ipApiComURL := fmt.Sprintf("http://ip-api.com/json/%s?fields=as,org", url.PathEscape(ip))
	if investigateASNBaseOverride != nil {
		ipApiComURL = investigateASNBaseOverride("ip-api", ip)
	}
	if ipApiComURL != "" {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, ipApiComURL, nil)
		if reqErr == nil {
			resp, err := client.Do(req)
			if err == nil {
				if resp.StatusCode == http.StatusOK {
					var result struct {
						AS  string `json:"as"`
						Org string `json:"org"`
					}
					if derr := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result); derr == nil && result.Org != "" {
						resp.Body.Close()
						return &InvestigateASN{ASN: result.AS, Provider: result.Org}
					}
				}
				resp.Body.Close()
			}
		}
	}

	log.Printf("[WARN] Failed to get ASN info for %s", ip)
	return nil
}

// getHTTPInfo preserves the legacy signature used by engagementTools_test.go while delegating to
// visitDomain.
func getHTTPInfo(ctx context.Context, scope *ScanScope, domain, companyName string) (*HTTPInfo, bool) {
	_, httpInfo, companyMatch, _ := visitDomain(ctx, scope, domain, companyName)
	return httpInfo, companyMatch
}

func isDNSNotFound(err error) bool {
	if err == nil {
		return false
	}
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

func isErrnoCode(err error, want uintptr) bool {
	var errno syscall.Errno
	return errors.As(err, &errno) && uintptr(errno) == want
}

func isHTTP2ResetError(err error) bool {
	for cur := err; cur != nil; cur = errors.Unwrap(cur) {
		typeName := fmt.Sprintf("%T", cur)
		if strings.Contains(typeName, "http2StreamError") ||
			strings.Contains(typeName, "http2GoAwayError") ||
			strings.Contains(typeName, "http2ConnectionError") {
			return true
		}
	}
	return false
}

// classifyVisitError maps a network/HTTP error to one of the documented visit.answer codes using
// typed errors wherever Go provides a type.
func classifyVisitError(err error) string {
	if err == nil {
		return "ok"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsNotFound {
			return "no_address"
		}
		if dnsErr.IsTimeout {
			return "no_answer"
		}
	}
	if errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err) {
		return "no_answer"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "no_answer"
	}
	// ECONNREFUSED (POSIX) and WSAECONNREFUSED (10061 on Windows).
	if errors.Is(err, syscall.ECONNREFUSED) || isErrnoCode(err, 10061) {
		return "refused"
	}
	// EOF, reset, aborted, broken pipe (POSIX + Windows 10054/10053) and HTTP/2 stream/GOAWAY errors.
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.EPIPE) ||
		isErrnoCode(err, 10054) || isErrnoCode(err, 10053) ||
		isHTTP2ResetError(err) {
		return "cut_off"
	}
	return "failed"
}

func preferVisitFailureAnswer(httpsAnswer, httpAnswer string) string {
	rank := func(code string) int {
		switch code {
		case "no_address":
			return 0
		case "cut_off":
			return 1
		case "refused":
			return 2
		case "no_answer":
			return 3
		default:
			return 4
		}
	}
	if rank(httpsAnswer) <= rank(httpAnswer) {
		return httpsAnswer
	}
	return httpAnswer
}

var (
	visitStripBlockRe = regexp.MustCompile(`(?is)<(script|style|noscript|svg)[^>]*>.*?</(script|style|noscript|svg)>|<!--.*?-->`)
	visitStripTagRe   = regexp.MustCompile(`<[^>]+>`)
	visitCopyrightRe  = regexp.MustCompile(`(?i)(?:©|\(c\)|copyright)\D{0,25}((?:199\d|20[0-3]\d)(?:\s*[-/]\s*(?:199\d|20[0-3]\d))?)`)
	visitYearRe       = regexp.MustCompile(`(?:199\d|20[0-3]\d)`)
	visitLinkTagRe    = regexp.MustCompile(`(?is)<link\b[^>]*>`)
	visitAttrRe       = regexp.MustCompile(`(?is)\b([a-z0-9_-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>` + "`" + `]+))`)
	visitGA4Re        = regexp.MustCompile(`\bG-[A-Z0-9]{6,14}\b`)
	visitUARe         = regexp.MustCompile(`\bUA-\d{4,10}-\d{1,4}\b`)
	visitGTMRe        = regexp.MustCompile(`\bGTM-[A-Z0-9]{5,10}\b`)
	visitAWRe         = regexp.MustCompile(`\bAW-\d{7,12}\b`)
	visitFBQRe        = regexp.MustCompile(`(?i)fbq\(\s*['"]init['"]\s*,\s*['"](\d{10,20})['"]`)
	visitHubSpotRe    = regexp.MustCompile(`(?i)js\.hs-scripts\.com/(\d{5,12})\.js`)
)

func cleanVisibleText(rawHTML string) string {
	cleaned := visitStripBlockRe.ReplaceAllString(rawHTML, " ")
	cleaned = visitStripTagRe.ReplaceAllString(cleaned, " ")
	cleaned = html.UnescapeString(cleaned)
	return strings.Join(strings.Fields(cleaned), " ")
}

func extractCopyrightYear(visibleText string) int {
	maxYear := time.Now().UTC().Year() + 1
	best := 0
	for _, match := range visitCopyrightRe.FindAllStringSubmatch(visibleText, -1) {
		if len(match) < 2 {
			continue
		}
		for _, ys := range visitYearRe.FindAllString(match[1], -1) {
			y, err := strconv.Atoi(ys)
			if err == nil && y >= 1995 && y <= maxYear && y > best {
				best = y
			}
		}
	}
	return best
}

func extractTrackingIDs(rawHTML string) []string {
	seen := map[string]bool{}
	add := func(id string) {
		if id != "" && !seen[id] {
			seen[id] = true
		}
	}
	for _, m := range visitGA4Re.FindAllString(rawHTML, -1) {
		// Require at least one digit so plain words like G-FORCE are not treated as GA4 IDs.
		hasDigit := false
		for _, r := range m[2:] {
			if r >= '0' && r <= '9' {
				hasDigit = true
				break
			}
		}
		if hasDigit {
			add(m)
		}
	}
	for _, m := range visitUARe.FindAllString(rawHTML, -1) {
		add(m)
	}
	for _, m := range visitGTMRe.FindAllString(rawHTML, -1) {
		add(m)
	}
	for _, m := range visitAWRe.FindAllString(rawHTML, -1) {
		add(m)
	}
	for _, m := range visitFBQRe.FindAllStringSubmatch(rawHTML, -1) {
		if len(m) > 1 {
			add("FB-" + m[1])
		}
	}
	for _, m := range visitHubSpotRe.FindAllStringSubmatch(rawHTML, -1) {
		if len(m) > 1 {
			add("HS-" + m[1])
		}
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

func extractIconHref(rawHTML string) string {
	for _, tag := range visitLinkTagRe.FindAllString(rawHTML, -1) {
		var rel, href string
		for _, m := range visitAttrRe.FindAllStringSubmatch(tag, -1) {
			name := strings.ToLower(m[1])
			val := m[2]
			if val == "" {
				val = m[3]
			}
			if val == "" {
				val = m[4]
			}
			switch name {
			case "rel":
				rel = strings.ToLower(val)
			case "href":
				href = strings.TrimSpace(html.UnescapeString(val))
			}
		}
		if href == "" || strings.HasPrefix(strings.ToLower(href), "data:") {
			continue
		}
		for _, token := range strings.Fields(rel) {
			if token == "icon" || token == "shortcut" || token == "apple-touch-icon" {
				return href
			}
		}
	}
	return ""
}

func sha256Label(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func sameRootHost(domain, host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	orig := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if i := strings.IndexByte(orig, ':'); i >= 0 && !strings.HasPrefix(orig, "[") {
		orig = orig[:i]
	}
	if h == "" || orig == "" {
		return false
	}
	if h == orig {
		return true
	}
	origRoot := companyRegistrableDomain(orig)
	nextRoot := companyRegistrableDomain(h)
	return origRoot != "" && nextRoot != "" && origRoot == nextRoot
}

func sslAndVisitCertFromLeaf(domain string, cert *x509.Certificate, names []string) (*SSLInfo, *InvestigateVisitCert) {
	if cert == nil {
		return nil, nil
	}
	sslInfo := &SSLInfo{
		Domain:       domain,
		Issuer:       cert.Issuer.String(),
		Expiration:   cert.NotAfter,
		IsExpired:    time.Now().After(cert.NotAfter),
		IsSelfSigned: cert.Issuer.String() == cert.Subject.String(),
		IsMismatched: !certificateCovers(names, strings.ToLower(domain)),
	}
	var org string
	for _, o := range cert.Subject.Organization {
		if trimmed := strings.TrimSpace(o); trimmed != "" {
			org = trimmed
			break
		}
	}
	visitCert := &InvestigateVisitCert{
		Org:   org,
		Names: names,
		Since: cert.NotBefore.UTC().Format("2006-01-02"),
	}
	return sslInfo, visitCert
}

// visitDomain opens a domain once (HTTPS first, then HTTP), keeping scope, custom headers,
// redirect pacing, 512 KB page cap, 100 KB icon cap, and same-root redirect limit (max 3).
// A redirect to a different root domain is recorded in visit.goes_to and never followed.
func visitDomain(ctx context.Context, scope *ScanScope, domain, companyName string) (*SSLInfo, *HTTPInfo, bool, *InvestigateVisit) {
	if ctx == nil {
		ctx = context.Background()
	}
	visit := &InvestigateVisit{
		Tracking: []string{},
	}

	if !scopeAllowsDomain(scope, domain) {
		visit.Answer = "left_out"
		return nil, nil, false, visit
	}

	transport := anyCertificateTransport()
	if investigateVisitTransportOverride != nil {
		transport = investigateVisitTransportOverride()
	}

	var goesTo string
	checkRedirect := func(next *http.Request, via []*http.Request) error {
		nextHost := strings.ToLower(strings.TrimSuffix(next.URL.Hostname(), "."))
		if !sameRootHost(domain, nextHost) {
			if nextRoot := companyRegistrableDomain(nextHost); nextRoot != "" {
				goesTo = strings.TrimPrefix(nextHost, "www.")
			} else {
				goesTo = nextHost
			}
			return http.ErrUseLastResponse
		}
		if scope != nil && !scope.AllowsURL(next.URL.String()) {
			return http.ErrUseLastResponse
		}
		if len(via) >= investigateMaxRedirects {
			return http.ErrUseLastResponse
		}
		return nil
	}

	client := paceRedirects(ctx, &http.Client{
		Timeout:       investigateVisitTimeout,
		Transport:     transport,
		CheckRedirect: checkRedirect,
	})

	doGet := func(targetURL string) (*http.Response, error) {
		if scope != nil && !scope.AllowsURL(targetURL) {
			return nil, errors.New("out of scope")
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if err == nil {
			req.Header.Set("User-Agent", browserUserAgent)
			req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
			err = labelRequest(ctx, req)
		}
		if err != nil {
			return nil, err
		}
		return DoFollowing(client, req)
	}

	resp, httpsErr := doGet("https://" + domain)
	if httpsErr != nil {
		if ctx.Err() != nil {
			visit.Answer = classifyVisitError(httpsErr)
			return nil, nil, false, visit
		}
		httpsAnswer := classifyVisitError(httpsErr)
		if httpsAnswer == "no_address" {
			visit.Answer = "no_address"
			return nil, nil, false, visit
		}
		goesTo = ""
		var httpErr error
		resp, httpErr = doGet("http://" + domain)
		if httpErr != nil {
			log.Printf("[WARN] Failed to get HTTP info for %s: https=%v http=%v", domain, httpsErr, httpErr)
			visit.Answer = preferVisitFailureAnswer(httpsAnswer, classifyVisitError(httpErr))
			return nil, nil, false, visit
		}
	}
	defer resp.Body.Close()

	visit.Answer = "ok"
	visit.GoesTo = goesTo

	var sslInfo *SSLInfo
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		certNames := certificateNames(resp.TLS)
		sslInfo, visit.Certificate = sslAndVisitCertFromLeaf(domain, resp.TLS.PeerCertificates[0], certNames)
	}

	bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, investigatePageMaxBytes))
	if readErr != nil && len(bodyBytes) == 0 {
		log.Printf("[WARN] Failed to read response body for %s: %v", domain, readErr)
		httpInfo := &HTTPInfo{StatusCode: resp.StatusCode, Server: resp.Header.Get("Server")}
		return sslInfo, httpInfo, false, visit
	}

	bodyStr := SanitizeResponse(bodyBytes)
	title := extractTitle(bodyStr)
	visible := cleanVisibleText(bodyStr)

	visit.Empty = len([]rune(visible)) < 200
	if visible != "" {
		visit.Page = sha256Label([]byte(visible))
	} else {
		visit.Page = sha256Label([]byte(fmt.Sprintf("empty:%d", resp.StatusCode)))
	}
	visit.CopyrightYear = extractCopyrightYear(visible)
	visit.Tracking = extractTrackingIDs(bodyStr)

	// Reuse serverIdentity.go's sign-in checks on the fetched front page.
	reqPath := "/"
	if resp.Request != nil && resp.Request.URL != nil {
		reqPath = resp.Request.URL.EscapedPath()
	}
	sp := serverPage{
		status:  resp.StatusCode,
		title:   title,
		path:    reqPath,
		headers: resp.Header,
		body:    bodyStr,
		cookies: resp.Header.Values("Set-Cookie"),
	}
	visit.SignIn = sp.signsIn()

	// Fetch the site icon when the page stayed on this domain (max 100 KB, same root domain, in scope).
	if visit.GoesTo == "" && resp.Request != nil && resp.Request.URL != nil && ctx.Err() == nil {
		iconURL := resolveSameRootIconURL(domain, resp.Request.URL, bodyStr)
		if iconURL != "" && (scope == nil || scope.AllowsURL(iconURL)) {
			if iconHash := fetchVisitIconHash(ctx, client, iconURL); iconHash != "" {
				visit.Icon = iconHash
			}
		}
	}

	companyMatch := false
	if companyName != "" {
		companyMatch = strings.Contains(strings.ToLower(bodyStr), strings.ToLower(companyName))
	}

	httpInfo := &HTTPInfo{
		StatusCode: resp.StatusCode,
		Title:      title,
		Server:     resp.Header.Get("Server"),
	}
	return sslInfo, httpInfo, companyMatch, visit
}

func resolveSameRootIconURL(domain string, pageURL *url.URL, rawHTML string) string {
	href := extractIconHref(rawHTML)
	if href == "" {
		href = "/favicon.ico"
	}
	ref, err := pageURL.Parse(href)
	if err != nil {
		return ""
	}
	if ref.Scheme != "http" && ref.Scheme != "https" {
		return ""
	}
	if !sameRootHost(domain, ref.Hostname()) {
		return ""
	}
	return ref.String()
}

func fetchVisitIconHash(ctx context.Context, client *http.Client, iconURL string) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, iconURL, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", browserUserAgent)
	if err := labelRequest(ctx, req); err != nil {
		return ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "text/html") {
		return ""
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, investigateIconMaxBytes))
	if err != nil || len(data) == 0 {
		return ""
	}
	return sha256Label(data)
}

func UpdateInvestigateScanStatus(scanID, status, result, stderr, command, execTime string) {
	query := `UPDATE investigate_scans SET status = $1, result = $2, stderr = $3, command = $4, execution_time = $5 WHERE scan_id = $6` + scanStatusGuardParam
	_, err := SaveScanRow(query, status, result, stderr, command, execTime, scanID)
	if err != nil {
		log.Printf("[ERROR] Failed to update investigate scan status: %v", err)
	}
}

func GetInvestigateScanStatus(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scanID := vars["scan_id"]

	query := `SELECT id, scan_id, scope_target_id, status, result, confirmed, error, stdout, stderr, command, execution_time, progress_done, progress_total, progress_label, progress_item, finished_at, created_at FROM investigate_scans WHERE scan_id = $1`
	var scan InvestigateStatus
	var result, errCol, stdout, stderr, command, execTime, progLabel, progItem sql.NullString
	var progDone, progTotal sql.NullInt32
	var confirmedRaw []byte

	err := dbPool.QueryRow(context.Background(), query, scanID).Scan(
		&scan.ID, &scan.ScanID, &scan.ScopeTargetID, &scan.Status, &result, &confirmedRaw, &errCol,
		&stdout, &stderr, &command, &execTime, &progDone, &progTotal, &progLabel, &progItem, &scan.FinishedAt, &scan.CreatedAt,
	)
	if err != nil {
		log.Printf("[ERROR] Failed to get investigate scan status: %v", err)
		http.Error(w, "Failed to get scan status", http.StatusInternalServerError)
		return
	}

	if result.Valid {
		scan.Result = &result.String
	}
	if len(confirmedRaw) > 0 {
		raw := json.RawMessage(confirmedRaw)
		scan.Confirmed = &raw
	}
	if errCol.Valid {
		scan.Error = &errCol.String
	}
	if stdout.Valid {
		scan.StdOut = &stdout.String
	}
	if stderr.Valid {
		scan.StdErr = &stderr.String
	}
	if command.Valid {
		scan.Command = &command.String
	}
	if execTime.Valid {
		scan.ExecTime = &execTime.String
	}
	if progDone.Valid {
		scan.ProgressDone = int(progDone.Int32)
	}
	if progTotal.Valid {
		scan.ProgressTotal = int(progTotal.Int32)
	}
	if progLabel.Valid {
		scan.ProgressLabel = progLabel.String
	}
	if progItem.Valid {
		scan.ProgressItem = progItem.String
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(scan)
}

func GetInvestigateScansForScopeTarget(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["id"]

	if scopeTargetID == "" {
		log.Printf("[ERROR] Empty scope target ID provided")
		http.Error(w, "Invalid scope target ID", http.StatusBadRequest)
		return
	}

	if _, err := uuid.Parse(scopeTargetID); err != nil {
		log.Printf("[ERROR] Invalid UUID format: %s, error: %v", scopeTargetID, err)
		http.Error(w, "Invalid UUID format", http.StatusBadRequest)
		return
	}

	query := `SELECT id, scan_id, scope_target_id, status, result, confirmed, error, stdout, stderr, command, execution_time, progress_done, progress_total, progress_label, progress_item, finished_at, created_at FROM investigate_scans WHERE scope_target_id = $1 ORDER BY created_at DESC`
	rows, err := dbPool.Query(context.Background(), query, scopeTargetID)
	if err != nil {
		log.Printf("[ERROR] Failed to get investigate scans for target %s: %v", scopeTargetID, err)
		http.Error(w, "Failed to get scans", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var scans = []InvestigateStatus{}
	for rows.Next() {
		var scan InvestigateStatus
		var result, errCol, stdout, stderr, command, execTime, progLabel, progItem sql.NullString
		var progDone, progTotal sql.NullInt32
		var confirmedRaw []byte

		err := rows.Scan(
			&scan.ID, &scan.ScanID, &scan.ScopeTargetID, &scan.Status, &result, &confirmedRaw, &errCol,
			&stdout, &stderr, &command, &execTime, &progDone, &progTotal, &progLabel, &progItem, &scan.FinishedAt, &scan.CreatedAt,
		)
		if err != nil {
			log.Printf("[ERROR] Failed to scan investigate row: %v", err)
			continue
		}

		if result.Valid {
			scan.Result = &result.String
		}
		if len(confirmedRaw) > 0 {
			raw := json.RawMessage(confirmedRaw)
			scan.Confirmed = &raw
		}
		if errCol.Valid {
			scan.Error = &errCol.String
		}
		if stdout.Valid {
			scan.StdOut = &stdout.String
		}
		if stderr.Valid {
			scan.StdErr = &stderr.String
		}
		if command.Valid {
			scan.Command = &command.String
		}
		if execTime.Valid {
			scan.ExecTime = &execTime.String
		}
		if progDone.Valid {
			scan.ProgressDone = int(progDone.Int32)
		}
		if progTotal.Valid {
			scan.ProgressTotal = int(progTotal.Int32)
		}
		if progLabel.Valid {
			scan.ProgressLabel = progLabel.String
		}
		if progItem.Valid {
			scan.ProgressItem = progItem.String
		}

		scans = append(scans, scan)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(scans)
}
