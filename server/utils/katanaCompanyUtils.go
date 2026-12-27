package utils

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

type KatanaCompanyScanStatus struct {
	ID                string    `json:"id"`
	ScanID            string    `json:"scan_id"`
	ScopeTargetID     string    `json:"scope_target_id"`
	Domains           []string  `json:"domains"`
	Status            string    `json:"status"`
	Result            *string   `json:"result"`
	Error             *string   `json:"error"`
	StdOut            *string   `json:"stdout"`
	StdErr            *string   `json:"stderr"`
	Command           *string   `json:"command"`
	ExecTime          *string   `json:"execution_time"`
	CreatedAt         time.Time `json:"created_at"`
	AutoScanSessionID *string   `json:"auto_scan_session_id"`
}

type KatanaCloudAsset struct {
	Domain      string `json:"domain"`
	URL         string `json:"url"`
	Type        string `json:"type"`
	Service     string `json:"service"`
	Description string `json:"description"`
}

func RunKatanaCompanyScan(w http.ResponseWriter, r *http.Request) {
	log.Printf("[KATANA-COMPANY] [INFO] Starting Katana Company scan request handling")
	var payload struct {
		Domains           []string `json:"domains" binding:"required"`
		AutoScanSessionID *string  `json:"auto_scan_session_id,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || len(payload.Domains) == 0 {
		log.Printf("[KATANA-COMPANY] [ERROR] Invalid request body: %v", err)
		http.Error(w, "Invalid request body. `domains` array is required.", http.StatusBadRequest)
		return
	}

	scopeTargetID := mux.Vars(r)["scope_target_id"]
	if scopeTargetID == "" {
		http.Error(w, "Scope target ID is required", http.StatusBadRequest)
		return
	}

	var scopeTarget string
	err := dbPool.QueryRow(context.Background(),
		`SELECT scope_target FROM scope_targets WHERE id = $1 AND type = 'Company'`,
		scopeTargetID).Scan(&scopeTarget)
	if err != nil {
		log.Printf("[KATANA-COMPANY] [ERROR] No matching company scope target found for ID %s", scopeTargetID)
		http.Error(w, "No matching company scope target found.", http.StatusBadRequest)
		return
	}
	log.Printf("[KATANA-COMPANY] [INFO] Found company scope target: %s", scopeTarget)

	scanID := uuid.New().String()
	log.Printf("[KATANA-COMPANY] [INFO] Generated new scan ID: %s", scanID)

	domainsJSON, _ := json.Marshal(payload.Domains)

	var insertQuery string
	var args []interface{}
	if payload.AutoScanSessionID != nil && *payload.AutoScanSessionID != "" {
		insertQuery = `INSERT INTO katana_company_scans (scan_id, scope_target_id, domains, status, auto_scan_session_id) VALUES ($1, $2, $3, $4, $5)`
		args = []interface{}{scanID, scopeTargetID, string(domainsJSON), "pending", *payload.AutoScanSessionID}
	} else {
		insertQuery = `INSERT INTO katana_company_scans (scan_id, scope_target_id, domains, status) VALUES ($1, $2, $3, $4)`
		args = []interface{}{scanID, scopeTargetID, string(domainsJSON), "pending"}
	}
	_, err = dbPool.Exec(context.Background(), insertQuery, args...)
	if err != nil {
		log.Printf("[KATANA-COMPANY] [ERROR] Failed to create scan record: %v", err)
		http.Error(w, "Failed to create scan record.", http.StatusInternalServerError)
		return
	}

	// Verify the scan record was created
	var verifyID string
	err = dbPool.QueryRow(context.Background(),
		`SELECT scan_id FROM katana_company_scans WHERE scan_id = $1`,
		scanID).Scan(&verifyID)
	if err != nil {
		log.Printf("[KATANA-COMPANY] [ERROR] Failed to verify scan record creation: %v", err)
		http.Error(w, "Failed to verify scan record creation.", http.StatusInternalServerError)
		return
	}
	log.Printf("[KATANA-COMPANY] [INFO] Scan record verified in database with ID: %s", verifyID)

	go ExecuteKatanaCompanyScan(scanID, payload.Domains, scopeTargetID)

	log.Printf("[KATANA-COMPANY] [INFO] Katana Company scan initiated successfully, returning scan ID: %s", scanID)
	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]string{"scan_id": scanID})
}

// katanaParallelDomains is how many domains of one scan are crawled at the same time.
const katanaParallelDomains = 3

func ExecuteKatanaCompanyScan(scanID string, domains []string, scopeTargetID string) {
	log.Printf("[KATANA-COMPANY] [INFO] Starting Katana Company scan execution (scan ID: %s) for %d domains", scanID, len(domains))
	startTime := time.Now()
	ctx, finishRun := BeginScanRun("katana_company", scanID)
	defer finishRun()

	// Ensure scan status is always updated, even if function panics or errors
	var scanCompleted bool
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[KATANA-COMPANY] [ERROR] Panic during scan execution: %v", r)
			execTime := time.Since(startTime).String()
			UpdateKatanaCompanyScanStatus(scanID, "failed", "", fmt.Sprintf("Panic during execution: %v", r), "", execTime)
		} else if !scanCompleted {
			log.Printf("[KATANA-COMPANY] [ERROR] Scan did not complete normally")
			execTime := time.Since(startTime).String()
			UpdateKatanaCompanyScanStatus(scanID, "failed", "", "Scan did not complete normally", "", execTime)
		}
	}()

	if ScanStopped(ctx, "katana_company", scanID) {
		scanCompleted = true
		return
	}

	UpdateKatanaCompanyScanStatus(scanID, "running", "", "", "", "")

	scope := LoadScanScope(scopeTargetID)
	domains, leftOut := scope.Keep(domains)
	if len(domains) == 0 {
		UpdateKatanaCompanyScanStatus(scanID, "error", "", scope.NothingInScope(), "", time.Since(startTime).String())
		scanCompleted = true
		return
	}
	defer NoteLeftOut("katana_company", scanID, leftOut)

	var allCloudAssets []KatanaCloudAsset
	var commandsExecuted []string

	// The per-target Company settings, from the ONE store the Settings screen and the MCP company tool
	// both write. Absent is the normal case and produces the exact command this runner has always
	// built. Loaded ONCE, outside the per-domain loop, so every domain in a scan is configured
	// identically.
	tool, settings, notes := companyRunnerSettings(scopeTargetID, "katana_company")
	if len(settings) > 0 {
		log.Printf("[KATANA-COMPANY] [INFO] Running with stored Company settings for scope target %s: %s",
			scopeTargetID, companySettingsSummary(settings))
	}
	settingsRecorded := false
	crawlLimit := time.Duration(companyIntSetting(settings, "crawlDurationSeconds", katanaCompanyCrawlSeconds)) * time.Second
	var failures []companyDomainFailure

	var progressMu sync.Mutex
	finished, running := 0, []string{}
	reportProgress := func(domain string, started bool) {
		progressMu.Lock()
		defer progressMu.Unlock()
		if started {
			running = append(running, domain)
		} else {
			finished++
			if i := slices.Index(running, domain); i >= 0 {
				running = slices.Delete(running, i, i+1)
			}
		}
		ReportScanStep(ctx, "katana_company", scanID, finished, len(domains), "Domain", strings.Join(running, ", "))
	}

	// Each crawl writes only its own element, and they are read after the last crawl ended.
	crawls := make([]katanaDomainCrawl, len(domains))
	slots := make(chan struct{}, katanaParallelDomains)
	var crawling sync.WaitGroup

	for i, domain := range domains {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
		}
		if ScanStopped(ctx, "katana_company", scanID) {
			break
		}
		reportProgress(domain, true)
		log.Printf("[KATANA-COMPANY] [INFO] Processing domain %d/%d: %s", i+1, len(domains), domain)

		// Ensure domain has protocol
		targetURL := domain
		if !strings.HasPrefix(domain, "http://") && !strings.HasPrefix(domain, "https://") {
			targetURL = "https://" + domain
		}

		argv, configNotes := katanaCompanyCommandArgs(targetURL, tool, settings)
		argv = withTargetHTTPArgs(withOwnRate(ctx, katanaCompanyRate), argv)
		if !settingsRecorded {
			notes = append(notes, configNotes...)
			companyLogNotes("KATANA-COMPANY", notes)
			settingsRecorded = true
		}

		crawling.Add(1)
		go func() {
			defer crawling.Done()
			defer func() { <-slots }()
			argv := katanaCompanyInScope(ctx, argv, targetURL, scope)
			log.Printf("[KATANA-COMPANY] [INFO] Executing command: %s", MaskedCommand(argv))
			crawls[i] = crawlKatanaDomain(ctx, scanID, scopeTargetID, domain, argv, crawlLimit)
			if !crawls[i].stopped {
				reportProgress(domain, false)
			}
		}()
	}
	crawling.Wait()

	for _, crawl := range crawls {
		if crawl.command != "" {
			commandsExecuted = append(commandsExecuted, crawl.command)
		}
		if crawl.failure != nil {
			failures = append(failures, *crawl.failure)
		}
		allCloudAssets = append(allCloudAssets, crawl.assets...)
	}

	log.Printf("[KATANA-COMPANY] [INFO] Found %d cloud assets", len(allCloudAssets))

	// Deduplicate cloud assets before counting (for scan summary): two domains can name the same asset
	uniqueCloudAssets := make(map[string]KatanaCloudAsset)
	for _, cloudAsset := range allCloudAssets {
		uniqueCloudAssets[cloudAsset.Type+":"+cloudAsset.URL] = cloudAsset
	}

	// Convert back to slice for counting
	deduplicatedCloudAssets := make([]KatanaCloudAsset, 0, len(uniqueCloudAssets))
	for _, cloudAsset := range uniqueCloudAssets {
		deduplicatedCloudAssets = append(deduplicatedCloudAssets, cloudAsset)
	}

	log.Printf("[KATANA-COMPANY] [INFO] Deduplicated cloud assets: %d unique assets from %d total discoveries", len(deduplicatedCloudAssets), len(allCloudAssets))

	result := map[string]interface{}{
		"cloud_assets":    deduplicatedCloudAssets,
		"domains_scanned": companyDomainsStored(failures, len(domains)),
		"summary": map[string]int{
			"total_cloud_assets": len(deduplicatedCloudAssets),
			"aws_assets":         countAssetsByService(deduplicatedCloudAssets, "aws"),
			"gcp_assets":         countAssetsByService(deduplicatedCloudAssets, "gcp"),
			"azure_assets":       countAssetsByService(deduplicatedCloudAssets, "azure"),
			"other_assets":       countAssetsByService(deduplicatedCloudAssets, "other"),
		},
	}

	resultJSON, _ := json.Marshal(result)
	execTime := time.Since(startTime).String()
	commandsStr := strings.Join(commandsExecuted, "; ")

	finalStatus, errText := companyDomainOutcome("Katana", failures, len(domains))
	if errText != "" {
		log.Printf("[KATANA-COMPANY] [WARN] %s", errText)
	}
	if preamble := companySettingsPreamble(tool, scopeTargetID, settings, notes); preamble != "" {
		commandsStr += "\n" + preamble
	}

	if ScanStopped(ctx, "katana_company", scanID) {
		finalStatus = "cancelled"
	}
	UpdateKatanaCompanyScanStatus(scanID, finalStatus, string(resultJSON), errText, commandsStr, execTime)
	scanCompleted = true // Mark scan as completed

	log.Printf("[KATANA-COMPANY] [INFO] Katana Company scan completed (scan ID: %s) in %s", scanID, execTime)
}

// katanaDomainCrawl is what the crawl of one domain leaves for the scan's summary.
type katanaDomainCrawl struct {
	command string
	assets  []KatanaCloudAsset
	failure *companyDomainFailure
	stopped bool // the scan was cancelled during this crawl
}

// katanaTimerEnd is what Katana prints on stderr when its -ct timer ends a crawl. It exits 0 then. A page
// or a site that does not answer in time is reported as "Could not request".
var katanaTimerEnd = regexp.MustCompile(`Could not crawl .*context deadline exceeded`)

// crawlKatanaDomain crawls one domain and stores its cloud assets. crawlLimit is Katana's own timer.
func crawlKatanaDomain(ctx context.Context, scanID, scopeTargetID, domain string, argv []string, crawlLimit time.Duration) (crawl katanaDomainCrawl) {
	fail := func(reason string) {
		crawl.failure = &companyDomainFailure{Domain: domain, Reason: reason}
	}
	// This runs in its own goroutine, where a panic would end the whole api process.
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[KATANA-COMPANY] [ERROR] Panic while crawling domain %s: %v", domain, r)
			fail("the results could not be read")
		}
	}()

	run := runCompanyDomainTool(ctx, scanID, katanaCompanyDomainLimit, argv, "")
	crawl.command = run.Command
	if ScanStopped(ctx, "katana_company", scanID) {
		crawl.stopped = true
		return crawl
	}
	if run.Err == nil && katanaTimerEnd.MatchString(run.Stderr) {
		run.Err = companyDomainLimitError{crawlLimit}
	}
	output, partial, ok := companyDomainOutput(run)
	if !ok {
		log.Printf("[KATANA-COMPANY] [ERROR] Katana scan failed for domain %s: %v", domain, run.Err)
		log.Printf("[KATANA-COMPANY] [ERROR] stderr output: %s", run.Stderr)
		fail(companyDomainFailureReason(run))
		return crawl
	}

	log.Printf("[KATANA-COMPANY] [INFO] Katana scan ended for domain %s (stopped at a time limit: %v)", domain, partial)
	log.Printf("[KATANA-COMPANY] [DEBUG] Raw output length: %d bytes", len(output))

	cloudAssets, pages := ParseKatanaResults(domain, output)
	if pages == 0 {
		// Katana exits 0 when the site never answered, so an empty crawl is not proof that the old
		// assets are gone.
		if partial {
			fail(companyDomainFailureReason(run))
		} else {
			fail("no page could be loaded")
		}
		return crawl
	}
	if reason, ok := storeCompanyDomain("KATANA-COMPANY", domain, func(tx pgx.Tx) error {
		return storeKatanaDomain(tx, scopeTargetID, domain, cloudAssets, partial)
	}); !ok {
		fail(reason)
		return crawl
	}
	crawl.assets = cloudAssets
	if partial {
		fail(companyDomainFailureReason(run))
		crawl.failure.Partial = true
	}
	return crawl
}

// ParseKatanaResults reads one domain's Katana output and returns the cloud assets in it and the number
// of pages Katana could load. It stores nothing.
func ParseKatanaResults(domain, result string) ([]KatanaCloudAsset, int) {
	log.Printf("[KATANA-COMPANY] [INFO] Starting to parse Katana results for domain %s", domain)

	cloudAssets := []KatanaCloudAsset{}
	seen := make(map[string]bool)
	add := func(assets []KatanaCloudAsset) {
		for _, asset := range assets {
			key := asset.Type + ":" + asset.URL
			if !seen[key] {
				seen[key] = true
				cloudAssets = append(cloudAssets, asset)
			}
		}
	}
	pages := 0

	lines := strings.Split(result, "\n")
	log.Printf("[KATANA-COMPANY] [INFO] Processing %d lines of output", len(lines))

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		var katanaResult struct {
			Request struct {
				Endpoint string `json:"endpoint"`
				Source   string `json:"source"`
			} `json:"request"`
			Response *struct {
				Headers map[string]interface{} `json:"headers"`
				Body    string                 `json:"body"`
			} `json:"response"`
		}

		if err := json.Unmarshal([]byte(line), &katanaResult); err != nil {
			if strings.HasPrefix(line, "http://") || strings.HasPrefix(line, "https://") {
				pages++
				add(analyzeURLForCloudAssets(domain, line, ""))
			}
			continue
		}

		body := ""
		if katanaResult.Response != nil {
			pages++
			body = katanaResult.Response.Body
			add(analyzeHeadersForCloudAssets(domain, katanaResult.Request.Endpoint, katanaResult.Response.Headers))
		}
		add(analyzeURLForCloudAssets(domain, katanaResult.Request.Endpoint, body))

		if katanaResult.Request.Source != "" && katanaResult.Request.Source != katanaResult.Request.Endpoint {
			add(analyzeURLForCloudAssets(domain, katanaResult.Request.Source, ""))
		}
	}

	log.Printf("[KATANA-COMPANY] [INFO] Completed parsing results for domain %s - found %d unique cloud assets on %d pages", domain, len(cloudAssets), pages)
	return cloudAssets, pages
}

// storeKatanaDomain replaces the cloud assets stored for one domain. A partial crawl only adds to them.
func storeKatanaDomain(tx pgx.Tx, scopeTargetID, domain string, cloudAssets []KatanaCloudAsset, partial bool) error {
	ctx := context.Background()
	if !partial {
		if _, err := tx.Exec(ctx,
			`DELETE FROM katana_company_cloud_assets WHERE scope_target_id = $1 AND root_domain = $2`,
			scopeTargetID, domain); err != nil {
			return err
		}
	}
	for _, asset := range cloudAssets {
		sourceURL := ""
		if m := katanaAssetSource.FindStringSubmatch(asset.Description); m != nil {
			sourceURL = m[1]
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO katana_company_cloud_assets (scope_target_id, root_domain, asset_domain, asset_url, asset_type, service, description, source_url, last_scanned_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
			 ON CONFLICT (scope_target_id, root_domain, asset_url, asset_type) DO NOTHING`,
			scopeTargetID, domain, asset.Domain, companyDomainText(asset.URL), asset.Type, asset.Service,
			companyDomainText(asset.Description), companyDomainText(sourceURL)); err != nil {
			return err
		}
	}
	return nil
}

var katanaAssetSource = regexp.MustCompile(`\(source: (.+)\)$`)

type katanaCloudPattern struct {
	provider string
	service  string
	re       *regexp.Regexp
}

// katanaCloudPatterns is compiled once: every pattern is tried on every page of a crawl.
var katanaCloudPatterns = func() []katanaCloudPattern {
	compiled := make([]katanaCloudPattern, 0, len(katanaCloudPatternSources))
	for _, p := range katanaCloudPatternSources {
		compiled = append(compiled, katanaCloudPattern{p.provider, p.service, regexp.MustCompile(p.pattern)})
	}
	return compiled
}()

var katanaCloudPatternSources = []struct{ provider, service, pattern string }{
	{"aws", "s3", `([a-zA-Z0-9\-\.]+\.s3[\-\.][a-zA-Z0-9\-]*\.amazonaws\.com|[a-zA-Z0-9\-\.]+\.s3\.amazonaws\.com|s3\.amazonaws\.com\/[a-zA-Z0-9\-\.]+)`},
	{"aws", "cloudfront", `([a-zA-Z0-9\-\.]+\.cloudfront\.net)`},
	{"aws", "lambda", `([a-zA-Z0-9\-\.]+\.lambda\.amazonaws\.com)`},
	{"aws", "apigateway", `([a-zA-Z0-9\-\.]+\.execute-api\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "elasticbeanstalk", `([a-zA-Z0-9\-\.]+\.elasticbeanstalk\.com)`},
	{"aws", "elb", `([a-zA-Z0-9\-\.]+\.elb\.amazonaws\.com)`},
	{"aws", "alb_nlb", `([a-zA-Z0-9\-\.]+\.elb\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "rds", `([a-zA-Z0-9\-\.]+\.rds\.amazonaws\.com)`},
	{"aws", "dynamodb", `([a-zA-Z0-9\-\.]+\.dynamodb\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "ec2", `(ec2-[0-9\-]+\.[a-zA-Z0-9\-]+\.compute\.amazonaws\.com)`},
	{"aws", "ecs", `([a-zA-Z0-9\-\.]+\.ecs\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "eks", `([a-zA-Z0-9\-\.]+\.eks\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "sns", `([a-zA-Z0-9\-\.]+\.sns\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "sqs", `([a-zA-Z0-9\-\.]+\.sqs\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "ses", `([a-zA-Z0-9\-\.]+\.ses\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "redshift", `([a-zA-Z0-9\-\.]+\.redshift\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "elasticache", `([a-zA-Z0-9\-\.]+\.cache\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "kinesis", `([a-zA-Z0-9\-\.]+\.kinesis\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "amplify", `([a-zA-Z0-9\-\.]+\.amplifyapp\.com)`},
	{"aws", "appsync", `([a-zA-Z0-9\-\.]+\.appsync-api\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "cloudwatch", `([a-zA-Z0-9\-\.]+\.cloudwatch\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "cloudformation", `([a-zA-Z0-9\-\.]+\.cloudformation\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "stepfunctions", `([a-zA-Z0-9\-\.]+\.states\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "secretsmanager", `([a-zA-Z0-9\-\.]+\.secretsmanager\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "iot", `([a-zA-Z0-9\-\.]+\.iot\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "eventbridge", `([a-zA-Z0-9\-\.]+\.events\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "xray", `([a-zA-Z0-9\-\.]+\.xray\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "cloudsearch", `([a-zA-Z0-9\-\.]+\.cloudsearch\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "elastictranscoder", `([a-zA-Z0-9\-\.]+\.elastictranscoder\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "elasticinference", `([a-zA-Z0-9\-\.]+\.elasticinference\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "neptune", `([a-zA-Z0-9\-\.]+\.neptune\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "workspaces", `([a-zA-Z0-9\-\.]+\.workspaces\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "directconnect", `([a-zA-Z0-9\-\.]+\.directconnect\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "mobilehub", `([a-zA-Z0-9\-\.]+\.mobilehub\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "macie", `([a-zA-Z0-9\-\.]+\.macie\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "sagemaker", `([a-zA-Z0-9\-\.]+\.sagemaker\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "workdocs", `([a-zA-Z0-9\-\.]+\.workdocs\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "transcribe", `([a-zA-Z0-9\-\.]+\.transcribe\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "translate", `([a-zA-Z0-9\-\.]+\.translate\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "appmesh", `([a-zA-Z0-9\-\.]+\.appmesh\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "inspector", `([a-zA-Z0-9\-\.]+\.inspector\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "glue", `([a-zA-Z0-9\-\.]+\.glue\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "connect", `([a-zA-Z0-9\-\.]+\.awsapps\.com)`},
	{"aws", "chime", `([a-zA-Z0-9\-\.]+\.chime\.aws)`},
	{"aws", "efs", `([a-zA-Z0-9\-\.]+\.efs\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "batch", `([a-zA-Z0-9\-\.]+\.batch\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "kafka", `([a-zA-Z0-9\-\.]+\.kafka\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "medialive", `([a-zA-Z0-9\-\.]+\.medialive\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "snowball", `([a-zA-Z0-9\-\.]+\.snowball\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "cloudtrail", `([a-zA-Z0-9\-\.]+\.cloudtrail\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"aws", "datasync", `([a-zA-Z0-9\-\.]+\.datasync\.[a-zA-Z0-9\-]+\.amazonaws\.com)`},
	{"gcp", "storage", `([a-zA-Z0-9\-\.]+\.storage\.googleapis\.com|storage\.googleapis\.com\/[a-zA-Z0-9\-\.]+)`},
	{"gcp", "appengine", `([a-zA-Z0-9\-\.]+\.appspot\.com)`},
	{"gcp", "cloudfunctions", `([a-zA-Z0-9\-\.]+\.cloudfunctions\.net)`},
	{"gcp", "cloudrun", `([a-zA-Z0-9\-\.]+\.run\.app)`},
	{"gcp", "firestore", `([a-zA-Z0-9\-\.]+\.firebaseio\.com)`},
	{"gcp", "firebase", `([a-zA-Z0-9\-\.]+\.firebaseapp\.com)`},
	{"gcp", "gke", `([a-zA-Z0-9\-\.]+\.container\.googleapis\.com)`},
	{"gcp", "compute", `([a-zA-Z0-9\-\.]+\.compute\.googleapis\.com)`},
	{"gcp", "sql", `([a-zA-Z0-9\-\.]+\.sql\.googleapis\.com)`},
	{"gcp", "bigquery", `([a-zA-Z0-9\-\.]+\.bigquery\.googleapis\.com)`},
	{"gcp", "googleusercontent", `([a-zA-Z0-9\-\.]+\.googleusercontent\.com)`},
	{"gcp", "pubsub", `([a-zA-Z0-9\-\.]+\.pubsub\.googleapis\.com)`},
	{"gcp", "bigtable", `([a-zA-Z0-9\-\.]+\.bigtable\.googleapis\.com)`},
	{"gcp", "spanner", `([a-zA-Z0-9\-\.]+\.spanner\.googleapis\.com)`},
	{"gcp", "dataflow", `([a-zA-Z0-9\-\.]+\.dataflow\.googleapis\.com)`},
	{"gcp", "identityplatform", `([a-zA-Z0-9\-\.]+\.identityplatform\.googleapis\.com)`},
	{"gcp", "firestore_api", `([a-zA-Z0-9\-\.]+\.firestore\.googleapis\.com)`},
	{"gcp", "datastore", `([a-zA-Z0-9\-\.]+\.datastore\.googleapis\.com)`},
	{"gcp", "monitoring", `([a-zA-Z0-9\-\.]+\.monitoring\.googleapis\.com)`},
	{"gcp", "logging", `([a-zA-Z0-9\-\.]+\.logging\.googleapis\.com)`},
	{"gcp", "speech", `([a-zA-Z0-9\-\.]+\.speech\.googleapis\.com)`},
	{"gcp", "ai", `([a-zA-Z0-9\-\.]+\.ai\.googleapis\.com)`},
	{"gcp", "filestore", `([a-zA-Z0-9\-\.]+\.filestore\.googleapis\.com)`},
	{"gcp", "dataproc", `([a-zA-Z0-9\-\.]+\.dataproc\.googleapis\.com)`},
	{"gcp", "texttospeech", `([a-zA-Z0-9\-\.]+\.texttospeech\.googleapis\.com)`},
	{"gcp", "language", `([a-zA-Z0-9\-\.]+\.language\.googleapis\.com)`},
	{"gcp", "vision", `([a-zA-Z0-9\-\.]+\.vision\.googleapis\.com)`},
	{"gcp", "automl", `([a-zA-Z0-9\-\.]+\.automl\.googleapis\.com)`},
	{"gcp", "memcached", `([a-zA-Z0-9\-\.]+\.memcached\.googleapis\.com)`},
	{"gcp", "iap", `([a-zA-Z0-9\-\.]+\.iap\.googleapis\.com)`},
	{"gcp", "networkintelligence", `([a-zA-Z0-9\-\.]+\.networkintelligence\.googleapis\.com)`},
	{"gcp", "vertexai", `([a-zA-Z0-9\-\.]+\.vertexai\.googleapis\.com)`},
	{"azure", "blob", `([a-zA-Z0-9\-\.]+\.blob\.core\.windows\.net)`},
	{"azure", "webapp", `([a-zA-Z0-9\-\.]+\.azurewebsites\.net)`},
	{"azure", "cosmosdb", `([a-zA-Z0-9\-\.]+\.documents\.azure\.com)`},
	{"azure", "servicebus", `([a-zA-Z0-9\-\.]+\.servicebus\.windows\.net)`},
	{"azure", "keyvault", `([a-zA-Z0-9\-\.]+\.vault\.azure\.net)`},
	{"azure", "sql", `([a-zA-Z0-9\-\.]+\.database\.windows\.net)`},
	{"azure", "redis", `([a-zA-Z0-9\-\.]+\.redis\.cache\.windows\.net)`},
	{"azure", "cdn", `([a-zA-Z0-9\-\.]+\.azureedge\.net)`},
	{"azure", "activedirectory", `([a-zA-Z0-9\-\.]+\.microsoftonline\.com|[a-zA-Z0-9\-\.]+\.onmicrosoft\.com)`},
	{"azure", "vm", `([a-zA-Z0-9\-\.]+\.cloudapp\.azure\.com)`},
	{"azure", "virtualnetwork", `([a-zA-Z0-9\-\.]+\.virtualnetwork\.azure\.com)`},
	{"azure", "azurecontainer", `([a-zA-Z0-9\-\.]+\.azurecontainer\.io)`},
	{"azure", "eventgrid", `([a-zA-Z0-9\-\.]+\.eventgrid\.azure\.net)`},
	{"azure", "wvd", `([a-zA-Z0-9\-\.]+\.wvd\.microsoft\.com)`},
	{"azure", "devops", `([a-zA-Z0-9\-\.]+\.dev\.azure\.com)`},
	{"azure", "logic", `([a-zA-Z0-9\-\.]+\.logic\.azure\.com)`},
	{"azure", "loadbalancer", `([a-zA-Z0-9\-\.]+\.loadbalancer\.azure\.com)`},
	{"azure", "backup", `([a-zA-Z0-9\-\.]+\.backup\.azure\.com)`},
	{"azure", "monitor", `([a-zA-Z0-9\-\.]+\.monitor\.azure\.com)`},
	{"azure", "firewallmanager", `([a-zA-Z0-9\-\.]+\.firewallmanager\.azure\.net)`},
	{"azure", "synapse", `([a-zA-Z0-9\-\.]+\.synapse\.azure\.com)`},
	{"azure", "virtualwan", `([a-zA-Z0-9\-\.]+\.virtualwan\.azure\.com)`},
	{"azure", "b2clogin", `([a-zA-Z0-9\-\.]+\.b2clogin\.com)`},
	{"azure", "applicationinsights", `([a-zA-Z0-9\-\.]+\.applicationinsights\.azure\.com)`},
	{"azure", "managedhsm", `([a-zA-Z0-9\-\.]+\.managedhsm\.azure\.net)`},
	{"azure", "purview", `([a-zA-Z0-9\-\.]+\.purview\.azure\.com)`},
	{"azure", "datalake", `([a-zA-Z0-9\-\.]+\.datalake\.azure\.net)`},
	{"azure", "azconfig", `([a-zA-Z0-9\-\.]+\.azconfig\.io)`},
	{"azure", "azureapi", `([a-zA-Z0-9\-\.]+\.azure-api\.net)`},
	{"azure", "firewall", `([a-zA-Z0-9\-\.]+\.firewall\.azure\.net)`},
	{"azure", "sites", `([a-zA-Z0-9\-\.]+\.sites\.azure\.com)`},
	{"azure", "azuremicroservices", `([a-zA-Z0-9\-\.]+\.azuremicroservices\.io)`},
	{"azure", "search", `([a-zA-Z0-9\-\.]+\.search\.windows\.net)`},
	{"azure", "media", `([a-zA-Z0-9\-\.]+\.media\.azure\.net)`},
	{"other", "ibm_cloud", `([a-zA-Z0-9\-\.]+\.bluemix\.net)`},
	{"other", "ibm_cloud_s3", `([a-zA-Z0-9\-\.]+\.s3-api\.us-geo\.objectstorage\.softlayer\.net)`},
	{"other", "alibaba_cloud", `([a-zA-Z0-9\-\.]+\.aliyuncs\.com)`},
	{"other", "oracle_cloud", `([a-zA-Z0-9\-\.]+\.oraclecloud\.com)`},
	{"other", "salesforce", `([a-zA-Z0-9\-\.]+\.force\.com)`},
	{"other", "tencent_cloud", `([a-zA-Z0-9\-\.]+\.tencentcloudapi\.com)`},
}

// katanaCloudRoots are the fixed parts of the patterns above. A page is searched for these first,
// because running every pattern over every full page body would take minutes on a large crawl.
var katanaCloudRoots = []string{
	"amazonaws.com", "cloudfront.net", "elasticbeanstalk.com", "amplifyapp.com", "awsapps.com", "chime.aws",
	"googleapis.com", "appspot.com", "cloudfunctions.net", "run.app", "firebaseio.com", "firebaseapp.com",
	"googleusercontent.com", "windows.net", "azurewebsites.net", "azure.com", "azure.net", "azureedge.net",
	"microsoftonline.com", "onmicrosoft.com", "azurecontainer.io", "microsoft.com", "b2clogin.com", "azconfig.io",
	"azure-api.net", "azuremicroservices.io", "bluemix.net", "softlayer.net", "aliyuncs.com", "oraclecloud.com",
	"force.com", "tencentcloudapi.com",
}

func isHostByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.'
}

// katanaCloudCandidates returns every host name in text that contains a cloud root, with the first
// path segment for the services that put the bucket name there.
func katanaCloudCandidates(text string) []string {
	var candidates []string
	seen := make(map[string]bool)
	for _, root := range katanaCloudRoots {
		for from := 0; ; {
			at := strings.Index(text[from:], root)
			if at < 0 {
				break
			}
			start, end := from+at, from+at+len(root)
			for start > 0 && isHostByte(text[start-1]) {
				start--
			}
			for end < len(text) && isHostByte(text[end]) {
				end++
			}
			from = end
			if end < len(text) && text[end] == '/' {
				for end++; end < len(text) && isHostByte(text[end]); {
					end++
				}
			}
			candidate := text[start:end]
			// "https%3A%2F%2Fbucket..." and "\u002Fbucket..." leave the escape's last characters in front of the name.
			if start > 0 && text[start-1] == '%' && len(candidate) > 2 {
				candidate = candidate[2:]
			} else if start > 0 && text[start-1] == '\\' && len(candidate) > 5 && candidate[0] == 'u' {
				candidate = candidate[5:]
			}
			if !seen[candidate] {
				seen[candidate] = true
				candidates = append(candidates, candidate)
			}
		}
	}
	return candidates
}

// findKatanaCloudAssets returns the cloud assets named in the given texts. describe writes the
// description for one match.
func findKatanaCloudAssets(domain, assetType string, texts []string, describe func(provider, service, match string) string) []KatanaCloudAsset {
	var assets []KatanaCloudAsset
	seen := make(map[string]bool)
	for _, text := range texts {
		for _, candidate := range katanaCloudCandidates(text) {
			for _, p := range katanaCloudPatterns {
				for _, match := range p.re.FindAllString(candidate, -1) {
					if seen[match] {
						continue
					}
					seen[match] = true
					assets = append(assets, KatanaCloudAsset{
						Domain:      domain,
						URL:         "https://" + match,
						Type:        assetType,
						Service:     p.provider + "_" + p.service,
						Description: describe(p.provider, p.service, match),
					})
				}
			}
		}
	}
	return assets
}

// analyzeURLForCloudAssets looks for cloud assets in a crawled URL and in the body of its page.
func analyzeURLForCloudAssets(domain, url, body string) []KatanaCloudAsset {
	return findKatanaCloudAssets(domain, "cloud_service", []string{url, body}, func(provider, service, match string) string {
		return fmt.Sprintf("Found %s %s service: %s (source: %s)", provider, service, match, url)
	})
}

func analyzeHeadersForCloudAssets(domain, url string, headers map[string]interface{}) []KatanaCloudAsset {
	var assets []KatanaCloudAsset
	for headerName, headerValue := range headers {
		name := strings.ToLower(headerName)
		switch {
		case name == "content-security-policy", name == "strict-transport-security", name == "referrer-policy":
		case strings.HasPrefix(name, "x-amz-"), strings.HasPrefix(name, "x-goog-"), strings.HasPrefix(name, "x-ms-"):
		default:
			continue
		}
		value, ok := headerValue.(string)
		if !ok {
			continue
		}
		assets = append(assets, findKatanaCloudAssets(domain, "cloud_service_header", []string{value}, func(provider, service, match string) string {
			return fmt.Sprintf("Found %s %s in %s header: %s (source: %s)", provider, service, headerName, match, url)
		})...)
	}
	return assets
}

func countAssetsByService(assets []KatanaCloudAsset, serviceType string) int {
	count := 0
	for _, asset := range assets {
		if strings.Contains(asset.Service, serviceType) {
			count++
		}
	}
	return count
}

func UpdateKatanaCompanyScanStatus(scanID, status, result, errText, command, execTime string) {
	log.Printf("[KATANA-COMPANY] [INFO] Updating scan status for %s to %s", scanID, status)

	// Convert strings to pointers for nullable fields
	var resultPtr, errorPtr, commandPtr, execTimePtr *string
	if result != "" {
		resultPtr = &result
	}
	if errText != "" {
		errorPtr = &errText
	}
	if command != "" {
		commandPtr = &command
	}
	if execTime != "" {
		execTimePtr = &execTime
	}

	query := `UPDATE katana_company_scans SET status = $1, result = $2, error = $3, command = $4, execution_time = $5 WHERE scan_id = $6` + scanStatusGuardParam
	_, err := SaveScanRow(query, status, resultPtr, errorPtr, commandPtr, execTimePtr, scanID)
	if err != nil {
		log.Printf("[KATANA-COMPANY] [ERROR] Failed to update scan status for %s: %v", scanID, err)
	} else {
		log.Printf("[KATANA-COMPANY] [INFO] Successfully updated scan status for %s", scanID)
	}
}

func GetKatanaCompanyScanStatus(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scanID := vars["scan_id"]

	var scan KatanaCompanyScanStatus
	query := `SELECT id, scan_id, scope_target_id, domains, status, result, error, stdout, stderr, command, execution_time, created_at, auto_scan_session_id FROM katana_company_scans WHERE scan_id = $1`

	var domainsJSON string
	err := dbPool.QueryRow(context.Background(), query, scanID).Scan(
		&scan.ID,
		&scan.ScanID,
		&scan.ScopeTargetID,
		&domainsJSON,
		&scan.Status,
		&scan.Result,
		&scan.Error,
		&scan.StdOut,
		&scan.StdErr,
		&scan.Command,
		&scan.ExecTime,
		&scan.CreatedAt,
		&scan.AutoScanSessionID,
	)

	if err != nil {
		if err == pgx.ErrNoRows {
			log.Printf("[KATANA-COMPANY] [ERROR] Katana Company scan not found for scan ID: %s", scanID)
			http.Error(w, "Scan not found", http.StatusNotFound)
		} else {
			log.Printf("[KATANA-COMPANY] [ERROR] Failed to get Katana Company scan status for scan ID %s: %v", scanID, err)
			http.Error(w, "Failed to get scan status", http.StatusInternalServerError)
		}
		return
	}

	json.Unmarshal([]byte(domainsJSON), &scan.Domains)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(scan)
}

func GetKatanaCompanyScansForScopeTarget(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	scopeTargetID := vars["id"]
	log.Printf("[KATANA-COMPANY] [INFO] Retrieving Katana Company scans for scope target ID: %s", scopeTargetID)

	query := `SELECT id, scan_id, scope_target_id, domains, status, result, error, stdout, stderr, command, execution_time, created_at, auto_scan_session_id FROM katana_company_scans WHERE scope_target_id = $1 ORDER BY created_at DESC`

	rows, err := dbPool.Query(context.Background(), query, scopeTargetID)
	if err != nil {
		log.Printf("[KATANA-COMPANY] [ERROR] Failed to get Katana Company scans for scope target %s: %v", scopeTargetID, err)
		http.Error(w, "Failed to get scans", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var scans = []KatanaCompanyScanStatus{}
	for rows.Next() {
		var scan KatanaCompanyScanStatus
		var domainsJSON string
		err := rows.Scan(
			&scan.ID,
			&scan.ScanID,
			&scan.ScopeTargetID,
			&domainsJSON,
			&scan.Status,
			&scan.Result,
			&scan.Error,
			&scan.StdOut,
			&scan.StdErr,
			&scan.Command,
			&scan.ExecTime,
			&scan.CreatedAt,
			&scan.AutoScanSessionID,
		)
		if err != nil {
			log.Printf("[KATANA-COMPANY] [ERROR] Failed to scan row: %v", err)
			continue
		}

		json.Unmarshal([]byte(domainsJSON), &scan.Domains)
		scans = append(scans, scan)
	}

	log.Printf("[KATANA-COMPANY] [INFO] Successfully retrieved %d Katana Company scans for scope target %s", len(scans), scopeTargetID)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(scans)
}

// GetKatanaCompanyCloudAssetsByTarget retrieves all cloud assets for a scope target (all scans)
func GetKatanaCompanyCloudAssetsByTarget(w http.ResponseWriter, r *http.Request) {
	scopeTargetID := mux.Vars(r)["scope_target_id"]
	if scopeTargetID == "" {
		http.Error(w, "Scope target ID is required", http.StatusBadRequest)
		return
	}

	// Fetch all cloud assets for this scope target (across all scans)
	rows, err := dbPool.Query(context.Background(),
		`SELECT id, root_domain, asset_domain, asset_url, asset_type, service, description, source_url, last_scanned_at 
		 FROM katana_company_cloud_assets 
		 WHERE scope_target_id = $1 
		 ORDER BY last_scanned_at DESC, asset_url`,
		scopeTargetID)
	if err != nil {
		log.Printf("[KATANA-COMPANY] [ERROR] Failed to fetch cloud assets: %v", err)
		http.Error(w, "Failed to fetch cloud assets", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var cloudAssets = []map[string]interface{}{}
	for rows.Next() {
		var id, rootDomain, assetDomain, assetURL, assetType, service, description string
		var sourceURL *string
		var lastScannedAt time.Time

		err := rows.Scan(&id, &rootDomain, &assetDomain, &assetURL, &assetType, &service, &description, &sourceURL, &lastScannedAt)
		if err != nil {
			log.Printf("[KATANA-COMPANY] [ERROR] Error scanning cloud asset row: %v", err)
			continue
		}

		sourceURLStr := ""
		if sourceURL != nil {
			sourceURLStr = *sourceURL
		}

		cloudAssets = append(cloudAssets, map[string]interface{}{
			"id":              id,
			"root_domain":     rootDomain,
			"domain":          assetDomain,
			"url":             assetURL,
			"type":            assetType,
			"service":         service,
			"description":     description,
			"source_url":      sourceURLStr,
			"created_at":      lastScannedAt,
			"last_scanned_at": lastScannedAt,
		})
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(cloudAssets)
}

func sanitizeUTF8(s string) string {
	if utf8.ValidString(s) {
		return s
	}

	v := make([]rune, 0, len(s))
	for i, r := range s {
		if r == utf8.RuneError {
			_, size := utf8.DecodeRuneInString(s[i:])
			if size == 1 {
				continue
			}
		}
		v = append(v, r)
	}
	return string(v)
}
