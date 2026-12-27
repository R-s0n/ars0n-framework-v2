package utils

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

// Investigate on the attack surface card: DNS, certificate, network owner and web server of every
// domain found for a company. One silent host can take 14 seconds, so this is a tracked run with
// several hosts at a time, and not work inside one web request.

const (
	fqdnInvestigationKind    = "investigate_fqdns"
	fqdnInvestigationWorkers = 20
	fqdnInvestigationLabel   = "Investigating domains"
)

type fqdnAsset struct {
	ID   string
	FQDN string
}

// fqdnFacts is what the lookups found out about one host.
type fqdnFacts struct {
	ResolvedIPs     []string
	DNS             map[string]interface{}
	SSL             map[string]interface{}
	ASN             string
	ASNOrganization string
	StatusCode      int
	Title           string
	WebServer       string
}

// lookupFQDN asks the network about one host. Tests replace it.
var lookupFQDN = func(ctx context.Context, fqdn string) fqdnFacts {
	var facts fqdnFacts
	facts.ResolvedIPs, facts.DNS = getDNSInfoFast(fqdn)
	facts.SSL = getSSLInfoFast(fqdn)
	facts.ASN, facts.ASNOrganization = getASNInfoFast(fqdn)
	facts.StatusCode, facts.Title, facts.WebServer = getHTTPInfoFast(ctx, fqdn)
	return facts
}

// InvestigateFQDNs handles POST /investigate-fqdns/{scope_target_id}. It starts a run, or names the
// one that is still going.
func InvestigateFQDNs(w http.ResponseWriter, r *http.Request) {
	scopeTargetID := mux.Vars(r)["scope_target_id"]
	scanID, started, err := startSingleRun("fqdn_investigation_runs", scopeTargetID)
	if err != nil {
		log.Printf("[INVESTIGATE] failed to create a run: %v", err)
		http.Error(w, "Investigate could not start. Try again.", http.StatusInternalServerError)
		return
	}
	if started {
		go ExecuteFQDNInvestigation(scanID, scopeTargetID)
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"scan_id": scanID,
		"status":  "pending",
		"note":    "Investigate runs in the background. Read its progress with GET on the same address.",
	})
}

// GetFQDNInvestigation handles GET /investigate-fqdns/{scope_target_id}: how the last run is doing.
func GetFQDNInvestigation(w http.ResponseWriter, r *http.Request) {
	var run struct {
		ScanID        string     `json:"scan_id"`
		Status        string     `json:"status"`
		Error         *string    `json:"error"`
		Done          int        `json:"done"`
		Total         int        `json:"total"`
		EnrichedFQDNs int        `json:"enriched_fqdns"`
		ExecutionTime *string    `json:"execution_time"`
		CreatedAt     time.Time  `json:"created_at"`
		FinishedAt    *time.Time `json:"finished_at"`
	}
	err := dbPool.QueryRow(r.Context(), `
		SELECT scan_id::text, status, error, COALESCE(progress_done, 0), COALESCE(progress_total, 0),
		       result_count, execution_time, created_at, finished_at
		FROM fqdn_investigation_runs WHERE scope_target_id = $1
		ORDER BY created_at DESC LIMIT 1`, mux.Vars(r)["scope_target_id"]).Scan(
		&run.ScanID, &run.Status, &run.Error, &run.Done, &run.Total,
		&run.EnrichedFQDNs, &run.ExecutionTime, &run.CreatedAt, &run.FinishedAt)
	w.Header().Set("Content-Type", "application/json")
	if errors.Is(err, pgx.ErrNoRows) {
		json.NewEncoder(w).Encode(map[string]string{"status": "none"})
		return
	}
	if err != nil {
		log.Printf("[INVESTIGATE] failed to read the last run: %v", err)
		http.Error(w, "The state of Investigate could not be read.", http.StatusInternalServerError)
		return
	}
	json.NewEncoder(w).Encode(run)
}

func ExecuteFQDNInvestigation(scanID, scopeTargetID string) {
	started := time.Now()
	ctx, finishRun := BeginScanRun("investigate_fqdns", scanID)
	defer finishRun()
	if ScanStopped(ctx, fqdnInvestigationKind, scanID) {
		return
	}
	if _, err := dbPool.Exec(ctx, `
		UPDATE fqdn_investigation_runs SET status = 'running'
		WHERE scan_id = $1 AND status <> 'cancelled'`, scanID); err != nil {
		log.Printf("[INVESTIGATE] %s: could not mark the run as running: %v", scanID, err)
	}

	hosts, err := fqdnsToInvestigate(ctx, scopeTargetID)
	if err != nil {
		finishFQDNInvestigation(scanID, "error", "The list of domains could not be read: "+err.Error(), 0, started)
		return
	}
	scope := LoadScanScope(scopeTargetID)
	found := len(hosts)
	hosts, leftOut := KeepInScope(scope, hosts, func(host fqdnAsset) string { return host.FQDN })
	if len(hosts) == 0 && found > 0 {
		finishFQDNInvestigation(scanID, "error", scope.NothingInScope(), 0, started)
		return
	}
	defer NoteLeftOut(fqdnInvestigationKind, scanID, leftOut)
	ReportScanProgress(ctx, fqdnInvestigationKind, scanID, 0, len(hosts), fqdnInvestigationLabel, "")

	var done, stored atomic.Int64
	var workers sync.WaitGroup
	queue := make(chan fqdnAsset)
	for i := 0; i < min(fqdnInvestigationWorkers, len(hosts)); i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for host := range queue {
				if err := investigateFQDN(context.WithoutCancel(ctx), host); err != nil {
					log.Printf("[INVESTIGATE] %s: %v", host.FQDN, err)
				} else {
					stored.Add(1)
				}
				ReportScanProgress(ctx, fqdnInvestigationKind, scanID, int(done.Add(1)), len(hosts), fqdnInvestigationLabel, host.FQDN)
			}
		}()
	}
	for _, host := range hosts {
		if ctx.Err() != nil {
			break
		}
		select {
		case queue <- host:
		case <-ctx.Done():
		}
	}
	close(queue)
	workers.Wait()

	if ScanStopped(ctx, fqdnInvestigationKind, scanID) {
		finishFQDNInvestigation(scanID, "cancelled", "", int(stored.Load()), started)
		return
	}
	finishFQDNInvestigation(scanID, "success", "", int(stored.Load()), started)
}

func finishFQDNInvestigation(scanID, status, message string, stored int, started time.Time) {
	if _, err := SaveScanRow(`
		UPDATE fqdn_investigation_runs SET result_count = $2, execution_time = $3
		WHERE scan_id = $1`, scanID, stored, time.Since(started).Round(time.Millisecond).String()); err != nil {
		log.Printf("[INVESTIGATE] %s: could not store the result count: %v", scanID, err)
	}
	if _, err := SaveScanRow(`
		UPDATE fqdn_investigation_runs SET status = $2, error = NULLIF($3, '')
		WHERE scan_id = $1 AND status <> 'cancelled'`, scanID, status, message); err != nil {
		log.Printf("[INVESTIGATE] %s: could not store the end of the run: %v", scanID, err)
	}
	log.Printf("[INVESTIGATE] %s ended as %s: %d domains updated in %v", scanID, status, stored, time.Since(started))
}

func fqdnsToInvestigate(ctx context.Context, scopeTargetID string) ([]fqdnAsset, error) {
	rows, err := dbPool.Query(ctx, `
		SELECT id, fqdn 
		FROM consolidated_attack_surface_assets 
		WHERE scope_target_id = $1 
		AND asset_type = 'fqdn' 
		AND fqdn IS NOT NULL
		-- Filter out infrastructure/cloud domains from enrichment
		AND fqdn NOT LIKE '%.awsdns-%'
		AND fqdn NOT LIKE 'ns-%.awsdns-%'
		AND fqdn NOT LIKE '%.googledns.com'
		AND fqdn NOT LIKE '%.googledomains.com'
		AND fqdn NOT LIKE '%.google.com'
		AND fqdn NOT LIKE 'ns%.google.com'
		AND fqdn NOT LIKE '%.outlook.com'
		AND fqdn NOT LIKE '%.live.com'
		AND fqdn NOT LIKE '%.hotmail.com'
		AND fqdn NOT LIKE 'mx%.mail.protection.outlook.com'
		AND fqdn NOT LIKE '%.mail.protection.outlook.com'
		AND fqdn NOT LIKE '%.onmicrosoft.com'
		AND fqdn NOT LIKE '%.microsoftonline.com'
		AND fqdn NOT LIKE '%.azure.com'
		AND fqdn NOT LIKE '%.azurefd.net'
		AND fqdn NOT LIKE '%.azureedge.net'
		AND fqdn NOT LIKE '%.cloudapp.net'
		AND fqdn NOT LIKE '%.trafficmanager.net'
		AND fqdn NOT LIKE '%.core.windows.net'
		AND fqdn NOT LIKE '%.database.windows.net'
		ORDER BY fqdn
	`, scopeTargetID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[fqdnAsset])
}

// investigateFQDN looks one host up and stores the answer. A panic in a worker would end the whole
// server, so it only fails this host.
func investigateFQDN(ctx context.Context, host fqdnAsset) (err error) {
	defer func() {
		if rec := recover(); rec != nil {
			err = fmt.Errorf("panic: %v\n%s", rec, debug.Stack())
		}
	}()
	return storeFQDNFacts(host.ID, lookupFQDN(ctx, host.FQDN))
}

func storeFQDNFacts(assetID string, facts fqdnFacts) error {
	// A certificate, a TXT record or a page can hold bytes that PostgreSQL refuses.
	list := func(key string) []string {
		values, _ := facts.DNS[key].([]string)
		return cleanTexts(values)
	}
	text := func(from map[string]interface{}, key string) string {
		value, _ := from[key].(string)
		return companyDomainText(value)
	}
	var sslInfo []byte
	var sslVersion string
	var sslExpiry, lastSSLScan *time.Time
	if facts.SSL != nil {
		now := time.Now()
		sslInfo, _ = json.Marshal(facts.SSL)
		sslInfo = []byte(strings.ReplaceAll(string(sslInfo), `\u0000`, ""))
		sslVersion, lastSSLScan = "TLS", &now
		if expiry, ok := facts.SSL["expiration"].(time.Time); ok {
			sslExpiry = &expiry
		}
	}
	var statusCode *int
	if facts.StatusCode > 0 {
		statusCode = &facts.StatusCode
	}

	// The network owner comes from a service with a daily limit, so no answer keeps what is known.
	_, err := dbPool.Exec(context.Background(), `
		UPDATE consolidated_attack_surface_assets SET
			resolved_ips = $2,
			ssl_info = $3,
			asn_number = COALESCE(NULLIF($4, ''), asn_number),
			asn_organization = COALESCE(NULLIF($5, ''), asn_organization),
			ssl_expiry_date = $6,
			ssl_issuer = $7,
			ssl_subject = $8,
			ssl_version = $9,
			status_code = $10,
			title = $11,
			web_server = $12,
			a_records = $13,
			aaaa_records = $14,
			cname_records = $15,
			mx_records = $16,
			txt_records = $17,
			ns_records = $18,
			spf_record = $19,
			dmarc_record = $20,
			dkim_record = $21,
			mail_servers = $22,
			name_servers = $23,
			last_ssl_scan = COALESCE($24, last_ssl_scan),
			last_dns_scan = NOW(),
			last_updated = NOW()
		WHERE id = $1`,
		assetID, cleanTexts(facts.ResolvedIPs), sslInfo,
		companyDomainText(facts.ASN), companyDomainText(facts.ASNOrganization),
		sslExpiry, text(facts.SSL, "issuer"), text(facts.SSL, "domain"), sslVersion,
		statusCode, companyDomainText(facts.Title), companyDomainText(facts.WebServer),
		list("a_records"), list("aaaa_records"), list("cname_records"), list("mx_records"),
		list("txt_records"), list("ns_records"),
		text(facts.DNS, "spf_record"), text(facts.DNS, "dmarc_record"), text(facts.DNS, "dkim_record"),
		list("mail_servers"), list("name_servers"), lastSSLScan)
	return err
}

// cleanTexts never returns nil: these columns hold an empty list when nothing was found.
func cleanTexts(values []string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		out = append(out, companyDomainText(v))
	}
	return out
}

var singleRunMu sync.Mutex

// startSingleRun creates a run in a run table, or names the one that is still going for this target.
// Two at once would do the same work twice and wait for each other's rows.
func startSingleRun(table, scopeTargetID string) (scanID string, started bool, err error) {
	singleRunMu.Lock()
	defer singleRunMu.Unlock()

	ctx := context.Background()
	err = dbPool.QueryRow(ctx, fmt.Sprintf(`
		SELECT scan_id::text FROM %s
		WHERE scope_target_id = $1 AND status IN ('pending','running')
		ORDER BY created_at DESC LIMIT 1`, table), scopeTargetID).Scan(&scanID)
	if err == nil {
		return scanID, false, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", false, err
	}
	scanID = uuid.New().String()
	_, err = dbPool.Exec(ctx, fmt.Sprintf(`
		INSERT INTO %s (scan_id, scope_target_id, status) VALUES ($1, $2, 'pending')`, table), scanID, scopeTargetID)
	return scanID, err == nil, err
}
