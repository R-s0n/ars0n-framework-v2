package utils

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const (
	maxCustomEachTargets = 500
	maxCustomEachWorkers = 4
	customItemBatchSize  = 200
	customItemFlushEvery = 2 * time.Second
	maxCustomTryInputs   = 3
)

// CustomToolRecord is one row from custom_tools.
type CustomToolRecord struct {
	ID        string         `json:"id"`
	Slug      string         `json:"slug"`
	Spec      CustomToolSpec `json:"spec"`
	Argv      []CommandPart  `json:"argv,omitempty"`
	Image     string         `json:"image"`
	Version   int            `json:"version"`
	Workflows []string       `json:"workflows"`
	CreatedBy string         `json:"created_by,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	UsedIn    []string       `json:"used_in,omitempty"`
}

// CustomStepToolRef binds a custom tool + per-step settings inside a custom step or built-in step.
type CustomStepToolRef struct {
	ToolID   string                 `json:"tool_id"`
	Settings map[string]interface{} `json:"settings,omitempty"`
}

// CustomStepTemplate is one row from custom_steps (library template).
type CustomStepTemplate struct {
	ID        string              `json:"id"`
	Title     string              `json:"title"`
	Note      string              `json:"note"`
	Tools     []CustomStepToolRef `json:"tools"`
	CreatedBy string              `json:"created_by,omitempty"`
	CreatedAt time.Time           `json:"created_at"`
	UpdatedAt time.Time           `json:"updated_at"`
}

// CustomToolRunRecord is the wire representation of a custom_tool_runs row.
type CustomToolRunRecord struct {
	ScanID        string     `json:"scan_id"`
	ScopeTargetID string     `json:"scope_target_id"`
	ToolID        *string    `json:"tool_id,omitempty"`
	ToolSlug      string     `json:"tool_slug"`
	ToolName      string     `json:"tool_name"`
	ToolVersion   int        `json:"tool_version"`
	StepKey       string     `json:"step_key"`
	Image         string     `json:"image"`
	Command       []string   `json:"command"`
	Gives         string     `json:"gives"`
	Status        string     `json:"status"`
	Error         string     `json:"error,omitempty"`
	Stdout        string     `json:"stdout,omitempty"`
	Stderr        string     `json:"stderr,omitempty"`
	ExecutionTime string     `json:"execution_time,omitempty"`
	ItemCount     int        `json:"item_count"`
	Items         []string   `json:"items,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	FinishedAt    *time.Time `json:"finished_at,omitempty"`
}

// CustomToolTryResult is returned by POST /custom-tools/test (Try it).
type CustomToolTryResult struct {
	InputsUsed  []string `json:"inputs_used"`
	LeftOut     int      `json:"left_out"`
	ExitCode    int      `json:"exit_code"`
	RawStdout   string   `json:"raw_stdout"`
	RawStderr   string   `json:"raw_stderr"`
	ParsedItems []string `json:"parsed_items"`
	LimitNote   string   `json:"limit_note,omitempty"`
	Error       string   `json:"error,omitempty"`
}

// loadCustomToolInputs reads inputs for `takes` from the exact table in BUILD.md section 2,
// deduplicates them, drops values starting with '-', and enforces scope via LoadScanScope.
func loadCustomToolInputs(
	ctx context.Context,
	scopeTargetID, targetType, targetValue, takes string,
) (kept []string, leftOut int, scope *ScanScope, err error) {
	tType := strings.ToLower(strings.TrimSpace(targetType))
	tk := strings.ToLower(strings.TrimSpace(takes))

	var raw []string
	switch tk {
	case "target", "company_name":
		v := strings.TrimSpace(targetValue)
		if tType == "wildcard" {
			v = strings.TrimPrefix(v, "*.")
		}
		if v != "" {
			raw = append(raw, v)
		}

	case "network_ranges":
		rows, qerr := dbPool.Query(ctx, `SELECT cidr_block FROM consolidated_network_ranges WHERE scope_target_id = $1::uuid ORDER BY cidr_block`, scopeTargetID)
		if qerr != nil {
			return nil, 0, nil, qerr
		}
		raw, err = pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return nil, 0, nil, err
		}

	case "root_domains":
		if tType == "wildcard" {
			v := strings.TrimPrefix(strings.TrimSpace(targetValue), "*.")
			if v != "" {
				raw = append(raw, v)
			}
		} else {
			rows, qerr := dbPool.Query(ctx, `SELECT domain FROM consolidated_company_domains WHERE scope_target_id = $1::uuid ORDER BY domain`, scopeTargetID)
			if qerr != nil {
				return nil, 0, nil, qerr
			}
			raw, err = pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return nil, 0, nil, err
			}
		}

	case "subdomains":
		rows, qerr := dbPool.Query(ctx, `SELECT subdomain FROM consolidated_subdomains WHERE scope_target_id = $1::uuid ORDER BY subdomain`, scopeTargetID)
		if qerr != nil {
			return nil, 0, nil, qerr
		}
		raw, err = pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return nil, 0, nil, err
		}

	case "live_web_servers":
		switch tType {
		case "company":
			rows, qerr := dbPool.Query(ctx, `
				SELECT DISTINCT lws.url
				FROM live_web_servers lws
				JOIN ip_port_scans ips ON lws.scan_id = ips.scan_id
				WHERE ips.scope_target_id = $1::uuid AND `+LatestIPPortScanFilter("ips")+`
				  AND lws.url IS NOT NULL AND lws.url <> ''
				ORDER BY lws.url`, scopeTargetID)
			if qerr != nil {
				return nil, 0, nil, qerr
			}
			raw, err = pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return nil, 0, nil, err
			}
		case "wildcard":
			rows, qerr := dbPool.Query(ctx, `
				SELECT url FROM target_urls
				WHERE scope_target_id = $1::uuid AND COALESCE(no_longer_live, false) = false
				ORDER BY url`, scopeTargetID)
			if qerr != nil {
				return nil, 0, nil, qerr
			}
			raw, err = pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return nil, 0, nil, err
			}
		case "url":
			v := strings.TrimSpace(targetValue)
			if v != "" {
				raw = append(raw, v)
			}
		}

	case "endpoints":
		rows, qerr := dbPool.Query(ctx, `
			SELECT url FROM consolidated_url_endpoints
			WHERE scope_target_id = $1::uuid AND deleted_at IS NULL
			ORDER BY url`, scopeTargetID)
		if qerr != nil {
			return nil, 0, nil, qerr
		}
		raw, err = pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return nil, 0, nil, err
		}

	default:
		return nil, 0, nil, fmt.Errorf("unsupported takes kind %q", takes)
	}

	// Deduplicate and reject leading '-' targets (counted as leftOut so they are never passed as flags).
	seen := make(map[string]struct{}, len(raw))
	candidates := make([]string, 0, len(raw))
	dashLeftOut := 0
	for _, r := range raw {
		v := strings.TrimSpace(r)
		if v == "" {
			continue
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		if strings.HasPrefix(v, "-") {
			dashLeftOut++
			continue
		}
		candidates = append(candidates, v)
	}

	scope = LoadScanScope(scopeTargetID)
	// Company names are non-network names (not hosts/IPs/URLs), so only network-addressable inputs go through scope.Keep.
	if tk == "company_name" || (tk == "target" && tType == "company") {
		kept = candidates
		return kept, dashLeftOut, scope, nil
	}

	var scopeLeftOut int
	kept, scopeLeftOut = scope.Keep(candidates)
	return kept, dashLeftOut + scopeLeftOut, scope, nil
}

func saveCustomToolItemBatch(ctx context.Context, scanID, scopeTargetID string, batch []string) {
	if len(batch) == 0 || dbPool == nil {
		return
	}
	saveCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_, err := dbPool.Exec(saveCtx, `
		INSERT INTO custom_tool_items (scan_id, scope_target_id, value)
		SELECT $1::uuid, $2::uuid, v FROM unnest($3::text[]) AS v
		ON CONFLICT (scan_id, md5(value)) DO NOTHING`,
		scanID, scopeTargetID, batch)
	if err != nil {
		log.Printf("[CUSTOM-TOOL] failed saving item batch for scan %s: %v", scanID, err)
	}
}

func persistDirectCustomGifts(ctx context.Context, scopeTargetID, targetType, toolSlug, gives string, items []string) {
	if len(items) == 0 || dbPool == nil {
		return
	}
	tType := strings.ToLower(strings.TrimSpace(targetType))
	switch gives {
	case "live_web_servers":
		// Wildcard only: insert http:// and https:// values with ON CONFLICT DO NOTHING so httpx/Metadata rows are never overwritten.
		if tType != "wildcard" {
			return
		}
		scope := LoadScanScope(scopeTargetID)
		insertedAny := false
		for _, raw := range items {
			u := strings.TrimSpace(raw)
			low := strings.ToLower(u)
			if !strings.HasPrefix(low, "http://") && !strings.HasPrefix(low, "https://") {
				continue
			}
			norm := NormalizeURL(u)
			if norm == "" || !scope.AllowsAddress(norm) {
				continue
			}
			tag, ierr := dbPool.Exec(ctx, `
				INSERT INTO target_urls (url, scope_target_id, newly_discovered, no_longer_live)
				VALUES ($1, $2::uuid, true, false)
				ON CONFLICT (url, scope_target_id) DO NOTHING`,
				norm, scopeTargetID)
			if ierr == nil && tag.RowsAffected() > 0 {
				insertedAny = true
			}
		}
		if insertedAny {
			if snapErr := RecordWebServersSnapshot(ctx, scopeTargetID, "Wildcard", time.Now().UTC()); snapErr != nil {
				log.Printf("[CUSTOM-TOOL] [WARN] Failed to record Wildcard web_servers snapshot: %v", snapErr)
			}
		}

	case "endpoints":
		if tType != "url" {
			return
		}
		defaultScheme, _, base := ScopeTargetBase(scopeTargetID)
		cScope := newConsolidationScope(scopeTargetID, defaultScheme, base)
		sourceTag := "own:" + toolSlug
		now := time.Now().UTC()
		for _, raw := range items {
			id, ok := CanonicalizeEndpoint(raw, "GET", defaultScheme)
			if !ok {
				continue
			}
			if admitted, _ := cScope.admit(id); !admitted {
				continue
			}
			flagsJSON, _ := json.Marshal(id.Flags)
			droppedJSON, _ := json.Marshal(id.DroppedParams)
			srcCountsJSON, _ := json.Marshal(map[string]int{sourceTag: 1})
			_, err := dbPool.Exec(ctx, `
				INSERT INTO consolidated_url_endpoints
				  (id, scope_target_id, endpoint_key, url, normalized_url, domain, path, method,
				   is_direct, status_codes, headers, response_headers, request_count, first_seen,
				   last_seen, sources, scheme, schemes, port, canonical_path, identity_query,
				   client_route, templated_path, template_key, template_group_size, is_template_exemplar,
				   case_group_key, method_confidence, observed_methods, graphql_operation, content_class,
				   source_counts, capture_count, normalization_flags, dropped_params, observed_url, last_consolidated_at)
				VALUES
				  ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, 'GET',
				   false, '[]'::jsonb, '{}'::jsonb, '{}'::jsonb, 1, $8,
				   $8, ARRAY[$9::text], $10, ARRAY[$10::text], $11, $12, $13,
				   $14, $15, $16, 1, true,
				   $17, 'implied', ARRAY['GET'::text], $18, $19,
				   $20::jsonb, 0, $21::jsonb, $22::jsonb, $23, $8)
				ON CONFLICT (scope_target_id, endpoint_key) DO UPDATE SET
				  last_seen = GREATEST(consolidated_url_endpoints.last_seen, EXCLUDED.last_seen),
				  unseen_since = NULL,
				  sources = CASE
				    WHEN consolidated_url_endpoints.sources @> ARRAY[$9::text] THEN consolidated_url_endpoints.sources
				    ELSE array_append(COALESCE(consolidated_url_endpoints.sources, ARRAY[]::text[]), $9::text)
				  END,
				  source_counts = COALESCE(consolidated_url_endpoints.source_counts, '{}'::jsonb) || jsonb_build_object($9::text, 1)`,
				uuid.New().String(), scopeTargetID, id.Key, id.CanonicalURL, id.CanonicalURL,
				id.Host, id.CanonicalPath, now, sourceTag, id.Scheme, id.Port, id.CanonicalPath,
				id.IdentityQuery, id.ClientRoute, id.TemplatedPath, id.TemplateKey, id.CaseGroupKey,
				"", id.ContentClass, string(srcCountsJSON), string(flagsJSON), string(droppedJSON),
				id.ObservedURL,
			)
			if err != nil {
				log.Printf("[CUSTOM-TOOL] failed upserting endpoint %q for target %s: %v", id.CanonicalURL, scopeTargetID, err)
			}
		}
	}
}

// storableText makes tool output fit a Postgres text column, which takes neither NUL bytes nor broken
// UTF-8. Page titles in an old encoding and binary banners are normal output for a scanner.
func storableText(s string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\x00", "")
}

// storableJSON is storableText for every text in decoded JSON. Taking the escape out of the encoded text
// instead would also hit a page that spells it out, and leave broken JSON.
func storableJSON(value any) any {
	switch v := value.(type) {
	case string:
		return storableText(v)
	case []any:
		for i := range v {
			v[i] = storableJSON(v[i])
		}
	case map[string]any:
		clean := make(map[string]any, len(v))
		for key, item := range v {
			clean[storableText(key)] = storableJSON(item)
		}
		return clean
	}
	return value
}

func persistCustomToolRunRow(scanID, status, errMsg, stdoutStr, stderrStr, execTime string) {
	errMsg, stdoutStr, stderrStr = storableText(errMsg), storableText(stdoutStr), storableText(stderrStr)
	saveCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_, uerr := dbPool.Exec(saveCtx, `
		UPDATE custom_tool_runs
		SET status = CASE WHEN status = 'cancelled' THEN 'cancelled' ELSE $2 END,
		    error = CASE WHEN COALESCE($3, '') <> '' THEN $3 ELSE error END,
		    stdout = $4,
		    stderr = $5,
		    execution_time = $6
		WHERE scan_id = $1::uuid`,
		scanID, status, errMsg, stdoutStr, stderrStr, execTime)
	if uerr != nil {
		log.Printf("[CUSTOM-TOOL] failed updating run %s: %v", scanID, uerr)
		// Without this the run would say "running" until the next restart.
		endCtx, endCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer endCancel()
		_, _ = dbPool.Exec(endCtx, `
			UPDATE custom_tool_runs SET status = 'error', error = 'The output of this run could not be saved.'
			WHERE scan_id = $1::uuid AND status <> 'cancelled'`, scanID)
	}
}

// lineRelay hands one container's output on in whole lines. Several containers print into the same
// reader, and a line that arrives in two pieces must not be mixed with another container's line.
type lineRelay struct {
	rest []byte
	next func([]byte)
}

func (l *lineRelay) write(chunk []byte) {
	l.rest = append(l.rest, chunk...)
	// A line over the limit goes on as it is, so that the reader can stop the run.
	if cut := bytes.LastIndexByte(l.rest, '\n'); cut >= 0 {
		l.next(l.rest[:cut+1])
		l.rest = append([]byte(nil), l.rest[cut+1:]...)
	} else if len(l.rest) > maxCustomLineBytes {
		l.next(l.rest)
		l.rest = nil
	}
}

func (l *lineRelay) end() {
	if len(l.rest) > 0 {
		l.next(append(l.rest, '\n'))
		l.rest = nil
	}
}

// ExecuteCustomToolRun executes a custom tool in the background for a queued/running custom_tool_runs row.
func ExecuteCustomToolRun(
	scanID string,
	scopeTargetID string,
	targetType string,
	targetValue string,
	tool CustomToolRecord,
	stepKey string,
	settingValues map[string]interface{},
) {
	started := time.Now()
	runCtx, finishRun := BeginScanRun("custom_tool", scanID)
	defer finishRun()

	finishRow := func(status, errMsg, stdoutStr, stderrStr string) {
		execTime := time.Since(started).Round(time.Millisecond).String()
		persistCustomToolRunRow(scanID, status, errMsg, stdoutStr, stderrStr, execTime)
	}

	targetHTTP, httpErr := LoadTargetHTTP(scopeTargetID)
	if httpErr != nil {
		finishRow("error", httpErr.Error(), "", "")
		return
	}

	kept, leftOut, scope, loadErr := loadCustomToolInputs(runCtx, scopeTargetID, targetType, targetValue, tool.Spec.Takes)
	if loadErr != nil {
		finishRow("error", loadErr.Error(), "", "")
		return
	}
	if leftOut > 0 {
		NoteLeftOut("custom_tool", scanID, leftOut)
	}
	if len(kept) == 0 {
		msg := scope.NothingInScope()
		if leftOut == 0 {
			msg = "Nothing to scan yet for " + tool.Spec.Takes + "."
		}
		finishRow("error", msg, "", "")
		return
	}

	headerLine := targetHTTP.headerLine()
	baseRate := 0
	if targetHTTP.MaxRPS > 0 {
		baseRate = int(math.Floor(targetHTTP.MaxRPS))
		if baseRate < 1 {
			baseRate = 1
		}
	}

	// Store redacted command (keeping {header} literal) on the run row before starting.
	redactedArgs, rerr := RenderCommandArgs(tool.Argv, tool.Spec.Settings, settingValues, CommandRenderVars{
		TargetsFile:  "/ars0n/targets.txt",
		SingleTarget: kept[0],
		HeaderLine:   headerLine,
		RateRPS:      baseRate,
		RedactHeader: true,
	})
	if rerr != nil {
		finishRow("error", rerr.Error(), "", "")
		return
	}
	cmdJSON, _ := json.Marshal(redactedArgs)
	_, _ = dbPool.Exec(context.Background(), `UPDATE custom_tool_runs SET status = 'running', command = $2::jsonb WHERE scan_id = $1::uuid AND status <> 'cancelled'`, scanID, string(cmdJSON))

	// Batch persistence state protected by a mutex so feed:each workers can stream safely.
	var mu sync.Mutex
	pendingBatch := make([]string, 0, customItemBatchSize)
	allItems := make([]string, 0, 128)
	lastFlush := time.Now()

	// takeBatchLocked empties the batch. The caller saves it after releasing the lock: the reader keeps
	// half-read lines, so nothing may let another container write into it while it is still reading.
	takeBatchLocked := func() []string {
		toSave := make([]string, len(pendingBatch))
		copy(toSave, pendingBatch)
		pendingBatch = pendingBatch[:0]
		lastFlush = time.Now()
		return toSave
	}

	toolCtx, cancelTool := context.WithCancel(runCtx)
	defer cancelTool()

	reader, err := NewCustomOutputReader(
		tool.Spec.Read,
		func(val string) {
			pendingBatch = append(pendingBatch, val)
			allItems = append(allItems, val)
		},
		func(reason string) {
			cancelTool()
		},
	)
	if err != nil {
		finishRow("error", err.Error(), "", "")
		return
	}

	writeOut := func(chunk []byte) {
		mu.Lock()
		reader.WriteStdout(chunk)
		var toSave []string
		if len(pendingBatch) >= customItemBatchSize || time.Since(lastFlush) >= customItemFlushEvery {
			toSave = takeBatchLocked()
		}
		mu.Unlock()
		saveCustomToolItemBatch(context.Background(), scanID, scopeTargetID, toSave)
	}
	writeErr := func(chunk []byte) {
		mu.Lock()
		reader.WriteStderr(chunk)
		mu.Unlock()
	}

	seconds := tool.Spec.Minutes * 60
	if seconds < 60 {
		seconds = 60
	}

	var runExitCode int
	var runErr error

	if tool.Spec.Feed == "each" {
		targets := kept
		limitMsg := ""
		if len(targets) > maxCustomEachTargets {
			targets = targets[:maxCustomEachTargets]
			limitMsg = fmt.Sprintf("Stopped at %d targets (the per-run limit for one-by-one tools).", maxCustomEachTargets)
		}
		workers := maxCustomEachWorkers
		perWorkerRate := baseRate
		if baseRate > 0 {
			if baseRate < workers {
				workers = baseRate
			}
			perWorkerRate = int(math.Floor(float64(baseRate) / float64(workers)))
			if perWorkerRate < 1 {
				perWorkerRate = 1
			}
		}
		_, _ = dbPool.Exec(context.Background(), `UPDATE custom_tool_runs SET progress_total = $2, progress_done = 0, progress_label = 'targets' WHERE scan_id = $1::uuid`, scanID, len(targets))

		jobs := make(chan string, len(targets))
		for _, t := range targets {
			jobs <- t
		}
		close(jobs)

		var wg sync.WaitGroup
		var doneCount int
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for tgt := range jobs {
					if ScanStopped(toolCtx, "custom_tool", scanID) {
						return
					}
					args, aerr := RenderCommandArgs(tool.Argv, tool.Spec.Settings, settingValues, CommandRenderVars{
						SingleTarget: tgt,
						HeaderLine:   headerLine,
						RateRPS:      perWorkerRate,
					})
					if aerr != nil {
						mu.Lock()
						if runErr == nil {
							runErr = aerr
						}
						mu.Unlock()
						continue
					}
					stdout, stderr := lineRelay{next: writeOut}, lineRelay{next: writeErr}
					code, berr := brokerCustomRunFunc(
						toolCtx,
						BrokerCustomRunReq{
							ScanID:  scanID,
							Image:   tool.Image,
							Program: tool.Spec.Program,
							Args:    args,
							Seconds: seconds,
						},
						stdout.write,
						stderr.write,
					)
					stdout.end()
					stderr.end()
					mu.Lock()
					doneCount++
					dc := doneCount
					if berr != nil && runErr == nil {
						runErr = berr
					}
					if code != 0 && runExitCode == 0 {
						runExitCode = code
					}
					mu.Unlock()
					_, _ = dbPool.Exec(context.Background(), `UPDATE custom_tool_runs SET progress_done = $2, progress_item = $3 WHERE scan_id = $1::uuid`, scanID, dc, tgt)
				}
			}()
		}
		wg.Wait()
		if limitMsg != "" && reader.LimitReason == "" {
			reader.LimitReason = limitMsg
		}
	} else {
		args, aerr := RenderCommandArgs(tool.Argv, tool.Spec.Settings, settingValues, CommandRenderVars{
			TargetsFile: "/ars0n/targets.txt",
			HeaderLine:  headerLine,
			RateRPS:     baseRate,
		})
		if aerr != nil {
			finishRow("error", aerr.Error(), "", "")
			return
		}
		filePayload := strings.Join(kept, "\n") + "\n"
		runExitCode, runErr = brokerCustomRunFunc(
			toolCtx,
			BrokerCustomRunReq{
				ScanID:  scanID,
				Image:   tool.Image,
				Program: tool.Spec.Program,
				Args:    args,
				FileB64: base64.StdEncoding.EncodeToString([]byte(filePayload)),
				Seconds: seconds,
			},
			writeOut,
			writeErr,
		)
		mu.Lock()
		reader.Flush()
		mu.Unlock()
	}

	mu.Lock()
	lastBatch := takeBatchLocked()
	itemsCopy := make([]string, len(allItems))
	copy(itemsCopy, allItems)
	stdoutStr := reader.StdoutBuf.String()
	stderrStr := reader.StderrBuf.String()
	limitReason := reader.LimitReason
	limitHit := reader.LimitHit
	mu.Unlock()
	saveCustomToolItemBatch(context.Background(), scanID, scopeTargetID, lastBatch)

	// Persist direct gifts (Wildcard target_urls / URL consolidated_url_endpoints) even on partial/limit/cancel.
	if len(itemsCopy) > 0 {
		persistDirectCustomGifts(context.Background(), scopeTargetID, targetType, tool.Slug, tool.Spec.Gives, itemsCopy)
	}

	// Determine final status per Section 4 rules.
	if ScanRunCancelled(runCtx) && !limitHit {
		finishRow("cancelled", limitReason, stdoutStr, stderrStr)
		return
	}
	if limitHit {
		status := "partial"
		if len(itemsCopy) == 0 {
			status = "error"
		}
		finishRow(status, limitReason, stdoutStr, stderrStr)
		return
	}
	if runErr != nil {
		if len(itemsCopy) > 0 {
			finishRow("partial", toolErrorText(runErr, stderrStr), stdoutStr, stderrStr)
		} else {
			finishRow("error", toolErrorText(runErr, stderrStr), stdoutStr, stderrStr)
		}
		return
	}
	if runExitCode == 0 {
		finishRow("success", limitReason, stdoutStr, stderrStr)
		return
	}
	// Many CLI tools exit 1 when they find nothing and print no error.
	if runExitCode == 1 && len(itemsCopy) == 0 && strings.TrimSpace(stderrStr) == "" {
		finishRow("success", limitReason, stdoutStr, stderrStr)
		return
	}
	if len(itemsCopy) > 0 {
		msg := strings.TrimSpace(stderrStr)
		if msg == "" {
			msg = fmt.Sprintf("Tool exited with code %d after printing %d results.", runExitCode, len(itemsCopy))
		}
		finishRow("partial", msg, stdoutStr, stderrStr)
		return
	}
	finishRow("error", toolErrorText(fmt.Errorf("exit status %d", runExitCode), stderrStr), stdoutStr, stderrStr)
}

// RunCustomToolTry executes "Try it" on up to 3 values from scopeTargetID through the exact same
// scope, HTTP settings, command rendering, broker run, and output reader pipeline, without writing
// anything to custom_tool_runs, custom_tool_items, target_urls, or consolidated lists.
func RunCustomToolTry(
	ctx context.Context,
	spec CustomToolSpec,
	argv []CommandPart,
	pinnedImage string,
	scopeTargetID string,
	settingOverrides map[string]interface{},
) (*CustomToolTryResult, int, error) {
	var targetType, targetValue string
	err := dbPool.QueryRow(ctx, `SELECT type, scope_target FROM scope_targets WHERE id = $1::uuid`, scopeTargetID).Scan(&targetType, &targetValue)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, 404, errors.New("scope target not found")
	}
	if err != nil {
		return nil, 500, errors.New("failed loading scope target")
	}
	wfs, err := CustomToolWorkflows(spec.Takes, spec.Gives)
	if err != nil {
		return nil, 400, err
	}
	fits := false
	for _, w := range wfs {
		if strings.EqualFold(w, targetType) {
			fits = true
			break
		}
	}
	if !fits {
		return nil, 400, fmt.Errorf("this tool works on %s targets, not %s", strings.Join(wfs, "/"), strings.ToLower(targetType))
	}

	values, err := ValidateCustomToolSettingValues(spec, settingOverrides)
	if err != nil {
		return nil, 400, err
	}

	targetHTTP, err := LoadTargetHTTP(scopeTargetID)
	if err != nil {
		return nil, 400, err
	}

	kept, leftOut, scope, err := loadCustomToolInputs(ctx, scopeTargetID, targetType, targetValue, spec.Takes)
	if err != nil {
		return nil, 500, err
	}
	if len(kept) == 0 {
		msg := scope.NothingInScope()
		if leftOut == 0 {
			msg = "This target has no " + strings.ReplaceAll(spec.Takes, "_", " ") + " to try yet."
		}
		return &CustomToolTryResult{
			InputsUsed:  []string{},
			LeftOut:     leftOut,
			ParsedItems: []string{},
			Error:       msg,
		}, 200, nil
	}
	if len(kept) > maxCustomTryInputs {
		kept = kept[:maxCustomTryInputs]
	}

	headerLine := targetHTTP.headerLine()
	baseRate := 0
	if targetHTTP.MaxRPS > 0 {
		baseRate = int(math.Floor(targetHTTP.MaxRPS))
		if baseRate < 1 {
			baseRate = 1
		}
	}

	tryCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	parsed := make([]string, 0, 32)
	reader, err := NewCustomOutputReader(
		spec.Read,
		func(val string) { parsed = append(parsed, val) },
		func(string) { cancel() },
	)
	if err != nil {
		return nil, 400, err
	}

	tryScanID := uuid.New().String()
	var exitCode int
	var runErr error

	if spec.Feed == "each" {
		for _, tgt := range kept {
			if tryCtx.Err() != nil {
				break
			}
			args, aerr := RenderCommandArgs(argv, spec.Settings, values, CommandRenderVars{
				SingleTarget: tgt,
				HeaderLine:   headerLine,
				RateRPS:      baseRate,
			})
			if aerr != nil {
				return nil, 400, aerr
			}
			code, berr := brokerCustomRunFunc(tryCtx, BrokerCustomRunReq{
				ScanID:  tryScanID,
				Image:   pinnedImage,
				Program: spec.Program,
				Args:    args,
				Seconds: 90,
			}, reader.WriteStdout, reader.WriteStderr)
			reader.Flush()
			if berr != nil && runErr == nil {
				runErr = berr
			}
			if code != 0 && exitCode == 0 {
				exitCode = code
			}
		}
	} else {
		args, aerr := RenderCommandArgs(argv, spec.Settings, values, CommandRenderVars{
			TargetsFile: "/ars0n/targets.txt",
			HeaderLine:  headerLine,
			RateRPS:     baseRate,
		})
		if aerr != nil {
			return nil, 400, aerr
		}
		filePayload := strings.Join(kept, "\n") + "\n"
		exitCode, runErr = brokerCustomRunFunc(tryCtx, BrokerCustomRunReq{
			ScanID:  tryScanID,
			Image:   pinnedImage,
			Program: spec.Program,
			Args:    args,
			FileB64: base64.StdEncoding.EncodeToString([]byte(filePayload)),
			Seconds: 90,
		}, reader.WriteStdout, reader.WriteStderr)
		reader.Flush()
	}

	errText := ""
	if runErr != nil {
		errText = toolErrorText(runErr, reader.StderrBuf.String())
	} else if exitCode != 0 && !(exitCode == 1 && len(parsed) == 0 && strings.TrimSpace(reader.StderrBuf.String()) == "") {
		errText = strings.TrimSpace(reader.StderrBuf.String())
		if errText == "" {
			errText = fmt.Sprintf("Tool exited with code %d.", exitCode)
		}
	}

	return &CustomToolTryResult{
		InputsUsed:  kept,
		LeftOut:     leftOut,
		ExitCode:    exitCode,
		RawStdout:   reader.StdoutBuf.String(),
		RawStderr:   reader.StderrBuf.String(),
		ParsedItems: parsed,
		LimitNote:   reader.LimitReason,
		Error:       errText,
	}, 200, nil
}
