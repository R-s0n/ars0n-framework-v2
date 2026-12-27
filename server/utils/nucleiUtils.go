package utils

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type NucleiFinding struct {
	TemplateID    string     `json:"template-id"`
	Info          NucleiInfo `json:"info"`
	Type          string     `json:"type"`
	Host          string     `json:"host"`
	Matched       string     `json:"matched"`
	MatchedAt     string     `json:"matched-at"`
	IP            string     `json:"ip"`
	Port          string     `json:"port"`
	URL           string     `json:"url"`
	Timestamp     string     `json:"timestamp"`
	MatcherName   string     `json:"matcher-name,omitempty"`
	MatcherStatus bool       `json:"matcher-status,omitempty"`
	Extracted     []string   `json:"extracted-results,omitempty"`
	CurlCommand   string     `json:"curl-command,omitempty"`
	Request       string     `json:"request,omitempty"`
	Response      string     `json:"response,omitempty"`
}

type NucleiInfo struct {
	Name        string   `json:"name"`
	Author      []string `json:"author,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	Reference   []string `json:"reference,omitempty"`
	Severity    string   `json:"severity"`
	Description string   `json:"description,omitempty"`
}

// convertAttackSurfaceAssetsToTargets turns the selected assets into what Nuclei scans. Selected assets
// that cannot be scanned are named in the scan's error text, which a finished scan keeps.
func convertAttackSurfaceAssetsToTargets(scanID string, assetIDs []string, scopeTargetID string, dbPool *pgxpool.Pool) ([]string, error) {
	var targets []string
	gone, withoutAddress := 0, 0
	// add takes the first value that is not empty: a cloud asset without a URL has an empty one.
	add := func(values ...*string) {
		for _, value := range values {
			if value != nil && strings.TrimSpace(*value) != "" {
				targets = append(targets, strings.TrimSpace(*value))
				return
			}
		}
		withoutAddress++
	}

	log.Printf("[DEBUG] Converting %d asset IDs to Nuclei targets", len(assetIDs))

	for _, assetID := range assetIDs {
		var assetType, assetIdentifier string
		var asnNumber, cidrBlock, ipAddress, url, fqdn, domain *string

		if _, err := uuid.Parse(assetID); err != nil {
			log.Printf("[WARN] Selected asset %q is not an asset id", assetID)
			gone++
			continue
		}
		err := dbPool.QueryRow(context.Background(), `
			SELECT asset_type, asset_identifier, asn_number, cidr_block, ip_address, url, fqdn, domain
			FROM consolidated_attack_surface_assets 
			WHERE id = $1 AND scope_target_id = $2
		`, assetID, scopeTargetID).Scan(&assetType, &assetIdentifier, &asnNumber, &cidrBlock, &ipAddress, &url, &fqdn, &domain)

		if errors.Is(err, pgx.ErrNoRows) {
			log.Printf("[WARN] Selected asset %s no longer exists", assetID)
			gone++
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("could not read asset %s: %w", assetID, err)
		}

		log.Printf("[DEBUG] Processing asset %s: type=%s, identifier=%s", assetID, assetType, assetIdentifier)

		switch assetType {
		case "asn":
			if asnNumber != nil && *asnNumber != "" {
				target := "AS" + *asnNumber
				asnNumber = &target
			}
			add(asnNumber)
		case "network_range":
			add(cidrBlock)
		case "ip_address":
			add(ipAddress)
		case "live_web_server":
			add(url)
		case "fqdn":
			add(fqdn)
		case "cloud_asset":
			add(url, fqdn, domain)
		}
	}

	var skipped []string
	if gone > 0 {
		skipped = append(skipped, fmt.Sprintf("%d of %d selected assets no longer exist and were not scanned. Select the targets again in the Nuclei settings.", gone, len(assetIDs)))
	}
	if withoutAddress > 0 {
		skipped = append(skipped, fmt.Sprintf("%d of %d selected assets have no address to scan.", withoutAddress, len(assetIDs)))
	}
	if len(skipped) > 0 {
		note := strings.Join(skipped, " ")
		if len(targets) == 0 {
			return nil, errors.New(note)
		}
		if _, err := dbPool.Exec(context.Background(), `UPDATE nuclei_scans SET error = $1 WHERE scan_id = $2`, note, scanID); err != nil {
			log.Printf("[WARN] Could not record the skipped assets on Nuclei scan %s: %v", scanID, err)
		}
	}

	log.Printf("[DEBUG] Converted %d asset IDs to %d Nuclei targets", len(assetIDs), len(targets))
	return targets, nil
}

type logWriter struct {
	prefix string
}

func (lw *logWriter) Write(p []byte) (n int, err error) {
	output := string(p)
	lines := strings.Split(strings.TrimRight(output, "\n\r"), "\n")
	for _, line := range lines {
		if line != "" {
			log.Printf("%s %s", lw.prefix, line)
		}
	}
	return len(p), nil
}

type capturingLogWriter struct {
	prefix string
	buf    bytes.Buffer
}

func (cw *capturingLogWriter) Write(p []byte) (n int, err error) {
	cw.buf.Write(p)
	output := string(p)
	lines := strings.Split(strings.TrimRight(output, "\n\r"), "\n")
	for _, line := range lines {
		if line != "" {
			log.Printf("%s %s", cw.prefix, line)
		}
	}
	return len(p), nil
}

func getFloatConfig(config map[string]interface{}, key string, defaultVal float64) float64 {
	if v, ok := config[key]; ok {
		switch val := v.(type) {
		case float64:
			return val
		case int:
			return float64(val)
		}
	}
	return defaultVal
}

func getStringConfig(config map[string]interface{}, key string, defaultVal string) string {
	if v, ok := config[key]; ok {
		if val, ok := v.(string); ok {
			return val
		}
	}
	return defaultVal
}

func getBoolConfig(config map[string]interface{}, key string, defaultVal bool) bool {
	if v, ok := config[key]; ok {
		if val, ok := v.(bool); ok {
			return val
		}
	}
	return defaultVal
}

func getStringSliceConfig(config map[string]interface{}, key string) []string {
	if v, ok := config[key]; ok {
		if arr, ok := v.([]interface{}); ok {
			var result []string
			for _, item := range arr {
				if s, ok := item.(string); ok && s != "" {
					result = append(result, s)
				}
			}
			return result
		}
	}
	return nil
}

// nucleiWildcardBaseArity is the arity of every flag executeNucleiScan builds for itself, so the
// Wildcard settings overlay can walk the vector and never mistake a value for a flag.
//
// Keep it in step with the args below. A flag missing from here is not a crash; it means the token
// after it is inspected as though it were a flag, which only matters if a header value or a template
// id happens to spell one.
var nucleiWildcardBaseArity = map[string]int{
	"-list": 1, "-jsonl": 0, "-nh": 0, "-o": 1,
	"-c": 1, "-rl": 1, "-timeout": 1, "-retries": 1, "-bs": 1, "-mhe": 1,
	"-fr": 0, "-fhr": 0, "-mr": 1, "-H": 1, "-proxy": 1,
	"-ni": 0, "-iserver": 1, "-itoken": 1,
	"-headless": 0, "-hbs": 1, "-headc": 1,
	"-ss": 1, "-spm": 0, "-pt": 1, "-tc": 1, "-a": 1,
	"-sr": 0, "-ldp": 0,
	"-id": 1, "-tags": 1, "-eid": 1, "-etags": 1, "-severity": 1, "-t": 1,
}

// applyNucleiWildcardSettings overlays the per-target Wildcard settings onto the argument vector
// this function has already built from nuclei_configs.advanced_config.
//
// PRECEDENCE, DECIDED AND STATED: THE WILDCARD SETTING WINS. Every engine option in the Wildcard
// vocabulary declares a shadowed_by against an advanced_config key, and this runner emits -c, -rl,
// -timeout, -retries, -bs and -mhe on EVERY scan whether or not anything is stored, falling back to
// hardcoded defaults on a key miss. So if advanced_config won, a Wildcard rate limit could never
// take effect under any circumstances: it would save successfully, appear in would_add_args, and be
// displaced on every single run. There is no version of "the other store wins" that leaves this
// screen honest, which is why the more specific per-target value takes it, in place, so the stored
// command shows one value for one flag.
//
// THE OTHER HALF OF THAT DECISION IS THAT THE UI MUST SAY SO. The Configure modal's Advanced
// Settings accordion still writes advanced_config, and an operator who tunes a rate limit there and
// sees a different one on the scan deserves to know which store they are looking at.
func applyNucleiWildcardSettings(args []string, scopeTargetID string) ([]string, []string) {
	tool, settings := wildcardRunnerSettings(scopeTargetID, "nuclei")
	return composeNucleiWildcardArgs(tool, settings, args)
}

// composeNucleiWildcardArgs is the pure half of the above, so the overlay can be proven without a
// database. Everything that decides what the command line looks like lives here.
func composeNucleiWildcardArgs(tool WildcardTool, settings map[string]any, args []string) ([]string, []string) {
	if len(settings) == 0 {
		return args, nil
	}

	overlay := wildcardOverlay{
		tool:      tool,
		settings:  settings,
		baseArity: nucleiWildcardBaseArity,
	}
	out, notes := overlay.apply(args)

	// MEASURED, and it is a defect rather than a preference: `nuclei -headless` without -sc starts
	// downloading chrome-linux.zip, about 150MB, from storage.googleapis.com AT SCAN TIME, even though
	// /usr/bin/google-chrome is already installed in this container; the same run with -sc completed
	// RC=0 with no download. On an egress-filtered host that download is also how a headless scan
	// comes to produce nothing. This only fires when the WILDCARD settings are what turned headless
	// on, so a scan configured entirely through the existing Configure modal behaves exactly as it
	// did before, and an operator who deliberately sets systemChrome to false is obeyed.
	if truthySetting(settings["headless"]) {
		if explicit, set := settings["systemChrome"].(bool); !set || explicit {
			if wildcardFlagIndex(out, nucleiWildcardBaseArity, "-sc") < 0 {
				out = append(out, "-sc")
				notes = append(notes, "Browser templates use the Chrome that is already installed. Turn off the system Chrome setting to download another one.")
			}
		}
	}

	return out, notes
}

// nucleiUnsignedJSTemplateNote returns a note when an uploaded template is one nuclei v3.11 will not
// run: a javascript-protocol template (a top-level `javascript:` key) without the `# digest:`
// signature line `nuclei -sign` appends. That refusal is the secure default and stays on. What it
// must not be is silent. Measured on v3.11.1: mixed with an http template, the unsigned javascript
// template is dropped with no output unless -v is set and the scan exits 0. On its own, nuclei exits
// 1 with "no templates provided". Returns "" for every other template.
func nucleiUnsignedJSTemplateNote(content, name string) string {
	javascript, signed := false, false
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.HasPrefix(line, "javascript:") {
			javascript = true
		}
		if strings.HasPrefix(line, "# digest:") {
			signed = true
		}
	}
	if !javascript || signed {
		return ""
	}
	return "skipped: unsigned - nuclei v3.11 refuses unsigned javascript templates (" + name +
		"); sign it with nuclei -sign and a key trusted in the nuclei container"
}

func executeNucleiScan(parentCtx context.Context, scanID string, targets []string, templates []string, severities []string,
	templateIDs []string, excludeIDs []string, excludeTags []string,
	uploadedTemplates []map[string]interface{}, advancedConfig map[string]interface{},
	outputFile string, capturedStdout *bytes.Buffer, scopeTargetID string) (string, error) {

	ctx, finishRun := BeginScanRun("nuclei", scanID)
	defer finishRun()
	if parentCtx != nil && parentCtx.Err() != nil {
		return "", ErrCancelledByOperator
	}
	if ScanStopped(ctx, "nuclei", scanID) {
		return "", ErrCancelledByOperator
	}

	scope := LoadScanScope(scopeTargetID)
	targets, leftOut := scope.Keep(targets)
	if len(targets) == 0 {
		return "", nothingInScope{scope}
	}
	defer NoteLeftOut("nuclei", scanID, leftOut)

	log.Printf("[DEBUG] Starting Nuclei scan with %d targets", len(targets))
	log.Printf("[DEBUG] Targets: %v", targets)
	log.Printf("[DEBUG] Templates: %v", templates)
	log.Printf("[DEBUG] TemplateIDs: %v", templateIDs)
	log.Printf("[DEBUG] Severities: %v", severities)
	log.Printf("[DEBUG] ExcludeIDs: %v", excludeIDs)
	log.Printf("[DEBUG] ExcludeTags: %v", excludeTags)

	// The command as it was finally composed, returned to the caller so it can be written onto the
	// scan row. "What did this actually run" is the question the whole diagnostic layer exists to
	// answer, and until now nuclei answered it only into a log line that has already rotated by the
	// time anyone asks. It is set as soon as there is a command, so an error path still reports the
	// vector that failed.
	var nucleiCommand string
	// Uploaded templates nuclei will refuse (see nucleiUnsignedJSTemplateNote). They are still copied
	// in; the notes go onto the recorded command and any error so the skip is never silent.
	var templateNotes []string

	tempFile, err := os.CreateTemp("", "nuclei_targets_*.txt")
	if err != nil {
		return nucleiCommand, fmt.Errorf("failed to create temp targets file: %v", err)
	}
	defer os.Remove(tempFile.Name())
	defer tempFile.Close()

	targetsContent := strings.Join(targets, "\n")
	if _, err := tempFile.WriteString(targetsContent); err != nil {
		return nucleiCommand, fmt.Errorf("failed to write targets to temp file: %v", err)
	}
	tempFile.Close()

	log.Printf("[DEBUG] Created temp targets file: %s with %d targets", tempFile.Name(), len(targets))

	// Per-scan container paths so two concurrent nuclei scans in the shared singleton container cannot
	// clobber each other's input/output or delete each other's files mid-run. The fixed /targets.txt
	// and /output.jsonl did exactly that, silently, and still returned success. Mirrors the per-scan
	// path fix already applied to ffuf. The token is the unique temp-file base name.
	scanToken := strings.TrimSuffix(filepath.Base(tempFile.Name()), filepath.Ext(tempFile.Name()))
	containerTargets := "/tmp/" + scanToken + ".txt"
	containerOutput := "/tmp/" + scanToken + ".jsonl"
	containerCustomDir := "/tmp/custom_templates_" + scanToken

	copyCtx, copyCancel := scanHousekeepingCtx(ctx)
	copyCmd := exec.CommandContext(
		copyCtx,
		"docker", "cp",
		tempFile.Name(),
		"ars0n-framework-v2-nuclei-1:"+containerTargets,
	)
	copyErr := copyCmd.Run()
	copyCancel()
	if copyErr != nil {
		return nucleiCommand, fmt.Errorf("failed to copy targets file to container: %v", copyErr)
	}

	var args []string
	args = append(args, "-list", containerTargets, "-jsonl", "-nh", "-o", containerOutput)

	rateLimit := int(getFloatConfig(advancedConfig, "rate_limit", 150))
	bulkSize := int(getFloatConfig(advancedConfig, "bulk_size", 25))
	concurrency := int(getFloatConfig(advancedConfig, "concurrency", 25))
	timeout := int(getFloatConfig(advancedConfig, "timeout", 10))
	retries := int(getFloatConfig(advancedConfig, "retries", 1))
	maxHostError := int(getFloatConfig(advancedConfig, "max_host_error", 30))

	args = append(args, "-c", fmt.Sprintf("%d", concurrency))
	args = append(args, "-rl", fmt.Sprintf("%d", rateLimit))
	args = append(args, "-timeout", fmt.Sprintf("%d", timeout))
	args = append(args, "-retries", fmt.Sprintf("%d", retries))
	args = append(args, "-bs", fmt.Sprintf("%d", bulkSize))
	args = append(args, "-mhe", fmt.Sprintf("%d", maxHostError))

	// follow_redirects and follow_host_redirects are not read: nucleiScopeArgs always follows redirects on
	// the same host, and never to another one, which Nuclei cannot check against the scope.

	maxRedirects := int(getFloatConfig(advancedConfig, "max_redirects", 10))
	if maxRedirects != 10 {
		args = append(args, "-mr", fmt.Sprintf("%d", maxRedirects))
	}

	customHeaders := getStringSliceConfig(advancedConfig, "custom_headers")
	for _, header := range customHeaders {
		if header != "" {
			args = append(args, "-H", header)
		}
	}

	proxy := getStringConfig(advancedConfig, "proxy", "")
	if proxy != "" {
		args = append(args, "-proxy", proxy)
	}

	if getBoolConfig(advancedConfig, "no_interactsh", false) {
		args = append(args, "-ni")
	}
	interactshServer := getStringConfig(advancedConfig, "interactsh_server", "")
	if interactshServer != "" {
		args = append(args, "-iserver", interactshServer)
	}
	interactshToken := getStringConfig(advancedConfig, "interactsh_token", "")
	if interactshToken != "" {
		args = append(args, "-itoken", interactshToken)
	}

	if getBoolConfig(advancedConfig, "headless", false) {
		args = append(args, "-headless")
		hbs := int(getFloatConfig(advancedConfig, "headless_bulk_size", 10))
		hc := int(getFloatConfig(advancedConfig, "headless_concurrency", 10))
		args = append(args, "-hbs", fmt.Sprintf("%d", hbs))
		args = append(args, "-headc", fmt.Sprintf("%d", hc))
	}

	scanStrategy := getStringConfig(advancedConfig, "scan_strategy", "auto")
	if scanStrategy != "auto" && scanStrategy != "" {
		args = append(args, "-ss", scanStrategy)
	}

	if getBoolConfig(advancedConfig, "stop_at_first_match", false) {
		args = append(args, "-spm")
	}

	protocolTypes := getStringSliceConfig(advancedConfig, "protocol_types")
	for _, pt := range protocolTypes {
		args = append(args, "-pt", pt)
	}

	templateCondition := getStringConfig(advancedConfig, "template_condition", "")
	if templateCondition != "" {
		args = append(args, "-tc", templateCondition)
	}

	authorFilter := getStringSliceConfig(advancedConfig, "author_filter")
	for _, author := range authorFilter {
		args = append(args, "-a", author)
	}

	if getBoolConfig(advancedConfig, "system_resolvers", false) {
		args = append(args, "-sr")
	}

	if getBoolConfig(advancedConfig, "leave_default_ports", false) {
		args = append(args, "-ldp")
	}

	if len(templateIDs) > 0 {
		for _, tid := range templateIDs {
			if tid != "" {
				args = append(args, "-id", tid)
			}
		}
	}

	if len(templates) > 0 {
		for _, template := range templates {
			switch template {
			case "cves":
				args = append(args, "-tags", "cve")
			case "vulnerabilities":
				args = append(args, "-tags", "vuln")
			case "exposures":
				args = append(args, "-tags", "exposure")
			case "technologies":
				args = append(args, "-tags", "tech")
			case "misconfiguration":
				args = append(args, "-tags", "misconfig")
			case "takeovers":
				args = append(args, "-tags", "takeover")
			case "network":
				args = append(args, "-tags", "network")
			case "dns":
				args = append(args, "-tags", "dns")
			case "headless":
				args = append(args, "-tags", "headless")
			}
		}
	}

	for _, eid := range excludeIDs {
		if eid != "" {
			args = append(args, "-eid", eid)
		}
	}

	for _, etag := range excludeTags {
		if etag != "" {
			args = append(args, "-etags", etag)
		}
	}

	if len(severities) > 0 {
		severityArgs := []string{}
		for _, severity := range severities {
			severityArgs = append(severityArgs, "-severity", severity)
		}
		args = append(args, severityArgs...)
	}

	if len(uploadedTemplates) > 0 {
		mkCtx, mkCancel := scanHousekeepingCtx(ctx)
		mkdirCmd := exec.CommandContext(mkCtx, "docker", "exec", "ars0n-framework-v2-nuclei-1", "mkdir", "-p", containerCustomDir)
		mkErr := mkdirCmd.Run()
		mkCancel()
		if mkErr != nil {
			return nucleiCommand, fmt.Errorf("failed to create custom templates directory: %v", mkErr)
		}

		for i, template := range uploadedTemplates {
			if content, ok := template["content"].(string); ok {
				name, _ := template["name"].(string)
				if name == "" {
					name = fmt.Sprintf("custom_%d.yaml", i)
				}
				if note := nucleiUnsignedJSTemplateNote(content, name); note != "" {
					log.Printf("[WARN] %s", note)
					templateNotes = append(templateNotes, note)
				}

				tempTemplateFile, err := os.CreateTemp("", fmt.Sprintf("nuclei_template_%d_*.yaml", i))
				if err != nil {
					log.Printf("[WARN] Failed to create temp template file %d: %v", i, err)
					continue
				}

				if _, err := tempTemplateFile.WriteString(content); err != nil {
					log.Printf("[WARN] Failed to write template content %d: %v", i, err)
					tempTemplateFile.Close()
					os.Remove(tempTemplateFile.Name())
					continue
				}
				tempTemplateFile.Close()

				templatePath := fmt.Sprintf("%s/custom_%d.yaml", containerCustomDir, i)
				cpTplCtx, cpTplCancel := scanHousekeepingCtx(ctx)
				copyTemplateCmd := exec.CommandContext(cpTplCtx, "docker", "cp", tempTemplateFile.Name(), "ars0n-framework-v2-nuclei-1:"+templatePath)
				if err := copyTemplateCmd.Run(); err != nil {
					log.Printf("[WARN] Failed to copy custom template %d to container: %v", i, err)
				}
				cpTplCancel()

				os.Remove(tempTemplateFile.Name())
			}
		}

		args = append(args, "-t", containerCustomDir)
	}

	if ScanStopped(ctx, "nuclei", scanID) {
		return nucleiCommand, ErrCancelledByOperator
	}

	// The ONE place the per-target Wildcard settings meet this command line. Everything above came
	// from nuclei_configs; this is the store the Wildcard Settings screen and the MCP wildcard tool
	// both write, and with nothing stored it returns args untouched.
	args, wildcardNotes := applyNucleiWildcardSettings(args, scopeTargetID)
	for _, note := range wildcardNotes {
		log.Printf("[INFO] Nuclei wildcard settings: %s", note)
	}
	args, pagesNote := limitHeadlessPages(args)
	customDir := ""
	if len(uploadedTemplates) > 0 {
		customDir = containerCustomDir
	}
	containerSkipped := "/tmp/" + scanToken + "-skip.txt"
	inScope, scopeNotes, err := nucleiScopeArgs(ctx, scope, scopeTargetID, targets, customDir, containerSkipped)
	if err != nil {
		return nucleiCommand, err
	}
	args = append(args, inScope...)
	for _, note := range scopeNotes {
		defer noteOnRun("nuclei", scanID, note)
	}

	dockerArgs := []string{"exec", "-i", "ars0n-framework-v2-nuclei-1", "nuclei"}
	dockerArgs = append(dockerArgs, args...)

	nucleiCommand = "docker " + MaskedCommand(dockerArgs)
	log.Printf("[INFO] Executing Nuclei command: %s", nucleiCommand)
	if len(templateNotes) > 0 {
		nucleiCommand += "\n# " + strings.Join(templateNotes, "\n# ")
	}
	if pagesNote != "" {
		log.Printf("[INFO] Nuclei scan %s: %s", scanID, pagesNote)
		nucleiCommand += "\n# " + pagesNote
	}
	if wildcardFlagIndex(args, nucleiWildcardBaseArity, "-headless") >= 0 {
		releaseSlot, ok := takeHeadlessSlot(ctx, "nuclei", scanID)
		if !ok {
			return nucleiCommand, ErrCancelledByOperator
		}
		defer releaseSlot()
	}
	runCtx, runCancel := RunWithTimeLimit(ctx, ScanWallClockTimeout(90*time.Minute))
	dockerCmd, stopNuclei := NewTaggedDockerCommand(runCtx, scanID, append([]string{"docker"}, dockerArgs...))

	stdoutWriter := &capturingLogWriter{prefix: "[NUCLEI]"}
	stderrWriter := &capturingLogWriter{prefix: "[NUCLEI-ERR]"}

	dockerCmd.Stdout = stdoutWriter
	dockerCmd.Stderr = stderrWriter

	if err = dockerCmd.Start(); err != nil {
		stopNuclei()
		runCancel()
		log.Printf("[ERROR] Failed to start Nuclei command: %v", err)
		return nucleiCommand, fmt.Errorf("failed to start nuclei: %v", err)
	}

	log.Printf("[INFO] Nuclei scan started, streaming output...")

	err = dockerCmd.Wait()
	limitCause, isLimitStop := ScanStopCauseOf(runCtx)
	isLimitStop = isLimitStop && limitCause.By == "limit"
	stopNuclei()
	runCancel()
	if isLimitStop {
		RecordScanStop(context.Background(), "nuclei", scanID, limitCause)
	}
	isCancelled := isLimitStop || ScanStopped(ctx, "nuclei", scanID)
	if err != nil && !isCancelled {
		log.Printf("[ERROR] Nuclei command failed: %v", err)
		if len(templateNotes) > 0 {
			// Measured: when every uploaded template is an unsigned javascript one, nuclei exits 1 with
			// "no templates provided for scan", so the reason belongs on the error.
			return nucleiCommand, fmt.Errorf("Nuclei stopped: %s (%s)", nucleiFailureReason(err, stderrWriter.buf.String()), strings.Join(templateNotes, "; "))
		}
		return nucleiCommand, fmt.Errorf("Nuclei stopped: %s", nucleiFailureReason(err, stderrWriter.buf.String()))
	}

	if isCancelled {
		log.Printf("[INFO] Nuclei scan %s stopped; salvaging partial JSONL output", scanID)
	} else {
		log.Printf("[INFO] Nuclei scan completed successfully")
	}

	if capturedStdout != nil {
		capturedStdout.Write(stdoutWriter.buf.Bytes())
	}

	cpOutCtx, cpOutCancel := scanHousekeepingCtx(ctx)
	copyOutputCmd := exec.CommandContext(
		cpOutCtx,
		"docker", "cp",
		"ars0n-framework-v2-nuclei-1:"+containerOutput,
		outputFile,
	)
	copyOutErr := copyOutputCmd.Run()
	cpOutCancel()
	if copyOutErr != nil {
		log.Printf("[WARN] Failed to copy output file from container: %v", copyOutErr)
		catCtx, catCancel := scanHousekeepingCtx(ctx)
		readOutputCmd := exec.CommandContext(catCtx, "docker", "exec", "ars0n-framework-v2-nuclei-1", "cat", containerOutput)
		outputContent, readErr := readOutputCmd.Output()
		catCancel()
		if readErr == nil {
			if writeErr := os.WriteFile(outputFile, outputContent, 0644); writeErr != nil {
				return nucleiCommand, fmt.Errorf("failed to copy output from container and write to host: %v", writeErr)
			}
			log.Printf("[INFO] Successfully read output directly from container")
		} else {
			log.Printf("[WARN] Fallback cat also failed: %v, using captured stdout", readErr)
			if stdoutWriter.buf.Len() > 0 {
				if writeErr := os.WriteFile(outputFile, stdoutWriter.buf.Bytes(), 0644); writeErr != nil {
					return nucleiCommand, fmt.Errorf("failed to write captured stdout to output file: %v", writeErr)
				}
				log.Printf("[INFO] Successfully recovered output from captured stdout (%d bytes)", stdoutWriter.buf.Len())
			} else if isCancelled {
				_ = os.WriteFile(outputFile, []byte{}, 0644)
			} else {
				return nucleiCommand, fmt.Errorf("failed to copy output file from container and no stdout captured: %v", copyOutErr)
			}
		}
	}

	log.Printf("[DEBUG] Output file created at: %s", outputFile)

	if fileInfo, err := os.Stat(outputFile); err == nil {
		log.Printf("[DEBUG] Output file exists, size: %d bytes", fileInfo.Size())
		if fileInfo.Size() > 0 {
			content, _ := os.ReadFile(outputFile)
			contentLen := len(content)
			if contentLen > 500 {
				contentLen = 500
			}
			log.Printf("[DEBUG] Output file content (first %d chars): %s", contentLen, string(content[:contentLen]))
		}
	} else {
		log.Printf("[DEBUG] Output file does not exist: %v", err)
	}

	cleanCtx, cleanCancel := scanHousekeepingCtx(ctx)
	cleanupCmd := exec.CommandContext(cleanCtx, "docker", "exec", "ars0n-framework-v2-nuclei-1", "rm", "-rf", containerTargets, containerOutput, containerSkipped, containerCustomDir)
	_ = cleanupCmd.Run()
	cleanCancel()

	if isCancelled {
		return nucleiCommand, ErrCancelledByOperator
	}
	return nucleiCommand, nil
}

func parseNucleiResults(outputFile string) ([]NucleiFinding, error) {
	var findings []NucleiFinding

	log.Printf("[DEBUG] Parsing Nuclei results from file: %s", outputFile)

	content, err := os.ReadFile(outputFile)
	if err != nil {
		log.Printf("[ERROR] Failed to read results file: %v", err)
		return findings, fmt.Errorf("failed to read results file: %v", err)
	}

	log.Printf("[DEBUG] Read %d bytes from results file", len(content))
	log.Printf("[DEBUG] Results file content:\n%s", string(content))

	lines := strings.Split(string(content), "\n")
	log.Printf("[DEBUG] Found %d lines in results file", len(lines))

	for lineNum, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		log.Printf("[DEBUG] Parsing line %d: %s", lineNum+1, line)

		var finding NucleiFinding
		if err := json.Unmarshal([]byte(line), &finding); err != nil {
			log.Printf("[WARN] Failed to parse JSON on line %d: %v", lineNum+1, err)
			continue
		}

		log.Printf("[DEBUG] Successfully parsed finding: %s", finding.TemplateID)
		findings = append(findings, finding)
	}

	log.Printf("[INFO] Parsed %d findings from Nuclei results", len(findings))
	return findings, nil
}

func ExecuteNucleiScanForScopeTarget(ctx context.Context, scanID string, scopeTargetID string, selectedTargets []string, selectedTemplates []string,
	selectedSeverities []string, templateIDs []string, excludeIDs []string, excludeTags []string,
	uploadedTemplates []map[string]interface{}, advancedConfig map[string]interface{},
	dbPool *pgxpool.Pool) (string, []NucleiFinding, error) {

	targets, err := convertAttackSurfaceAssetsToTargets(scanID, selectedTargets, scopeTargetID, dbPool)
	if err != nil {
		return "", nil, fmt.Errorf("failed to convert targets: %v", err)
	}

	if len(targets) == 0 {
		return "", nil, fmt.Errorf("no valid targets found")
	}

	outputDir := filepath.Join(os.TempDir(), "nuclei_scans")
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		return "", nil, fmt.Errorf("failed to create output directory: %v", err)
	}

	outputFile := filepath.Join(outputDir, fmt.Sprintf("nuclei_scan_%s_%d.jsonl", scopeTargetID, time.Now().Unix()))

	command, err := executeNucleiScan(ctx, scanID, targets, selectedTemplates, selectedSeverities,
		templateIDs, excludeIDs, excludeTags,
		uploadedTemplates, advancedConfig, outputFile, nil, scopeTargetID)
	recordNucleiScanCommand(dbPool, scanID, scopeTargetID, command)
	if err != nil {
		if err == ErrCancelledByOperator {
			findings, _ := parseNucleiResults(outputFile)
			return outputFile, findings, ErrCancelledByOperator
		}
		return "", nil, err
	}

	findings, err := parseNucleiResults(outputFile)
	if err != nil {
		return "", nil, fmt.Errorf("failed to parse results: %v", err)
	}

	return outputFile, findings, nil
}

// recordNucleiScanCommand writes the command that was actually composed onto the scan row.
func recordNucleiScanCommand(pool *pgxpool.Pool, scanID, scopeTargetID, command string) {
	if pool == nil || strings.TrimSpace(command) == "" {
		return
	}
	if strings.TrimSpace(scanID) != "" {
		if _, err := pool.Exec(context.Background(),
			`UPDATE nuclei_scans SET command = $1 WHERE scan_id = $2`,
			command, scanID); err != nil {
			log.Printf("[WARN] Could not record the Nuclei command on scan %s: %v", scanID, err)
		}
		return
	}
	if strings.TrimSpace(scopeTargetID) == "" {
		return
	}
	_, err := pool.Exec(context.Background(), `
		UPDATE nuclei_scans SET command = $1
		WHERE scan_id = (
			SELECT scan_id FROM nuclei_scans
			WHERE scope_target_id = $2::uuid AND status = 'running' AND command IS NULL
			ORDER BY created_at DESC LIMIT 1
		)`, command, scopeTargetID)
	if err != nil {
		log.Printf("[WARN] Could not record the Nuclei command on the scan row: %v", err)
	}
}

// ExecuteNucleiScanDirect is the httpx target mode.
func ExecuteNucleiScanDirect(ctx context.Context, scanID string, targets []string, selectedTemplates []string,
	selectedSeverities []string, templateIDs []string, excludeIDs []string, excludeTags []string,
	uploadedTemplates []map[string]interface{}, advancedConfig map[string]interface{},
	scopeTargetID ...string) (string, []NucleiFinding, error) {

	if len(targets) == 0 {
		return "", nil, fmt.Errorf("no targets provided")
	}

	targetID := ""
	if len(scopeTargetID) > 0 {
		targetID = scopeTargetID[0]
	} else {
		log.Printf("[WARN] ExecuteNucleiScanDirect was called without a scope target id, so the per-target " +
			"Wildcard nuclei settings could not be read and this scan runs on nuclei_configs alone.")
	}

	outputDir := filepath.Join(os.TempDir(), "nuclei_scans")
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		return "", nil, fmt.Errorf("failed to create output directory: %v", err)
	}

	outputFile := filepath.Join(outputDir, fmt.Sprintf("nuclei_scan_direct_%d.jsonl", time.Now().Unix()))

	command, err := executeNucleiScan(ctx, scanID, targets, selectedTemplates, selectedSeverities,
		templateIDs, excludeIDs, excludeTags,
		uploadedTemplates, advancedConfig, outputFile, nil, targetID)
	recordNucleiScanCommand(dbPool, scanID, targetID, command)
	if err != nil {
		if err == ErrCancelledByOperator {
			findings, _ := parseNucleiResults(outputFile)
			return outputFile, findings, ErrCancelledByOperator
		}
		return "", nil, err
	}

	findings, err := parseNucleiResults(outputFile)
	if err != nil {
		return "", nil, fmt.Errorf("failed to parse results: %v", err)
	}

	return outputFile, findings, nil
}
