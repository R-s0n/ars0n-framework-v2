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
	"slices"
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
		addNucleiScanNote(scanID, note)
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
	"-ldp":  0,
	"-tags": 1, "-eid": 1, "-etags": 1, "-severity": 1, "-t": 1, "-it": 1,
}

// applyNucleiWildcardSettings overlays the per-target Wildcard settings onto the argument vector
// this function has already built from nuclei_configs.advanced_config.
//
// PRECEDENCE, DECIDED AND STATED: THE WILDCARD SETTING WINS. Every engine option in the Wildcard
// vocabulary declares a shadowed_by against an advanced_config key, and this runner emits -c,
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

// nucleiWithoutRedirectFlags takes out the settings that follow redirects, also to another host.
func nucleiWithoutRedirectFlags(args []string) []string {
	for _, flag := range []string{"-fr", "-fhr"} {
		for at := wildcardFlagIndex(args, nucleiWildcardBaseArity, flag); at >= 0; at = wildcardFlagIndex(args, nucleiWildcardBaseArity, flag) {
			args = slices.Delete(slices.Clone(args), at, at+1)
		}
	}
	return args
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
	return name + " did not run, because Nuclei refuses unsigned javascript templates. Sign it with nuclei -sign and a key that the Nuclei container trusts."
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
	chosen := targets
	targets, leftOut := scope.Keep(chosen)
	scopeNote := LeftOutOfScope(leftOut)
	if readTargetType(ctx, scopeTargetID) == "URL" {
		scopeNote = nucleiLeftOutNote(ctx, scopeTargetID, scope, chosen, leftOut)
		if len(targets) == 0 && scopeNote != "" {
			return "", errors.New("Nothing was sent. " + scopeNote)
		}
	}
	if len(targets) == 0 {
		return "", nothingInScope{scope}
	}
	defer noteOnRun("nuclei", scanID, scopeNote)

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
	// The chosen templates that do not run, and why. They go onto the scan, so a skip is never silent.
	var templateNotes []string

	// Per-scan container paths so two concurrent nuclei scans in the shared singleton container cannot
	// clobber each other's input/output or delete each other's files mid-run. The fixed /targets.txt
	// and /output.jsonl did exactly that, silently, and still returned success. Mirrors the per-scan
	// path fix already applied to ffuf.
	scanToken := "nuclei_" + uuid.New().String()
	containerTargets := "/tmp/" + scanToken + ".txt"
	containerSkipped := "/tmp/" + scanToken + "-skip.txt"
	containerOutput := func(pass int) string { return fmt.Sprintf("/tmp/%s_%d.jsonl", scanToken, pass) }
	containerCustomDir := "/tmp/custom_templates_" + scanToken

	defer func() {
		cleanCtx, cleanCancel := scanHousekeepingCtx(ctx)
		defer cleanCancel()
		_ = exec.CommandContext(cleanCtx, "docker", "exec", nucleiContainer, "rm", "-rf",
			containerTargets, containerOutput(0), containerOutput(1), containerOutput(2), containerSkipped, containerCustomDir).Run()
	}()

	// The container's /tmp is in memory. "docker cp" writes under it, where Nuclei cannot see the file, and
	// still reports success.
	writeCtx, writeCancel := scanHousekeepingCtx(ctx)
	err := writeContainerFile(writeCtx, nucleiContainer, containerTargets, strings.Join(targets, "\n")+"\n")
	writeCancel()
	if err != nil {
		return nucleiCommand, fmt.Errorf("could not send the list of targets to Nuclei: %w", err)
	}

	// What every run of this scan shares. Which templates run comes from the passes below.
	var args []string

	bulkSize := int(getFloatConfig(advancedConfig, "bulk_size", 25))
	concurrency := int(getFloatConfig(advancedConfig, "concurrency", 25))
	timeout := int(getFloatConfig(advancedConfig, "timeout", 10))
	retries := int(getFloatConfig(advancedConfig, "retries", 1))
	maxHostError := int(getFloatConfig(advancedConfig, "max_host_error", 30))

	args = append(args, "-c", fmt.Sprintf("%d", concurrency))
	// Without one, the shared step fills in the rate of the target or the slider in Settings.
	if rateLimit := int(getFloatConfig(advancedConfig, "rate_limit", 0)); rateLimit > 0 {
		args = append(args, "-rl", fmt.Sprintf("%d", rateLimit))
	}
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

	scanStrategy := getStringConfig(advancedConfig, "scan_strategy", "auto")
	if scanStrategy != "auto" && scanStrategy != "" {
		args = append(args, "-ss", scanStrategy)
	}

	if getBoolConfig(advancedConfig, "stop_at_first_match", false) {
		args = append(args, "-spm")
	}

	if getBoolConfig(advancedConfig, "leave_default_ports", false) {
		args = append(args, "-ldp")
	}

	scopeArgs, outOfScope, err := nucleiScopeArgs(ctx, scope, scopeTargetID, targets, containerSkipped)
	if err != nil {
		return nucleiCommand, err
	}

	choice := nucleiChoice{categories: templates, severities: severities, excludeIDs: excludeIDs,
		excludeTags: excludeTags, ownDir: containerCustomDir, config: advancedConfig}
	if len(templateIDs) > 0 {
		all, err := NucleiTemplates(ctx)
		if err != nil {
			return nucleiCommand, err
		}
		var missing []string
		if choice.picked, missing = pickNucleiTemplates(all, templateIDs); len(missing) > 0 {
			templateNotes = append(templateNotes, "These picked templates did not run, because this version of Nuclei "+
				"does not have them or needs a special option for them: "+strings.Join(missing, ", ")+".")
		}
		// Nuclei runs what is named with -it also when -et leaves it out.
		var denied []string
		choice.picked = slices.DeleteFunc(choice.picked, func(template NucleiTemplate) bool {
			if !slices.Contains(outOfScope, nucleiTemplateRoot+template.Path) {
				return false
			}
			denied = append(denied, template.ID)
			return true
		})
		if len(denied) > 0 {
			templateNotes = append(templateNotes, "These picked templates did not run, because they request a path that is out of scope: "+
				strings.Join(denied, ", ")+".")
		}
	}
	if len(uploadedTemplates) > 0 && len(templates) > 0 && !slices.Contains(templates, "custom") {
		templateNotes = append(templateNotes, "The uploaded templates did not run, because Custom templates is not ticked.")
		uploadedTemplates = nil
	}
	choice = withNucleiDefaults(choice, len(templateIDs)+len(uploadedTemplates))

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
					continue
				}
				if nucleiTemplateOutOfScope(scope, targets, content) {
					templateNotes = append(templateNotes, name+" did not run, because it requests a path that is out of scope.")
					continue
				}

				templateCtx, templateCancel := scanHousekeepingCtx(ctx)
				if err := writeContainerFile(templateCtx, nucleiContainer,
					fmt.Sprintf("%s/custom_%d.yaml", containerCustomDir, i), content); err != nil {
					log.Printf("[WARN] Custom template %s could not be sent to Nuclei: %v", name, err)
					templateNotes = append(templateNotes, name+" did not run, because it could not be sent to Nuclei.")
				} else {
					choice.own++
					choice.ownBrowser = choice.ownBrowser || nucleiBrowserTemplate.MatchString(content)
				}
				templateCancel()
			}
		}
	}

	if ScanStopped(ctx, "nuclei", scanID) {
		return nucleiCommand, ErrCancelledByOperator
	}

	passes := choice.passes()
	if len(passes) == 0 {
		return nucleiCommand, fmt.Errorf("Nuclei had no templates to run. Choose some in the Nuclei settings. %s", strings.Join(templateNotes, " "))
	}
	if len(outOfScope) > 0 && choice.categoryArgs() != nil {
		templateNotes = append(templateNotes, "The templates of the categories that request a path out of scope did not run.")
	}

	// The time limit is for the whole scan.
	timeLeft := ScanWallClockTimeout(90 * time.Minute)
	var commands, summary, failures []string
	note := func(text string) {
		if text != "" && !slices.Contains(summary, text) {
			summary = append(summary, text)
		}
	}
	var lastReason string
	var results bytes.Buffer
	isCancelled := false
	for i, pass := range passes {
		passArgs := append([]string{"-list", containerTargets, "-jsonl", "-nh", "-o", containerOutput(i)}, args...)
		if pass.browser {
			passArgs = append(passArgs, "-headless",
				"-hbs", fmt.Sprintf("%d", int(getFloatConfig(advancedConfig, "headless_bulk_size", 10))),
				"-headc", fmt.Sprintf("%d", int(getFloatConfig(advancedConfig, "headless_concurrency", 10))))
		}
		passArgs = append(passArgs, pass.args...)

		// The ONE place the per-target Wildcard settings meet this command line. Everything above came
		// from nuclei_configs; this is the store the Wildcard Settings screen and the MCP wildcard tool
		// both write, and with nothing stored it returns args untouched.
		passArgs, wildcardNotes := applyNucleiWildcardSettings(passArgs, scopeTargetID)
		for _, note := range wildcardNotes {
			log.Printf("[INFO] Nuclei wildcard settings: %s", note)
		}
		passArgs, pagesNote := limitHeadlessPages(passArgs)
		note(pagesNote)
		passArgs = append(nucleiWithoutRedirectFlags(passArgs), scopeArgs...)
		if wildcardFlagIndex(passArgs, nucleiWildcardBaseArity, "-dr") >= 0 {
			// Nuclei does not start with both.
			passArgs = nucleiWithoutRedirectFlags(passArgs)
		}
		needsBrowser := wildcardFlagIndex(passArgs, nucleiWildcardBaseArity, "-headless") >= 0
		if needsBrowser {
			passArgs = append(passArgs, nucleiBrowserScopeArgs(scope)...)
		}
		argv, httpNotes, _ := targetHTTPCommand(ctx, append([]string{"docker", "exec", "-i", nucleiContainer, "nuclei"}, passArgs...))
		for _, text := range httpNotes {
			note(text)
		}
		command := MaskedCommand(argv)
		log.Printf("[INFO] Executing Nuclei command: %s", command)
		commands = append(commands, command)
		nucleiCommand = strings.Join(commands, "\n")

		run, err := runNucleiPass(ctx, scanID, argv, needsBrowser, func() (context.Context, context.CancelFunc) {
			return RunWithTimeLimit(ctx, timeLeft)
		})
		timeLeft -= run.took
		if err != nil && !run.stopped {
			log.Printf("[ERROR] Nuclei command failed: %v", err)
			lastReason = nucleiFailureReason(err, run.stderr)
			if !toolWasKilled(err) {
				failures = append(failures, fmt.Sprintf("The %s did not run: %s.", pass.what, lastReason))
				continue
			}
			// The files in the container are gone, also the list of targets for the next templates. What
			// Nuclei printed until then is still here.
			results.Write(run.stdout[:bytes.LastIndexByte(run.stdout, '\n')+1])
			failures = append(failures, fmt.Sprintf("The %s stopped halfway, because %s. Run the scan again.", pass.what, toolKilledReason))
			for _, rest := range passes[i+1:] {
				failures = append(failures, fmt.Sprintf("The %s did not run.", rest.what))
			}
			break
		}
		if capturedStdout != nil {
			capturedStdout.Write(run.stdout)
		}
		catCtx, catCancel := scanHousekeepingCtx(ctx)
		found, readErr := exec.CommandContext(catCtx, "docker", "exec", nucleiContainer, "cat", containerOutput(i)).Output()
		catCancel()
		if readErr != nil {
			log.Printf("[WARN] Could not read the Nuclei output file, using its stdout: %v", readErr)
			found = run.stdout
			if len(found) == 0 && !run.stopped {
				return nucleiCommand, fmt.Errorf("could not read the results of Nuclei: %w", readErr)
			}
		}
		results.Write(found)
		if len(found) > 0 && !bytes.HasSuffix(found, []byte("\n")) {
			results.WriteByte('\n')
		}
		if run.stopped {
			isCancelled = true
			for _, rest := range passes[i+1:] {
				templateNotes = append(templateNotes, fmt.Sprintf("The scan stopped before the %s ran.", rest.what))
			}
			break
		}
		note(fmt.Sprintf("Ran the %s: %d.", pass.what, nucleiLoadedTemplates(run.stderr)))
		if short := pass.shortfall(run.stderr); short != "" {
			templateNotes = append(templateNotes, short)
		}
	}
	problems := append(failures, templateNotes...)
	for _, text := range append(slices.Clone(problems), summary...) {
		nucleiCommand += "\n# " + text
	}
	if len(failures) == len(passes) {
		if len(passes) > 1 {
			lastReason = strings.Join(failures, " ")
		}
		if len(templateNotes) > 0 {
			lastReason += " (" + strings.Join(templateNotes, "; ") + ")"
		}
		if results.Len() > 0 {
			if writeErr := os.WriteFile(outputFile, results.Bytes(), 0644); writeErr != nil {
				log.Printf("[ERROR] Could not save the partial results of Nuclei scan %s: %v", scanID, writeErr)
			}
		}
		return nucleiCommand, fmt.Errorf("Nuclei stopped: %s", lastReason)
	}

	if isCancelled {
		log.Printf("[INFO] Nuclei scan %s stopped; salvaging partial JSONL output", scanID)
	} else {
		log.Printf("[INFO] Nuclei scan completed successfully")
	}
	addNucleiScanNote(scanID, problems...)

	if writeErr := os.WriteFile(outputFile, results.Bytes(), 0644); writeErr != nil {
		return nucleiCommand, fmt.Errorf("could not save the results of Nuclei: %w", writeErr)
	}
	log.Printf("[DEBUG] Output file %s has %d bytes", outputFile, results.Len())

	if isCancelled {
		return nucleiCommand, ErrCancelledByOperator
	}
	return nucleiCommand, nil
}

// nucleiRun is how one run of Nuclei ended. stopped is set when a person or the time limit ended it.
type nucleiRun struct {
	stdout  []byte
	stderr  string
	took    time.Duration
	stopped bool
}

// runNucleiPass runs one command of a scan. A run with a browser waits for its turn first, and startLimit
// starts the time limit after that.
func runNucleiPass(ctx context.Context, scanID string, argv []string, browser bool,
	startLimit func() (context.Context, context.CancelFunc)) (run nucleiRun, err error) {
	if browser {
		releaseSlot, ok := takeHeadlessSlot(ctx, "nuclei", scanID)
		if !ok {
			return nucleiRun{stopped: true}, ErrCancelledByOperator
		}
		defer releaseSlot()
	}
	start := time.Now()
	runCtx, runCancel := startLimit()
	defer runCancel()
	cmd, stopNuclei := NewTaggedDockerCommand(runCtx, scanID, argv)
	stdout := &capturingLogWriter{prefix: "[NUCLEI]"}
	stderr := &capturingLogWriter{prefix: "[NUCLEI-ERR]"}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	log.Printf("[INFO] Nuclei scan started, streaming output...")
	err = cmd.Run()
	limitCause, isLimitStop := ScanStopCauseOf(runCtx)
	isLimitStop = isLimitStop && limitCause.By == "limit"
	stopNuclei()
	if isLimitStop {
		RecordScanStop(context.Background(), "nuclei", scanID, limitCause)
	}
	return nucleiRun{stdout: stdout.buf.Bytes(), stderr: stderr.buf.String(), took: time.Since(start),
		stopped: isLimitStop || ScanStopped(ctx, "nuclei", scanID)}, err
}

// addNucleiScanNote puts what a person has to know about a finished scan next to what is already there.
func addNucleiScanNote(scanID string, notes ...string) {
	note := strings.TrimSpace(strings.Join(notes, " "))
	if note == "" || scanID == "" {
		return
	}
	if _, err := dbPool.Exec(context.Background(),
		`UPDATE nuclei_scans SET error = CONCAT_WS(' ', NULLIF(error, ''), $1::text) WHERE scan_id = $2`, note, scanID); err != nil {
		log.Printf("[WARN] Could not record a note on Nuclei scan %s: %v", scanID, err)
	}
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
		return "", nil, err
	}

	if len(targets) == 0 {
		return "", nil, errors.New("None of the selected targets can be scanned. Select the targets again in the Nuclei settings.")
	}

	outputDir := filepath.Join(os.TempDir(), "nuclei_scans")
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		return "", nil, fmt.Errorf("failed to create output directory: %v", err)
	}

	outputFile := filepath.Join(outputDir, "nuclei_scan_"+uuid.New().String()+".jsonl")

	command, err := executeNucleiScan(ctx, scanID, targets, selectedTemplates, selectedSeverities,
		templateIDs, excludeIDs, excludeTags,
		uploadedTemplates, advancedConfig, outputFile, nil, scopeTargetID)
	recordNucleiScanCommand(dbPool, scanID, scopeTargetID, command)
	if err != nil {
		if err == ErrCancelledByOperator {
			findings, _ := parseNucleiResults(outputFile)
			return outputFile, findings, ErrCancelledByOperator
		}
		// A scan that stopped halfway may have found something before.
		if _, statErr := os.Stat(outputFile); statErr == nil {
			findings, _ := parseNucleiResults(outputFile)
			return outputFile, findings, err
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

	outputFile := filepath.Join(outputDir, "nuclei_scan_"+uuid.New().String()+".jsonl")

	command, err := executeNucleiScan(ctx, scanID, targets, selectedTemplates, selectedSeverities,
		templateIDs, excludeIDs, excludeTags,
		uploadedTemplates, advancedConfig, outputFile, nil, targetID)
	recordNucleiScanCommand(dbPool, scanID, targetID, command)
	if err != nil {
		if err == ErrCancelledByOperator {
			findings, _ := parseNucleiResults(outputFile)
			return outputFile, findings, ErrCancelledByOperator
		}
		// A scan that stopped halfway may have found something before.
		if _, statErr := os.Stat(outputFile); statErr == nil {
			findings, _ := parseNucleiResults(outputFile)
			return outputFile, findings, err
		}
		return "", nil, err
	}

	findings, err := parseNucleiResults(outputFile)
	if err != nil {
		return "", nil, fmt.Errorf("failed to parse results: %v", err)
	}

	return outputFile, findings, nil
}
