package utils

import (
	"strconv"
	"strings"
)

// Building the command lines for the access control bypass section.
//
// Both tools take one URL and try many variations of it. The composing work is almost entirely about
// two things: the false positive controls, because on a real site the default behaviour of either
// tool is to report every variation whose response differs at all and most differences are not
// bypasses; and keeping the scan READ ONLY, because the default behaviour of both tools is to send
// requests that create data in the operator's own application.

// nomore403PayloadDir is where the cloned repository's payload wordlists live in the image.
const nomore403PayloadDir = "/opt/nomore403/payloads"

// ---------------------------------------------------------------------------
// An access control check must not write.
// ---------------------------------------------------------------------------
//
// MEASURED, against a live target the operator owns: a single pass of these two tools produced 24
// findings that were POST -> 201 Created against /api/Users and /api/SecurityAnswers. Every one of
// those 201s is a ROW CREATED in the application by a tool whose entire job is READING whether an
// access control decision can be avoided. 20 of nomore403's 85 findings and 4 of Forbidden's 74 were
// of that shape.
//
// Neither binary has a flag for this. Both were read rather than trusted:
//
//   - nomore403's `verbs` and `verbs-case` techniques send every line of its payloads/httpmethods
//     file, which is CONNECT, COPY, DELETE, GET, HEAD, LABEL, LOCK, MOVE, OPTIONS, PATCH, POST,
//     POUET, PUT, TRACE, TRACK, UNCHECKOUT, UPDATE and VERSION-CONTROL. There is no flag that
//     narrows that list, and -t/--http-method does not apply to it.
//   - nomore403's `method-override` technique sends POST for EVERY request it makes: as
//     ?_method=<verb>, as X-HTTP-Method-Override / X-HTTP-Method / X-Method-Override on a POST, and
//     as a POST body carrying _method. requestMethodOverrideBody hardcodes the POST.
//   - Forbidden's `methods` test sends whatever the endpoint's OPTIONS Allow header advertises,
//     which on an Express application is routinely POST, PUT, PATCH and DELETE.
//   - Forbidden's `method-overrides` test smuggles 45 verbs, DELETE and MKCOL and MOVE among them,
//     and its third record set hardcodes method = "POST" with a body, so -f/--force does not stop it.
//   - Forbidden's `uploads` test sends PUT /pentest.txt with the body "pentest" once per directory
//     in the path. That is not a read at all, it is a file write.
//
// So the control is the framework's, and it is to REFUSE the families rather than to try to tame
// them. Everything below is off unless one switch is on, and that switch is off by default.

// bypassWriteSetting is the ONE switch that lets either tool send a state-changing request. No other
// stored setting can turn writing on: a technique switch, a test switch, a forced HTTP method and an
// operator's own extra header are all filtered against it, so a settings blob that has sat in the
// database since before this existed cannot quietly bring the writes back.
const bypassWriteSetting = "allowStateChangingRequests"

// bypassSafeMethods are the verbs an access control check may use. Defined as an allow list rather
// than a deny list because both tools send verbs nobody has heard of: POUET, ARBITRARY, SPACEJUMP,
// MKREDIRECTREF. What an unknown verb does to an unknown back end is not knowable, so it is refused.
//
// TRACE is here because it is defined to echo the request and change nothing, and it is the whole
// point of the cross site tracing probe.
var bypassSafeMethods = map[string]bool{"GET": true, "HEAD": true, "OPTIONS": true, "TRACE": true}

// bypassMethodOverrideHeaders are the header names that smuggle a verb past a router that only
// inspects the request line. A safe method carrying one of these is not a safe request: the front
// end sees GET and the application sees DELETE.
//
// The first three are the names both tools use. The rest are the siblings that the same middleware
// families accept, included so that a header typed into the operator's own extra header field is
// caught by the same rule as the tools' own.
var bypassMethodOverrideHeaders = map[string]bool{
	"x-http-method-override": true,
	"x-http-method":          true,
	"x-method-override":      true,
	"x-method":               true,
	"x-original-method":      true,
	"x-action-override":      true,
}

// nomore403WritingTechniques are the nomore403 techniques whose requests change state, and what each
// one actually sends. Keyed by the flag name the binary accepts.
var nomore403WritingTechniques = map[string]string{
	"verbs":           "sends POST, PUT, PATCH, DELETE and other methods",
	"verbs-case":      "sends the same methods with changed upper and lower case",
	"method-override": "sends POST requests that ask for PUT, PATCH or DELETE",

	// Found by MEASURING rather than by reading the technique's name. raw-desync sounds like a
	// framing probe and it is one, but four of its seven raw payloads are POST, three of them with a
	// body, one of which is the form "_=1&_2=2". Against a handler that accepts a form post, that is
	// a submission. It survived the first pass of this fix and showed up as four POSTs in a decoy's
	// request log.
	"raw-desync": "sends four POST requests with unusual lengths",
}

// forbiddenWritingTests are the Forbidden test families whose requests change state.
var forbiddenWritingTests = map[string]string{
	"methods":          "sends every method the page says it accepts, often also POST, PUT and DELETE",
	"method-overrides": "sends POST requests that ask for 45 other methods, such as DELETE",
	"uploads":          "tries to write a file named pentest.txt to every folder of the URL",
}

// bypassWritesAllowed reads the one switch.
func bypassWritesAllowed(settings map[string]any) bool {
	return truthySetting(settings[bypassWriteSetting])
}

// bypassMethodIsSafe reports whether a forced HTTP method leaves the scan read only.
func bypassMethodIsSafe(method string) bool {
	return bypassSafeMethods[strings.ToUpper(strings.TrimSpace(method))]
}

// withoutWritingFamilies removes the technique or test names that change state, preserving the
// caller's order so the command line and the warning are both reproducible.
func withoutWritingFamilies(chosen []string, writing map[string]string,
	allowWrites bool) (kept, dropped []string) {

	for _, name := range chosen {
		if !allowWrites && writing[name] != "" {
			dropped = append(dropped, name)
			continue
		}
		kept = append(kept, name)
	}
	return kept, dropped
}

// bypassDroppedText spells out what was removed and why, one clause per family, so the reason is on
// the scan rather than in this file.
func bypassDroppedText(toolName string, dropped []string, writing map[string]string) string {
	parts := make([]string, 0, len(dropped))
	for _, name := range dropped {
		parts = append(parts, bypassSwitchLabel(name)+" ("+writing[name]+")")
	}
	return "This scan left out " + strings.Join(parts, "; ") + ". Turn on \"" +
		bypassWriteWarningLabel + "\" for " + toolName + " to include them, if you have permission " +
		"to change data in this application."
}

// bypassSwitchLabel returns the label the settings window shows for a technique or test, so a
// warning uses the same words.
func bypassSwitchLabel(flag string) string {
	for _, technique := range nomore403Techniques {
		if technique.Flag == flag {
			return technique.Label
		}
	}
	for _, test := range forbiddenTests {
		if test.Flag == flag {
			return test.Label
		}
	}
	return flag
}

func bypassSwitchLabels(flags []string) string {
	labels := make([]string, 0, len(flags))
	for _, flag := range flags {
		labels = append(labels, bypassSwitchLabel(flag))
	}
	return strings.Join(labels, ", ")
}

// bypassWriteWarningLabel is the switch's label, repeated in warnings so an operator reading a scan
// knows exactly which control to look for.
const bypassWriteWarningLabel = "Allow state-changing requests"

// bypassWritesEnabledWarning is emitted on every run that has the switch on, because a setting
// stored months ago must not be the only place this is stated.
func bypassWritesEnabledWarning(toolName string) string {
	return "State-changing requests are on for " + toolName + ". This scan can create, change and " +
		"delete data on the target. A 201 answer here means that the scan created something."
}

// bypassSafeExtraHeaders emits the operator's own extra headers, dropping any that would turn a safe
// request into a write.
//
// An operator can type X-HTTP-Method-Override: DELETE into the extra header field, and it would then
// ride on EVERY request either tool sends, including the hundreds of path mutations that have
// nothing to do with verbs. That is a stored setting silently enabling writing, which is the thing
// the switch exists to prevent.
func bypassSafeExtraHeaders(flag string, value any, allowWrites bool, warnings *[]string) []string {
	var args []string
	for _, item := range settingValues(value) {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		// Split on the colon rather than reusing headerNameOf alone, because the VALUE decides: an
		// override naming GET changes nothing and is kept. Forbidden's own "Content-Type;" form, which
		// expands to an empty header, has no colon and falls straight through.
		name, verb, hasColon := strings.Cut(item, ":")
		if !allowWrites && hasColon &&
			bypassMethodOverrideHeaders[strings.ToLower(strings.TrimSpace(name))] &&
			!bypassMethodIsSafe(verb) {
			*warnings = append(*warnings, "Your header \""+item+"\" was left out, because "+
				"it would turn every request into "+strings.ToUpper(strings.TrimSpace(verb))+". Turn on \""+
				bypassWriteWarningLabel+"\" to send it.")
			continue
		}
		args = append(args, flag, item)
	}
	return args
}

// bypassRefusedForcedMethod is the refusal for a stored forced method that writes.
//
// The whole run is refused rather than the method being quietly swapped for GET. A scan that ran
// something other than what the screen said would be a report an operator cannot reason about, and
// this section has already shipped that defect once.
func bypassRefusedForcedMethod(toolName, setting, method string) string {
	return toolName + " did not run, because \"" + setting + "\" is set to " +
		strings.ToUpper(strings.TrimSpace(method)) + ", which can change data on the target. Clear it, " +
		"or turn on \"" + bypassWriteWarningLabel + "\" if you have permission for that."
}

// ---------------------------------------------------------------------------
// nomore403
// ---------------------------------------------------------------------------

// ComposeNomore403 builds the nomore403 argv for one target URL.
func ComposeNomore403(v VectorInput, settings map[string]any, reportPath string) ([]string, []string) {
	tool, _ := VectorToolByKey("nomore403")
	var warnings []string
	allowWrites := bypassWritesAllowed(settings)

	args := []string{"-u", v.EvidenceURL}

	var techniques []string
	for _, technique := range nomore403Techniques {
		if truthySetting(settings[technique.Key]) {
			techniques = append(techniques, technique.Flag)
		}
	}
	if len(techniques) == 0 {
		for _, technique := range nomore403Techniques {
			techniques = append(techniques, technique.Flag)
		}
		warnings = append(warnings, "No technique is selected, so this scan used every technique "+
			"that does not change data.")
	}

	// -k IS ALWAYS EMITTED FROM HERE ON, and that is the fix rather than a tidy-up.
	//
	// Omitting -k does not mean "no techniques", it means nomore403's own default, and its own
	// default is all twenty-three INCLUDING verbs, verbs-case and method-override. Every run that
	// left the techniques unselected therefore sent POST, PUT, PATCH and DELETE at the operator's
	// application, which is exactly how 20 rows were created in it.
	techniques, dropped := withoutWritingFamilies(techniques, nomore403WritingTechniques, allowWrites)
	if len(dropped) > 0 {
		warnings = append(warnings, bypassDroppedText("nomore403", dropped, nomore403WritingTechniques))
	}
	if len(techniques) == 0 {
		warnings = append(warnings, "nomore403 did not run, because every selected technique can "+
			"change data on the target ("+bypassSwitchLabels(dropped)+"). Select another technique, or "+
			"turn on \""+bypassWriteWarningLabel+"\".")
		return nil, warnings
	}
	args = append(args, "-k", strings.Join(techniques, ","))

	if allowWrites {
		warnings = append(warnings, bypassWritesEnabledWarning("nomore403"))
	}

	// The header technique reads payloads/simpleheaders, and that shipped file carries
	// X-HTTP-Method-Override: POST, PUT and PATCH, X-HTTP-Method: POST and X-Method-Override: POST.
	// The request line stays GET, so nothing is written unless the target's own middleware honours
	// those headers, and on a target that does honour them it is a write. The framework cannot edit a
	// file inside the tool's image from here, so this is disclosed rather than fixed.
	if !allowWrites && contains(techniques, "headers") {
		warnings = append(warnings, "\"Header injection\" also sends five method override "+
			"headers. The method stays GET, but an application that follows these headers could change "+
			"data. Turn this technique off if that is not acceptable.")
	}

	// A forced method is a stored setting that would make every request a write.
	if method := stringifySetting(settings["httpMethod"]); method != "" && !allowWrites &&
		!bypassMethodIsSafe(method) {
		warnings = append(warnings, bypassRefusedForcedMethod("nomore403", "HTTP method", method))
		return nil, warnings
	}

	// Calibration is what separates a usable report from an unusable one, so turning it off is
	// reported every time rather than being a quiet checkbox.
	if truthySetting(settings["noCalibrate"]) {
		warnings = append(warnings, "The comparison with a normal denial is off, so many results "+
			"can be false. Check each one by hand.")
	}

	// The extra headers are emitted here rather than by composeVectorSettings, because a method
	// override header among them has to be filtered first.
	skip := map[string]bool{"extraHeaders": true}
	args = append(args, bypassSafeExtraHeaders("-H", settings["extraHeaders"], allowWrites, &warnings)...)

	args = append(args, composeVectorSettings(tool, settings, "", skip, &warnings)...)

	// Framework owned. -f is emitted explicitly rather than relying on the container's working directory. nomore403's
	// --help says the payload folder defaults to "the same directory as the executable"; the source
	// says otherwise, defaulting to the literal relative path "payloads" resolved against the process
	// CWD. Anything that changes the working directory therefore leaves it with no header, endpath or
	// midpath payloads, and the run completes having tried a fraction of what it reported.
	args = append(args, "-f", nomore403PayloadDir, "--jsonl", "-o", reportPath, "--no-banner")
	return args, warnings
}

// ---------------------------------------------------------------------------
// Forbidden
// ---------------------------------------------------------------------------

// forbiddenDefaultTests is the read-only default. methods, method-overrides and uploads used to be
// in here and are not any more: see forbiddenWritingTests for what each of them sends.
var forbiddenDefaultTests = []string{"path-overrides", "headers", "paths", "encodings"}

// forbiddenRootPath is the accessible path the framework supplies when the operator has not chosen
// one, and it exists to make the path override tests comparable. See ComposeForbidden.
const forbiddenRootPath = "/"

// ComposeForbidden builds the Forbidden argv for one target URL.
//
// Forbidden takes ONE URL: passing a file path produces `ERROR: Inaccessible URL: URL scheme is
// required`, so there is no batching to be had here even though the target list is long.
func ComposeForbidden(v VectorInput, settings map[string]any, reportPath string) ([]string, []string) {
	tool, _ := VectorToolByKey("forbidden")
	var warnings []string
	allowWrites := bypassWritesAllowed(settings)

	args := []string{"-u", v.EvidenceURL}

	var tests []string
	for _, test := range forbiddenTests {
		if truthySetting(settings[test.Key]) {
			tests = append(tests, test.Flag)
		}
	}
	if len(tests) == 0 {
		// -t is REQUIRED and there is no default. Without it Forbidden prints usage and exits, and a
		// run that printed usage is a run that reports a clean target it never touched.
		tests = append(tests, forbiddenDefaultTests...)
		warnings = append(warnings, "No test is selected, so this scan used path headers, header "+
			"injection, path changes and URL encoding.")
	}

	tests, dropped := withoutWritingFamilies(tests, forbiddenWritingTests, allowWrites)
	if len(dropped) > 0 {
		warnings = append(warnings, bypassDroppedText("Forbidden", dropped, forbiddenWritingTests))
	}
	if len(tests) == 0 {
		// -t must never be emitted empty: Forbidden answers that with usage text and exit 0, which is
		// indistinguishable from a clean scan of a target it never touched.
		warnings = append(warnings, "Forbidden did not run, because every selected test can change "+
			"data on the target ("+bypassSwitchLabels(dropped)+"). Select another test, or turn on \""+
			bypassWriteWarningLabel+"\".")
		return nil, warnings
	}
	args = append(args, "-t", strings.Join(tests, ","))

	if allowWrites {
		warnings = append(warnings, bypassWritesEnabledWarning("Forbidden"))
	}

	// -f/--force sets the method for the non-specific tests AND for the request that validates the
	// target, so an unsafe value here writes before a single test has run.
	force := stringifySetting(settings["force"])
	if force != "" && !allowWrites && !bypassMethodIsSafe(force) {
		warnings = append(warnings, bypassRefusedForcedMethod("Forbidden", "HTTP method", force))
		return nil, warnings
	}

	skip := map[string]bool{"extraHeaders": true, "contentLengths": true}

	// THE ACCESSIBLE PATH, AND WHY IT IS THE SITE ROOT BY DEFAULT.
	//
	// Forbidden's path-overrides family is three record sets, and only one of them requests the URL
	// under test:
	//
	//	PATH-OVERRIDES-1  requests the ACCESSIBLE path from -p, carrying X-Original-URL: /the/target
	//	PATH-OVERRIDES-2  requests the SITE ROOT, carrying the same headers
	//	PATH-OVERRIDES-3  requests the target itself, carrying the same headers
	//
	// The first two are the interesting ones, because the classic X-Original-URL bypass is exactly
	// "ask for something you are allowed to have and let the back end rewrite it". They are also
	// where 28 of Forbidden's 74 findings came from on a measured run, 38%, and all 28 were false: an
	// ordinary /robots.txt (28 bytes, public) and an ordinary homepage (9641 bytes), each reported as
	// a bypass of a completely different endpoint because nothing compared the response against the
	// no-header response of the URL that was actually requested.
	//
	// Forbidden has the control for this and the framework was not using it. -l accepts the literal
	// word "path", meaning "filter out anything the length of the accessible URL's own response". So
	// the accessible path is pinned to the SITE ROOT, which makes record sets 1 and 2 request the
	// same URL, and one filter then covers both. Left at Forbidden's built-in list the filter would
	// cover /robots.txt and leave the fourteen homepage results untouched.
	//
	// The cost is real and is stated: given a single -p, Forbidden EXITS if that path does not answer
	// 2xx, and it exits ZERO having written no report. forbiddenIncomplete turns that into an error
	// on the vector rather than a clean result.
	pathSetting := stringifySetting(settings["path"])
	usesPathOverrides := contains(tests, "path-overrides")
	switch {
	case pathSetting != "":
		if usesPathOverrides {
			warnings = append(warnings, "The open page is "+pathSetting+". A result for the home "+
				"page can be the normal home page and not a bypass. Clear \"Page that everyone can open\" "+
				"to filter it out.")
		}
	case usesPathOverrides:
		args = append(args, "-p", forbiddenRootPath)
		skip["path"] = true
	}

	// The soft-403 filter and the accessible-page filter, supplied rather than left to the operator.
	//
	// "initial" is the length of this target's own denial: a variation that comes back the same length
	// as that denial is the denial again, whatever status it carries. "path" is the length of the
	// accessible page: a path override result the same length as it is that page again, which is what
	// turned an untouched /robots.txt into fourteen findings about /admin.
	//
	// The operator's own lengths are ADDED to these rather than replacing them. The two baselines are
	// what make a finding about the URL that was actually requested, which is a correctness property
	// of the section rather than a preference.
	lengths := []string{"initial", "path"}
	for _, item := range strings.Split(stringifySetting(settings["contentLengths"]), ",") {
		item = strings.TrimSpace(item)
		if item == "" || contains(lengths, item) {
			continue
		}
		lengths = append(lengths, item)
	}
	args = append(args, "-l", strings.Join(lengths, ","))

	if force != "" {
		warnings = append(warnings, "Only "+strings.ToUpper(force)+" is tested, because "+
			"\"HTTP method\" is set.")
	}

	args = append(args, bypassSafeExtraHeaders("-H", settings["extraHeaders"], allowWrites, &warnings)...)
	args = append(args, composeVectorSettings(tool, settings, "", skip, &warnings)...)

	// The collaborator default is an EXTERNAL third party, so say so rather than quietly sending
	// requests that name somebody else's domain.
	if usesCollaborator(tests) && strings.TrimSpace(stringifySetting(settings["evil"])) == "" {
		warnings = append(warnings, "Some tests name https://github.com as the callback URL. Set "+
			"your own \"Callback URL\" to see callbacks.")
	}

	args = append(args, "-o", reportPath)
	return args, warnings
}

// forbiddenIncomplete reports that Forbidden gave up before testing anything.
//
// It exits ZERO when it does this, and writes no report, which is byte for byte what a clean scan of
// a target with no bypass looks like. Four of its validation steps end this way, and one of them is
// reachable from a framework default: given a single -p, an accessible path that does not answer 2xx
// stops the whole run.
//
// Only stdout is examined. The report file carries the target's own response bodies, and a target
// that happened to echo one of these sentences back would otherwise mark its own scan as failed.
func forbiddenIncomplete(stdout, report string) string {
	for _, marker := range []string{
		"Inaccessible URL is not valid",
		"Accessible URL is not valid",
		"Accessible URL did not return 2xx HTTP response status code",
		"Evil URL is not valid",
		"Evil URL is being ignored",
	} {
		if strings.Contains(stdout, marker) {
			return "Forbidden stopped before the first test: " + marker + ". This URL was not tested."
		}
	}
	if strings.Contains(stdout, "No test records were created") {
		return "Forbidden sent no requests. Check the selected tests."
	}
	return ""
}

func usesCollaborator(tests []string) bool {
	for _, test := range tests {
		switch test {
		case "host-overrides", "headers", "bearer-auths", "redirects", "parsers":
			return true
		}
	}
	return false
}

// bypassBaselineLength is the length of the original denial response, used to tell a real bypass
// from the same denial served under a different status.
func bypassBaselineLength(value any) (int, bool) {
	text := strings.TrimSpace(stringifySetting(value))
	if text == "" {
		return 0, false
	}
	parsed, err := strconv.Atoi(text)
	if err != nil {
		return 0, false
	}
	return parsed, true
}
