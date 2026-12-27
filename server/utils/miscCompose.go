package utils

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Building the command lines for the Miscellaneous section.

// ComposeUploadBypass builds the command for one marked upload request.
//
// The request is written to a file first, because Upload_Bypass reads a saved proxy request and has
// no way to take one on the command line. Two of its arguments are REQUIRED and the run fails
// without them, so the composer refuses rather than letting the scan error out per target.
func ComposeUploadBypass(v VectorInput, settings map[string]any, reportPath string) ([]string, []string) {
	tool, _ := VectorToolByKey("upload-bypass")
	var warnings []string

	// Checked here as well as at the point the file is written, because a request this function
	// cannot mark is one where every module would report a bypass that never happened. See
	// MarkUploadRequest for what goes wrong without the markers.
	if _, err := MarkUploadRequest(v.RawRequestOverride); err != nil {
		return nil, []string{"This request cannot be tested: " + err.Error()}
	}

	if strings.TrimSpace(stringifySetting(settings["extension"])) == "" {
		return nil, []string{"Set \"Extension to get past the filter\" first, for example php."}
	}

	// It accepts exactly one of these three and cannot judge an upload without one.
	success := strings.TrimSpace(stringifySetting(settings["success"]))
	failure := strings.TrimSpace(stringifySetting(settings["failure"]))
	status := strings.TrimSpace(stringifySetting(settings["statusCode"]))
	chosen := 0
	for _, value := range []string{success, failure, status} {
		if value != "" {
			chosen++
		}
	}
	switch {
	case chosen == 0:
		return nil, []string{"Upload_Bypass cannot see if an upload was accepted. Set the text " +
			"after an accepted upload, the text after a refused upload, or the status code."}
	case chosen > 1:
		warnings = append(warnings, "Only one way to see an accepted upload is used. Clear the "+
			"others to be sure which one.")
	}

	skip := map[string]bool{graphqlEndpointsSetting: true, "detect": true, "exploit": true,
		"antiMalware": true}

	// The scheme travels in the environment because Upload_Bypass has no flag for it: lib/config.py
	// hard-codes protocol = 'https' and format_detector builds its URL as f'{protocol}://{host}{path}'.
	// The image patches that constant to read UPLOAD_BYPASS_PROTOCOL. Passing it per exec rather than
	// editing the file keeps concurrent scans in the shared container from fighting over one global.
	scheme := strings.ToLower(strings.TrimSpace(v.Scheme))
	if scheme != "http" {
		scheme = "https"
	}
	args := []string{"UPLOAD_BYPASS_PROTOCOL=" + scheme, "python",
		"/opt/upload_bypass/upload_bypass.py", "-r", reportPath + ".req"}

	// The mode decides WHAT gets uploaded, and the difference matters more than a flag usually does.
	switch {
	case truthySetting(settings["exploit"]):
		args = append(args, "-e")
		warnings = append(warnings, "Web shells are uploaded. They stay on the target until "+
			"someone removes them, so clean up afterwards.")
	case truthySetting(settings["antiMalware"]):
		args = append(args, "-a")
		warnings = append(warnings, "The EICAR test file is uploaded. The target may notice it.")
	default:
		args = append(args, "-d")
	}

	args = append(args, composeVectorSettings(tool, settings, "", skip, &warnings)...)
	args = append(args, "-o", reportPath)
	return args, warnings
}

// uploadMarkers are the three placeholders Upload_Bypass substitutes into the saved request.
const (
	uploadFilenameMarker = "*filename*"
	uploadDataMarker     = "*data*"
	uploadMimetypeMarker = "*mimetype*"
)

var (
	uploadBoundaryPattern = regexp.MustCompile(`(?i)boundary="?([^";\r\n]+)"?`)
	uploadFilenamePattern = regexp.MustCompile(`(?i)(filename\s*=\s*)("[^"]*"|[^;\r\n]*)`)
	uploadPartTypePattern = regexp.MustCompile(`(?im)^(content-type\s*:\s*)(.*)$`)
	uploadLengthPattern   = regexp.MustCompile(`(?im)^(content-length\s*:\s*)(\d+)\s*$`)
)

// UploadRequestFile renders the raw request Upload_Bypass reads, or "" when it cannot be marked.
func UploadRequestFile(v VectorInput) string {
	marked, err := MarkUploadRequest(v.RawRequestOverride)
	if err != nil {
		return ""
	}
	return marked
}

// MarkUploadRequest rewrites a captured upload into the form Upload_Bypass requires.
//
// This is the difference between the tool working and the tool lying. Its -U instructions say the
// saved request must have the filename replaced with *filename*, the file content with *data* and
// the file's Content-Type with *mimetype*; those are where it substitutes each technique's payload.
//
// Measured on v3.0.9#dev: given an UNMARKED request it substitutes nothing and re-sends the original
// bytes, then compares the response against the success message. The original upload is one the
// operator picked BECAUSE it works, so the response always matches and the tool reports a bypass for
// the first module it tries. Server-side logging during that run showed the same untouched
// filename=pic.jpeg arriving for every request, so every one of those findings was invented. With
// the markers in place the same run sent pic.php (rejected) and then pic.php3 (accepted and written
// to disk), which is a real finding.
//
// Returning an error rather than a best-effort request is deliberate: a run that cannot be marked is
// worse than no run, because it produces confident findings that are all false.
func MarkUploadRequest(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", errors.New("no request is recorded for it. Record the upload with the browser extension")
	}
	request := normaliseRawRequest(raw)

	split := strings.Index(request, "\r\n\r\n")
	if split < 0 {
		return "", errors.New("the recorded request has no body, so it does not upload a file")
	}
	head, body := request[:split], request[split+4:]

	// An operator who marked the request by hand gets it through untouched. Their markers may sit in
	// a body shape this function would not recognise, such as a base64 blob inside JSON.
	if strings.Contains(body, uploadFilenameMarker) && strings.Contains(body, uploadDataMarker) {
		return withContentLength(head, body), nil
	}

	boundary := uploadBoundaryPattern.FindStringSubmatch(head)
	if boundary == nil {
		return "", errors.New("the file was not found in it. Edit the request: put " + uploadFilenameMarker +
			" in place of the file name, " + uploadDataMarker + " in place of the file content and " +
			uploadMimetypeMarker + " in place of its content type")
	}

	delimiter := "--" + boundary[1]
	segments := strings.Split(body, delimiter)
	marked := false
	for i, segment := range segments {
		if !uploadFilenamePattern.MatchString(segment) {
			continue
		}
		headerEnd := strings.Index(segment, "\r\n\r\n")
		if headerEnd < 0 {
			continue
		}
		partHeaders := segment[:headerEnd]

		partHeaders = uploadFilenamePattern.ReplaceAllString(partHeaders,
			`${1}"`+uploadFilenameMarker+`"`)
		if uploadPartTypePattern.MatchString(partHeaders) {
			partHeaders = uploadPartTypePattern.ReplaceAllString(partHeaders,
				"${1}"+uploadMimetypeMarker)
		} else {
			// The tool needs somewhere to put the mimetype each technique wants to try. A capture
			// that never carried one still has to offer the header.
			partHeaders += "\r\nContent-Type: " + uploadMimetypeMarker
		}

		segments[i] = partHeaders + "\r\n\r\n" + uploadDataMarker + "\r\n"
		marked = true
		break
	}
	if !marked {
		return "", errors.New("it does not contain a file. Choose a request that uploads one")
	}

	return withContentLength(head, strings.Join(segments, delimiter)), nil
}

// withContentLength puts the header back in step with the body it describes.
//
// The markers are shorter than the data they replace, and a Content-Length left describing the
// original body makes the server wait for bytes that never arrive.
func withContentLength(head, body string) string {
	if uploadLengthPattern.MatchString(head) {
		head = uploadLengthPattern.ReplaceAllString(head,
			"${1}"+strconv.Itoa(len(body)))
	}
	return head + "\r\n\r\n" + body
}

// normaliseRawRequest gives the request the CRLF line endings a proxy would have written.
//
// The two sources of raw requests in this framework disagree: the manual crawl extension records
// real wire bytes with CRLF, while a request typed into a textarea has LF. Upload_Bypass parses
// headers by splitting on CRLF, so an LF-only request parses as one enormous header line and the
// body is lost.
func normaliseRawRequest(raw string) string {
	unified := strings.ReplaceAll(strings.ReplaceAll(raw, "\r\n", "\n"), "\r", "\n")
	return strings.ReplaceAll(unified, "\n", "\r\n")
}

// jwtScanModes are the modes that need somewhere to send a token.
var jwtScanModes = []struct {
	Setting string
	Mode    string
	Label   string
}{
	{"playbook", "pb", "Standard checks"},
	{"errorFuzz", "er", "Look for errors"},
	{"commonClaims", "cc", "Try common claims"},
	{"allTests", "at", "All checks"},
}

// jwtExploits map a switch to jwt_tool's -X letter.
var jwtExploits = []struct {
	Setting string
	Letter  string
	Label   string
}{
	{"algNone", "a", "no signature"},
	{"nullSignature", "n", "empty signature"},
	{"blankPassword", "b", "empty password"},
	{"psychic", "p", "zero signature"},
	{"spoofJWKS", "s", "own key from a URL"},
	{"keyConfusion", "k", "key confusion"},
	{"injectJWKS", "i", "own key inside the token"},
}

// ComposeJWTTool builds the command for one token. It is a shell script, because jwt_tool takes one mode
// or one attack per start and keeps only the last of several.
func ComposeJWTTool(v VectorInput, settings map[string]any, reportPath string) ([]string, []string) {
	runs, warnings := jwtToolRuns(v, settings)
	if len(runs) == 0 {
		return nil, warnings
	}
	commands := make([]string, len(runs))
	for i, run := range runs {
		commands[i] = strings.Join(quoteAll(run), " ")
	}
	_ = reportPath
	return []string{"-c", strings.Join(commands, "\n")}, warnings
}

// jwtToolRuns is one jwt_tool command for every check that is switched on.
func jwtToolRuns(v VectorInput, settings map[string]any) (runs [][]string, warnings []string) {
	tool, _ := VectorToolByKey("jwt-tool")

	token := strings.TrimSpace(v.RawRequestOverride)
	if token == "" {
		return nil, []string{"This request has no token to test."}
	}

	// -np on every run, always.
	//
	// jwt_tool writes jwtconf.ini on first use with a proxy of 127.0.0.1:8080, which is Burp's default
	// and is nothing at all inside this container. Measured: every run with a target URL died on
	// "[ERROR] ProxyError - check proxy is up" having sent no request, so no forgery was ever tested
	// and the scan looked clean. There is no flag to POINT the proxy somewhere else, only this one to
	// turn it off, so it is not offered as a choice.
	base := []string{"python", "/opt/jwt_tool/jwt_tool.py", "-np", token}
	set := func(key string) string { return strings.TrimSpace(stringifySetting(settings[key])) }
	add := func(args ...string) { runs = append(runs, args) }

	targetURL := set("targetURL")

	var modes, modeLabels []string
	for _, mode := range jwtScanModes {
		if truthySetting(settings[mode.Setting]) {
			modes = append(modes, mode.Mode)
			modeLabels = append(modeLabels, mode.Label)
		}
	}

	// Measured: with a mode selected and no -t, jwt_tool prints "No target secified (-t), cannot scan
	// offline." and stops. Running anyway would burn a scan slot to produce a decode the operator
	// could have had for free, so it refuses and says what is missing.
	if len(modes) > 0 && targetURL == "" {
		return nil, []string{strings.Join(modeLabels, ", ") + " needs a URL that accepts the token. " +
			"Set it first, and a text that only a logged-in user sees."}
	}

	var letters, exploitLabels []string
	for _, exploit := range jwtExploits {
		switch {
		case !truthySetting(settings[exploit.Setting]):
			continue
		case exploit.Setting == "keyConfusion" && set("publicKey") == "":
			// Without one jwt_tool signs with its own public key, which no server accepts.
			warnings = append(warnings, "\"Key confusion\" was left out. It needs the public key of the "+
				"server, which is not set.")
			continue
		case exploit.Setting == "spoofJWKS" && set("jwksURL") == "":
			warnings = append(warnings, "\"URL of your key set\" is empty, so the token points to a key set "+
				"on httpbin.org.")
		}
		letters = append(letters, exploit.Letter)
		exploitLabels = append(exploitLabels, exploit.Label)
	}

	// Measured: -C with no -d, -p or -kf is an argparse error, so jwt_tool prints its usage and exits
	// without touching the token. It uses only one of the three, so each one that is set gets a run.
	crack, verify := truthySetting(settings["crack"]), truthySetting(settings["verify"])
	if crack {
		if set("dictionary")+set("password")+set("keyfile") == "" {
			return nil, []string{"Set a word list, a password or a key file to guess the secret."}
		}
		if alg, _ := describeJWT(token); alg != "" && !strings.HasPrefix(alg, "HS") {
			warnings = append(warnings, "The secret was not guessed, because this token uses "+alg+". Only "+
				"HS256, HS384 and HS512 tokens have one.")
		} else {
			for _, key := range []string{"dictionary", "password", "keyfile"} {
				if set(key) != "" {
					add(append(slices.Clone(base), "-C", tool.Options[key].Flag, set(key))...)
				}
			}
		}
	}
	if verify {
		switch {
		case set("publicKey") != "":
			add(append(slices.Clone(base), "-V", "-pk", set("publicKey"))...)
		case set("jwksFile") != "":
			add(append(slices.Clone(base), "-V", "-jw", set("jwksFile"))...)
		default:
			warnings = append(warnings, "\"Check the RSA signature\" was left out. It needs a public key or "+
				"a key set file.")
		}
	}

	forges := len(modes) > 0 || len(letters) > 0
	if !forges && (crack || verify || len(warnings) > 0) {
		return runs, warnings
	}

	// jwt_tool puts its forgery where it finds a token in the request it is about to send, and stops
	// without sending anything when there is none. The place the token was found in is used unless the
	// operator's own values already hold one.
	request := slices.Clone(base)
	skip := map[string]bool{"crack": true, "dictionary": true, "password": true, "keyfile": true, "verify": true}
	if targetURL != "" && !jwtSettingsHoldToken(settings) {
		cookie, isCookie := strings.CutPrefix(v.TokenPlace, "Cookie: ")
		switch name, before, ok := strings.Cut(cookie, "="); {
		case isCookie && ok:
			request = append(request, "-rc", joinCookies(stringifySetting(settings["cookies"]), name, before+token))
			skip["cookies"] = true
		case !isCookie && v.TokenPlace != "":
			request = append(request, "-rh", v.TokenPlace+token)
		default:
			return nil, []string{"jwt_tool has to know which cookie or header carries the token, and this " +
				"one was not seen in either. Put it in this tool's Cookies setting (name=token) or its " +
				"Header setting (Authorization: Bearer token), then run it again."}
		}
	}
	for _, mode := range jwtScanModes {
		skip[mode.Setting] = true
	}
	for _, exploit := range jwtExploits {
		skip[exploit.Setting] = true
	}
	request = append(request, composeVectorSettings(tool, settings, "", skip, &warnings)...)

	// What separates a finding from a description.
	switch {
	case !forges:
		warnings = append(warnings, "No check is selected, so this scan only shows what the token contains.")
	case targetURL == "":
		warnings = append(warnings, "No URL is set, so the changed tokens ("+
			strings.Join(exploitLabels, ", ")+") are created but not sent. This scan cannot show "+
			"whether the target accepts them.")
	case set("canaryValue") == "":
		warnings = append(warnings, "\"Text that shows the token was accepted\" is empty, so a "+
			"result only means that the page answered. Set a text that only a logged-in user sees.")
	}

	// Without a mode or an attack jwt_tool sends the token as it is. The attacks need that answer too: a
	// URL that refuses the original token refuses every changed one. The modes ask for it themselves.
	if len(modes) == 0 && (!forges || targetURL != "") {
		add(request...)
	}
	for _, mode := range modes {
		add(append(slices.Clone(request), "-M", mode)...)
	}
	for _, letter := range letters {
		add(append(slices.Clone(request), "-X", letter)...)
	}
	return runs, warnings
}

// jwtSettingsHoldToken reports whether the operator already said where the token goes. jwt_tool refuses
// a request with a token in more than one place.
func jwtSettingsHoldToken(settings map[string]any) bool {
	for _, key := range []string{"cookies", "headers", "postData"} {
		for _, value := range settingValues(settings[key]) {
			if jwtInTextPattern.MatchString(value) {
				return true
			}
		}
	}
	return false
}

// ComposePphack builds the command for one GET vector.
func ComposePphack(v VectorInput, settings map[string]any, reportPath string) ([]string, []string) {
	tool, _ := VectorToolByKey("pphack")
	var warnings []string

	// -j because the findings are read as JSON, and the JSON goes to stdout rather than to a file.
	args := []string{"-u", v.TargetURL(), "-j"}

	if truthySetting(settings["exploit"]) {
		warnings = append(warnings, "This scan also runs a script on the page to use each finding.")
	}

	args = append(args, composeVectorSettings(tool, settings, "", nil, &warnings)...)
	_ = reportPath
	return args, warnings
}

// describeUploadRequest is what the picker shows for a candidate, so an operator choosing between two
// uploads to the same endpoint can tell them apart.
func describeUploadRequest(raw string) string {
	if _, err := MarkUploadRequest(raw); err != nil {
		return "cannot be used: " + err.Error()
	}
	if match := uploadFilenamePattern.FindStringSubmatch(normaliseRawRequest(raw)); match != nil {
		name := strings.Trim(match[2], `"`)
		if name != "" && name != uploadFilenameMarker {
			return fmt.Sprintf("uploads %s", name)
		}
	}
	return "ready to test"
}
