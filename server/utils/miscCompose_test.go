package utils

import (
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The Miscellaneous section: Upload_Bypass, jwt_tool and pphack.
//
// Each of the three had a way of finishing with exit code 0 having proved nothing, and two of them
// had a way of finishing with exit code 0 having proved something FALSE. Everything pinned here was
// measured against a lab with a weak upload filter, a JWT endpoint that honours alg:none, and a page
// that merges the query string into an object:
//
//	Upload_Bypass, unmarked request -> "File uploaded successfully with: X.php" while the server
//	                                   logged filename='pic.jpeg' for every request: nothing was
//	                                   mutated and every finding was invented
//	Upload_Bypass, marked request   -> sent pic.php (rejected), then pic.php3 (accepted and written)
//	Upload_Bypass, no TTY           -> OSError [Errno 25] on the first module's response
//	jwt_tool, default config        -> ProxyError against 127.0.0.1:8080, no request ever sent
//	jwt_tool, -M pb without -t      -> "No target secified (-t), cannot scan offline."
//	jwt_tool, -C without -d/-p/-kf  -> argparse usage error, token untouched
//	jwt_tool, -X a without -t       -> forges tokens locally and confirms nothing
//	pphack -j                       -> {"TargetURL":...,"ScanURL":...,"JSEvaluation":...}

// ---------------------------------------------------------------------------
// Upload_Bypass
// ---------------------------------------------------------------------------

const uploadCapture = "POST /upload HTTP/1.1\r\n" +
	"Host: misclab:5000\r\n" +
	"Content-Type: multipart/form-data; boundary=----WebKitFormBoundaryABC\r\n" +
	"Content-Length: 187\r\n" +
	"\r\n" +
	"------WebKitFormBoundaryABC\r\n" +
	"Content-Disposition: form-data; name=\"file\"; filename=\"pic.jpeg\"\r\n" +
	"Content-Type: image/jpeg\r\n" +
	"\r\n" +
	"GIF89a hello\r\n" +
	"------WebKitFormBoundaryABC--\r\n"

// THE test for this tool. Upload_Bypass substitutes each technique's payload into three markers in
// the saved request. Given a request without them it substitutes nothing, re-sends the original
// bytes, and compares the response to the success message the operator configured. The operator
// picked that request BECAUSE it uploads successfully, so the comparison always matches and the tool
// reports a bypass for a file it never altered.
//
// Measured: an unmarked run reported "File uploaded successfully with: YdezwsXRpX.php" while the
// server logged filename='pic.jpeg' for every request it received, and the .php file was never on
// disk. A marked run of the same request sent pic.php (rejected by the filter) and then pic.php3
// (accepted, and present on disk afterwards).
func TestUploadRequestIsMarkedOrRefused(t *testing.T) {
	marked, err := MarkUploadRequest(uploadCapture)
	if err != nil {
		t.Fatalf("a normal multipart upload must be markable: %v", err)
	}

	for _, marker := range []string{uploadFilenameMarker, uploadDataMarker, uploadMimetypeMarker} {
		if !strings.Contains(marked, marker) {
			t.Errorf("%s is missing, so Upload_Bypass would substitute nothing there:\n%s",
				marker, marked)
		}
	}
	if strings.Contains(marked, "pic.jpeg") {
		t.Error("the original filename survived, so the tool would keep uploading it")
	}
	if strings.Contains(marked, "GIF89a hello") {
		t.Error("the original file content survived, so no payload can be substituted in")
	}
	if strings.Contains(marked, "image/jpeg") {
		t.Error("the original mimetype survived, so no mimetype can be tried")
	}

	// The markers are shorter than what they replaced. A Content-Length still describing the original
	// body makes the server wait for bytes that never arrive.
	_, body, _ := strings.Cut(marked, "\r\n\r\n")
	if !strings.Contains(marked, "Content-Length: "+strconv.Itoa(len(body))) {
		t.Errorf("Content-Length was not recomputed for the marked body of %d bytes:\n%s",
			len(body), marked)
	}
}

// A request with no file part cannot be mutated, and running anyway is what produces the invented
// findings above. It has to refuse and say so.
func TestUnmarkableUploadRequestIsRefusedRatherThanGuessed(t *testing.T) {
	cases := map[string]string{
		"a plain JSON POST with no file part": "POST /api HTTP/1.1\r\nHost: x.test\r\n" +
			"Content-Type: application/json\r\n\r\n{\"name\":\"bob\"}",
		"a request with no body at all": "GET /x HTTP/1.1\r\nHost: x.test\r\n\r\n",
		"nothing recorded":              "",
	}

	for name, raw := range cases {
		if _, err := MarkUploadRequest(raw); err == nil {
			t.Errorf("%s must be refused, not scanned: an unmarked run reports a bypass for every "+
				"module without altering anything", name)
		}
	}

	// The composer refuses the same request, so no scan is spent on it.
	v := VectorInput{RawRequestOverride: "GET /x HTTP/1.1\r\nHost: x.test\r\n\r\n"}
	args, warnings := ComposeUploadBypass(v, map[string]any{
		"extension": "php", "success": "ok",
	}, "/tmp/rep")
	if args != nil {
		t.Error("a request that cannot be marked must not be scanned")
	}
	if len(warnings) == 0 {
		t.Error("refusing silently is the failure this section exists to avoid")
	}
}

// An operator who marked the request by hand gets it through untouched: their markers may sit in a
// body shape this code would not recognise, such as a base64 blob inside JSON.
func TestHandMarkedUploadRequestIsLeftAlone(t *testing.T) {
	raw := "POST /api HTTP/1.1\r\nHost: x.test\r\nContent-Type: application/json\r\n\r\n" +
		"{\"name\":\"*filename*\",\"body\":\"*data*\"}"

	marked, err := MarkUploadRequest(raw)
	if err != nil {
		t.Fatalf("a hand-marked request must be accepted: %v", err)
	}
	if !strings.Contains(marked, "*filename*") || !strings.Contains(marked, "*data*") {
		t.Errorf("the operator's own markers were destroyed:\n%s", marked)
	}
}

// Both of these are required by the tool, and it errors out per target without them.
func TestUploadBypassRefusesWithoutTheArgumentsItRequires(t *testing.T) {
	v := VectorInput{RawRequestOverride: uploadCapture}

	if args, warnings := ComposeUploadBypass(v, map[string]any{"success": "ok"}, "/tmp/rep"); args != nil {
		t.Error("without -E there is no forbidden extension to test for")
	} else if len(warnings) == 0 {
		t.Error("it has to say what is missing")
	}

	if args, warnings := ComposeUploadBypass(v, map[string]any{"extension": "php"}, "/tmp/rep"); args != nil {
		t.Error("without a success indicator it cannot tell an accepted upload from a rejected one")
	} else if len(warnings) == 0 {
		t.Error("it has to say what is missing")
	}
}

// The scheme reaches the tool through the environment because it has no flag for it: lib/config.py
// hard-codes protocol = 'https' and only falls back to HTTP when the TLS handshake raises SSLError.
// A host that also serves HTTPS would be scanned on the wrong service without a word.
func TestUploadBypassCarriesTheTargetScheme(t *testing.T) {
	settings := map[string]any{"extension": "php", "success": "ok"}

	http, _ := ComposeUploadBypass(
		VectorInput{RawRequestOverride: uploadCapture, Scheme: "http"}, settings, "/tmp/rep")
	if len(http) == 0 || http[0] != "UPLOAD_BYPASS_PROTOCOL=http" {
		t.Errorf("an http target must be scanned over http: %v", http)
	}

	https, _ := ComposeUploadBypass(
		VectorInput{RawRequestOverride: uploadCapture, Scheme: "https"}, settings, "/tmp/rep")
	if len(https) == 0 || https[0] != "UPLOAD_BYPASS_PROTOCOL=https" {
		t.Errorf("an https target must be scanned over https: %v", https)
	}

	// The env prefix only works because the tool is invoked through env rather than python directly.
	tool, _ := VectorToolByKey("upload-bypass")
	if tool.Binary != "env" {
		t.Errorf("the scheme is passed as an environment variable, so the binary must be env, not %q",
			tool.Binary)
	}
}

// Uploading a web shell leaves executable code on somebody else's server. It is available, because
// proving impact is the point, but it is never what a run does by default.
func TestUploadBypassUploadsHarmlessFilesUnlessToldOtherwise(t *testing.T) {
	v := VectorInput{RawRequestOverride: uploadCapture}
	base := map[string]any{"extension": "php", "success": "ok"}

	args, warnings := ComposeUploadBypass(v, base, "/tmp/rep")
	if !argsContain(args, "-d") {
		t.Errorf("the default must be the harmless sample files: %v", args)
	}
	if argsContain(args, "-e") {
		t.Error("web shells must never be uploaded without being asked for")
	}

	base["exploit"] = true
	args, warnings = ComposeUploadBypass(v, base, "/tmp/rep")
	if !argsContain(args, "-e") {
		t.Errorf("web shell mode was asked for and must be used: %v", args)
	}
	if !warnsAbout(warnings, "Web shells are uploaded") {
		t.Errorf("leaving code on a target has to be said out loud: %v", warnings)
	}
}

// The echoed success message is the trap here. Upload_Bypass prints a "User Options" block before
// every module which repeats the configured message back, so a parser matching "success" anywhere
// invents one finding per module on every run, including runs that found nothing.
func TestUploadBypassEchoIsNotAFinding(t *testing.T) {
	stdout := "\x1b[1mUser Options:\x1b[0m\n" +
		"\U0001F310 Target URL: http://misclab:5000/upload\n" +
		"\U0001F4AC Upload Message: File was uploaded successfully\n" +
		"\U0001F3AE Mode: Detect\n"

	if findings := parseUploadBypassOutput(stdout, "", vectorRow{ID: "v1"}); len(findings) != 0 {
		t.Errorf("the configured message echoed back is not a bypass, got %d findings: %+v",
			len(findings), findings)
	}
}

// The real report, which is what a success actually looks like.
func TestUploadBypassReadsItsReport(t *testing.T) {
	report := "-------------------------------------------------------------------\n" +
		"File uploaded successfully with the extension: b'f08IFtOmKi.php3'\n" +
		"Content-Type: application/x-httpd-php\n" +
		"Upload Location: Not specified\n" +
		"Date & Time: 19.08.2026_15:54:42\n" +
		"Module: polyglot\n"

	findings := parseUploadBypassOutput("", report, vectorRow{ID: "v1", EvidenceURL: "http://x/upload"})
	if len(findings) != 1 {
		t.Fatalf("one accepted file is one finding, got %d", len(findings))
	}
	if findings[0].Payload != "f08IFtOmKi.php3" {
		t.Errorf("the filename that got through is the finding, got %q", findings[0].Payload)
	}
	if findings[0].InjectType != "polyglot" {
		t.Errorf("the technique that worked must be recorded, got %q", findings[0].InjectType)
	}
}

// ---------------------------------------------------------------------------
// jwt_tool
// ---------------------------------------------------------------------------

// jwtArgs is every argument of the commands ComposeJWTTool joins into one script.
func jwtArgs(v VectorInput, settings map[string]any) ([]string, []string) {
	runs, warnings := jwtToolRuns(v, settings)
	return slices.Concat(runs...), warnings
}

// The single worst defect in this section. jwt_tool writes its own config on first run pointing at
// Burp's default proxy, which is nothing inside this container, so EVERY run that sends a request
// died on "[ERROR] ProxyError - check proxy is up" with no request ever leaving. Nothing was tested
// and the scan read as clean.
func TestJWTToolAlwaysDisablesTheProxyItConfiguresForItself(t *testing.T) {
	args, _ := jwtArgs(VectorInput{RawRequestOverride: "a.b.c"}, map[string]any{})
	if !argsContain(args, "-np") {
		t.Fatalf("-np must be on every run or nothing is ever sent: %v", args)
	}

	tool, _ := VectorToolByKey("jwt-tool")
	if _, owned := tool.OwnedFlags["-np"]; !owned {
		t.Error("-np must be framework-owned so it cannot be turned off")
	}
	// -i means "use HTTP for the passed request", NOT "skip TLS verification". Offering it as the
	// latter would quietly downgrade an HTTPS target.
	if _, owned := tool.OwnedFlags["-i"]; !owned {
		t.Error("-i must be owned: it changes the scheme rather than relaxing TLS checks")
	}
	// Both hang a scan forever waiting for input that never comes.
	for _, flag := range []string{"-T", "-I"} {
		if _, owned := tool.OwnedFlags[flag]; !owned {
			t.Errorf("%s is interactive and must be owned", flag)
		}
	}
}

// Measured: with a mode selected and no -t, jwt_tool prints "No target secified (-t), cannot scan
// offline." and stops. The run would look like a scan and be a decode.
func TestJWTScanModesRefuseWithoutSomewhereToSendTokens(t *testing.T) {
	v := VectorInput{RawRequestOverride: "a.b.c"}

	for _, mode := range []string{"playbook", "errorFuzz", "commonClaims", "allTests"} {
		args, warnings := jwtArgs(v, map[string]any{mode: true})
		if args != nil {
			t.Errorf("%s cannot run without a target URL and must be refused", mode)
		}
		if !warnsAbout(warnings, "needs a URL") {
			t.Errorf("%s must say a target URL is what is missing: %v", mode, warnings)
		}
	}

	// With a target it runs.
	v.TokenPlace = "Authorization: Bearer "
	args, _ := jwtArgs(v, map[string]any{
		"playbook": true, "targetURL": "https://x.test/api", "canaryValue": "Welcome",
	})
	if !argsContainPair(args, "-M", "pb") {
		t.Errorf("the playbook mode must be passed once it has a target: %v", args)
	}
}

// Measured: -C with none of -d, -p or -kf is an argparse error. jwt_tool prints its usage and exits
// without touching the token.
func TestJWTCrackRefusesWithNothingToTry(t *testing.T) {
	v := VectorInput{RawRequestOverride: "a.b.c"}

	if args, warnings := jwtArgs(v, map[string]any{"crack": true}); args != nil {
		t.Error("cracking with no wordlist, password or key file is a usage error, not a scan")
	} else if len(warnings) == 0 {
		t.Error("it has to say what is missing")
	}

	args, _ := jwtArgs(v, map[string]any{
		"crack": true, "dictionary": "/wordlists/jwt.txt",
	})
	if !argsContain(args, "-C") {
		t.Errorf("with a wordlist it must run: %v", args)
	}
}

// An exploit run with no target URL forges tokens locally and never sends one. The forged tokens
// print happily and look exactly like success.
func TestJWTOfflineForgeryIsNotReportedAsABypass(t *testing.T) {
	// Real offline output, from `jwt_tool -X a <token>` with no -t.
	stdout := "Original JWT: eyJ0eXAi.eyJsb2dpbi.sig\n\n" +
		"jwttool_1b8a5714 - EXPLOIT: \"alg\":\"none\" - this is an exploit targeting the debug " +
		"feature that allows a token to have no signature\n" +
		"(This will only be valid on unpatched implementations of JWT.)\n" +
		"[+] eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0.eyJsb2dpbiI6InRpY2FycGkifQ.\n"

	row := vectorRow{ID: "v1", RawRequest: sampleJWT}
	for _, f := range parseJWTToolOutput(stdout, "", row) {
		if f.Severity == "critical" || f.Severity == "high" {
			t.Errorf("nothing was sent anywhere, so this cannot be a %s finding: %s",
				f.Severity, f.Evidence)
		}
		if f.Kind != "jwt-observed" {
			t.Errorf("an offline run describes the token, it does not find a bug; got %q", f.Kind)
		}
	}

	// The warning has to say why the run cannot conclude anything.
	_, warnings := jwtArgs(VectorInput{RawRequestOverride: "a.b.c"},
		map[string]any{"algNone": true})
	if !warnsAbout(warnings, "not sent") {
		t.Errorf("an offline exploit run must say the forgeries go nowhere: %v", warnings)
	}
}

// The confirmed case: the canary line comes first, then the line naming what was sent.
func TestJWTAcceptedForgeryNeedsTheCanary(t *testing.T) {
	confirmed := "[+] FOUND \"Welcome\" in response:\n" +
		"jwttool_49bb89f6db37e98dee6cd9f04fe1d70b Exploit: \"alg\":\"none\" Response Code: 200, 14 bytes\n"

	findings := parseJWTToolOutput(confirmed, "", vectorRow{ID: "v1", RawRequest: sampleJWT})
	if len(findings) != 1 || findings[0].Kind != "jwt-accepted-forgery" {
		t.Fatalf("a canary hit is authentication bypass, got %+v", findings)
	}
	if findings[0].Severity != "critical" {
		t.Errorf("an accepted forgery is critical, got %q", findings[0].Severity)
	}

	// The same run WITHOUT a canary prints only the response line, which is identical whether the
	// forgery was accepted or the endpoint answers 2xx to everything.
	unconfirmed := "jwttool_68e6790b Exploit: \"alg\":\"none\" Response Code: 200, 14 bytes\n" +
		"jwttool_a4fe07ad Exploit: \"alg\":\"None\" Response Code: 200, 14 bytes\n"

	findings = parseJWTToolOutput(unconfirmed, "", vectorRow{ID: "v1", RawRequest: sampleJWT})
	if len(findings) != 1 {
		t.Fatalf("two indistinguishable results are one uncertain finding, got %d: %+v",
			len(findings), findings)
	}
	if findings[0].Kind != "jwt-forgery-not-rejected" {
		t.Errorf("without a canary this is not a confirmed bypass, got %q", findings[0].Kind)
	}
	if findings[0].Severity == "critical" {
		t.Error("an unconfirmed result must not be reported at the same severity as a confirmed one")
	}
	if !strings.Contains(findings[0].Confidence, "Text that shows the token was accepted") {
		t.Error("it has to say what would turn this into a real answer")
	}

	// A rejected forgery is not a finding at all.
	rejected := "jwttool_d7e4b881 Injected kid claim Response Code: 401, 12 bytes\n"
	for _, f := range parseJWTToolOutput(rejected, "", vectorRow{ID: "v1"}) {
		if f.Kind != "jwt-observed" {
			t.Errorf("a 401 means the forgery was refused, got %q", f.Kind)
		}
	}
}

// Measured: "[+] secret is the CORRECT key!". None of the obvious guesses ("cracked", "key found")
// appear anywhere in that line.
func TestJWTCrackedSecretIsRead(t *testing.T) {
	stdout := "[+] secret is the CORRECT key!\n" +
		"You can tamper/fuzz the token contents (-T/-I) and sign it using:\n"

	findings := parseJWTToolOutput(stdout, "", vectorRow{ID: "v1", RawRequest: sampleJWT})
	if len(findings) != 1 || findings[0].Kind != "jwt-weak-secret" {
		t.Fatalf("a recovered signing key is the strongest result this tool produces, got %+v", findings)
	}
	if findings[0].Payload != "secret" {
		t.Errorf("the key itself must be recorded, got %q", findings[0].Payload)
	}
}

// The standard checks send the person's own token five times, and the target has to accept it. Real
// output against a server that refuses every changed token.
const jwtPlaybookOutput = "[+] FOUND \"Welcome back\" in response:\n" +
	"jwttool_3fc39894b71df60c8d510b285ed57c72 Sending token Response Code: 200, 87 bytes\n" +
	"Running prescan checks...\n" +
	"[+] FOUND \"Welcome back\" in response:\n" +
	"jwttool_3fc39894b71df60c8d510b285ed57c72 Prescan: original token Response Code: 200, 87 bytes\n" +
	"jwttool_3847ace496ee5bf4faf4a5e14bf70c4a Prescan: no token Response Code: 401, 84 bytes\n" +
	"jwttool_7ae23938bf043effa23fc0b182a296ab Prescan: Broken signature Response Code: 401, 84 bytes\n" +
	"[+] FOUND \"Welcome back\" in response:\n" +
	"jwttool_3fc39894b71df60c8d510b285ed57c72 Prescan: repeat original token Response Code: 200, 87 bytes\n" +
	"LAUNCHING SCAN: JWT Attack Playbook\n" +
	"jwttool_7ae23938bf043effa23fc0b182a296ab Broken signature Response Code: 401, 84 bytes\n" +
	"[+] FOUND \"Welcome back\" in response:\n" +
	"jwttool_3fc39894b71df60c8d510b285ed57c72 Persistence check 1 (should always be valid) Response Code: 200, 87 bytes\n" +
	"Testing HS256 token against common JWT secrets (jwt-common.txt)\n" +
	"[-] Key not in dictionary\n" +
	"jwttool_44caec3b41604695c4c4b4689f0aac39 Exploit: \"alg\":\"none\" (-X a) Response Code: 401, 84 bytes\n"

func TestJWTTheOwnTokenIsNoForgery(t *testing.T) {
	row := vectorRow{ID: "v1", RawRequest: sampleJWT, LooksFor: "Welcome back"}
	findings := parseJWTToolOutput(jwtPlaybookOutput, "", row)
	if len(findings) != 1 || findings[0].Kind != "jwt-observed" {
		t.Fatalf("the target refused every changed token, so nothing was found: %+v", findings)
	}
	if !strings.Contains(findings[0].Evidence, "does not contain the secret") {
		t.Errorf("the word list was tried and it does not say so: %s", findings[0].Evidence)
	}
	if why := jwtInconclusive(jwtPlaybookOutput, row); why != "" {
		t.Errorf("a finished test was called untested: %s", why)
	}

	accepts := strings.Replace(jwtPlaybookOutput, "jwttool_44caec3b41604695c4c4b4689f0aac39 Exploit: "+
		"\"alg\":\"none\" (-X a) Response Code: 401", "[+] FOUND \"Welcome back\" in response:\n"+
		"jwttool_44caec3b41604695c4c4b4689f0aac39 Exploit: \"alg\":\"none\" (-X a) Response Code: 200", 1)
	findings = parseJWTToolOutput(accepts, "", row)
	if len(findings) != 1 || findings[0].Kind != "jwt-accepted-forgery" ||
		findings[0].Payload != `Exploit: "alg":"none"` {
		t.Errorf("only the token without a signature was accepted: %+v", findings)
	}
}

// A target that skips the signature takes every changed token, and that is one hole.
func TestJWTAnUncheckedSignatureIsOneFinding(t *testing.T) {
	stdout := strings.ReplaceAll(jwtPlaybookOutput, "jwttool_7ae23938bf043effa23fc0b182a296ab",
		"[+] FOUND \"Welcome back\" in response:\njwttool_7ae23938bf043effa23fc0b182a296ab")
	stdout = strings.ReplaceAll(stdout, "jwttool_44caec3b41604695c4c4b4689f0aac39",
		"[+] FOUND \"Welcome back\" in response:\njwttool_44caec3b41604695c4c4b4689f0aac39")
	findings := parseJWTToolOutput(stdout, "", vectorRow{ID: "v1", RawRequest: sampleJWT, LooksFor: "Welcome back"})
	if len(findings) != 1 || findings[0].Payload != jwtBrokenSignature || findings[0].Severity != "critical" {
		t.Errorf("%+v", findings)
	}
}

// What a run needs before "nothing found" means anything.
func TestJWTRunsThatProveNothing(t *testing.T) {
	refused := "jwttool_1 Sending token Response Code: 401, 84 bytes\n" +
		"jwttool_2 Exploit: \"alg\":\"none\" Response Code: 401, 84 bytes\n"
	public := "[+] FOUND \"Welcome\" in response:\n" +
		"jwttool_1 Prescan: original token Response Code: 200, 9 bytes\n" +
		"[+] FOUND \"Welcome\" in response:\n" +
		"jwttool_2 Prescan: no token Response Code: 200, 9 bytes\n" +
		"[+] FOUND \"Welcome\" in response:\n" +
		"jwttool_3 Exploit: \"alg\":\"none\" (-X a) Response Code: 200, 9 bytes\n"
	for _, tc := range []struct{ name, stdout, looksFor, want string }{
		{"the token has expired", refused, "Welcome", "original token"},
		{"the token has expired and no text is set", refused, "", "refuses the original token"},
		{"the text is on the public page", public, "Welcome", "without a token too"},
	} {
		row := vectorRow{ID: "v1", RawRequest: sampleJWT, LooksFor: tc.looksFor}
		if why := jwtInconclusive(tc.stdout, row); !strings.Contains(why, tc.want) {
			t.Errorf("%s: %q", tc.name, why)
		}
		for _, f := range parseJWTToolOutput(tc.stdout, "", row) {
			if f.Kind != "jwt-observed" {
				t.Errorf("%s, and it still reports %s", tc.name, f.Kind)
			}
		}
	}
	for stdout, want := range map[string]string{
		"No dictionary file loaded\n":                       "word list",
		"[-] File not found\n":                              "public key",
		"Original JWT: x\n[-] Key not in dictionary\n":      "ok",
		"[+] FOUND \"Welcome\" in response:\njwttool_1 a\n": "ok",
	} {
		why := jwtToolIncomplete(stdout, "")
		if (why == "") != (want == "ok") || want != "ok" && !strings.Contains(why, want) {
			t.Errorf("%q: %q", stdout, why)
		}
	}
}

func TestJWTLongCrackedSecretIsRead(t *testing.T) {
	stdout := "[+] CORRECT key found:\nyour-256-bit-secret-that-is-long\n" +
		"You can tamper/fuzz the token contents (-T/-I) and sign it using:\n"
	findings := parseJWTToolOutput(stdout, "", vectorRow{ID: "v1", RawRequest: sampleJWT})
	if len(findings) != 1 || findings[0].Payload != "your-256-bit-secret-that-is-long" {
		t.Errorf("%+v", findings)
	}
}

// jwt_tool keeps only the last -M and the last -X, so each of them needs a run of its own.
func TestJWTEveryTickedAttackGetsItsOwnRun(t *testing.T) {
	v := VectorInput{RawRequestOverride: sampleJWT, TokenPlace: "Authorization: Bearer "}
	runs, warnings := jwtToolRuns(v, map[string]any{"targetURL": "http://shop.lab.test/", "canaryValue": "hi",
		"playbook": true, "errorFuzz": true, "algNone": true, "nullSignature": true, "crack": true,
		"password": "secret", "dictionary": "/app/wordlists/a.txt"})
	var got []string
	for _, run := range runs {
		var modes []string
		for i, arg := range run {
			if slices.Contains([]string{"-M", "-X", "-p", "-d"}, arg) {
				modes = append(modes, arg+" "+run[i+1])
			}
		}
		if len(modes) > 1 {
			t.Errorf("jwt_tool ignores all but one of %v", modes)
		}
		got = append(got, strings.Join(modes, ""))
	}
	for _, want := range []string{"-p secret", "-d /app/wordlists/a.txt", "-M pb", "-M er", "-X a", "-X n"} {
		if !slices.Contains(got, want) {
			t.Errorf("%s never runs: %v", want, got)
		}
	}
	if len(warnings) > 0 {
		t.Error(warnings)
	}
	args, _ := ComposeJWTTool(v, map[string]any{"targetURL": "http://shop.lab.test/", "algNone": true,
		"canaryValue": "it's; id"}, "")
	if len(args) != 2 || args[0] != "-c" || !strings.Contains(args[1], `'it'\''s; id'`) {
		t.Errorf("the settings are not quoted for the shell: %q", args)
	}

	// Without the public key jwt_tool stops at a question, and nothing is tested.
	args, warnings = ComposeJWTTool(v, map[string]any{"targetURL": "http://shop.lab.test/", "keyConfusion": true}, "")
	if args != nil || !warnsAbout(warnings, "public key") {
		t.Errorf("%q %v", args, warnings)
	}
}

// ---------------------------------------------------------------------------
// pphack
// ---------------------------------------------------------------------------

// pphack marshals its own struct without JSON tags, so the keys are Go field names. Guessing
// url/payload/gadget unmarshals to an empty struct and every result is dropped, which turns a
// vulnerable target into a clean one.
func TestPphackReadsItsRealFieldNames(t *testing.T) {
	stdout := `{"TargetURL":"http://misclab:5000/?foo=bar",` +
		`"ScanURL":"http://misclab:5000/?__proto__[xreyrw]=xreyrw",` +
		`"JSEvaluation":"1|2|3"}`

	findings := parsePphackOutput(stdout, "", vectorRow{ID: "v1", InsertionPoint: "query"})
	if len(findings) != 1 {
		t.Fatalf("the measured output line must produce a finding, got %d", len(findings))
	}
	if findings[0].URL != "http://misclab:5000/?foo=bar" {
		t.Errorf("TargetURL is the page, got %q", findings[0].URL)
	}
	if !strings.Contains(findings[0].Payload, "__proto__") {
		t.Errorf("ScanURL is what proved it, got %q", findings[0].Payload)
	}
	if findings[0].InjectType != "1|2|3" {
		t.Errorf("JSEvaluation is what was read back off the prototype, got %q", findings[0].InjectType)
	}
	// A clean run prints its banner and nothing else.
	if len(parsePphackOutput("banner only\n", "", vectorRow{ID: "v1"})) != 0 {
		t.Error("no JSON means nothing was found")
	}
}

// Client-side prototype pollution is polluted through the URL and read by the page's own JavaScript.
// A body never reaches that sink, so scanning one spends requests on something that cannot fire.
func TestPphackTakesGETVectorsOnly(t *testing.T) {
	tool, ok := VectorToolByKey("pphack")
	if !ok {
		t.Fatal("pphack is not registered")
	}
	for _, point := range tool.InsertionPoints {
		if point != "query" && point != "path" {
			t.Errorf("%s does not reach a client-side sink", point)
		}
	}
	for _, point := range []string{"body", "cookie", "header"} {
		if tool.SkipReason(point) == "" {
			t.Errorf("a %s vector must be skipped with a reason, not silently tested", point)
		}
	}
}

// Every tool in the section has to be reachable and belong to it.
func TestMiscSectionIsRegistered(t *testing.T) {
	for _, key := range []string{"upload-bypass", "jwt-tool", "pphack"} {
		tool, ok := VectorToolByKey(key)
		if !ok {
			t.Fatalf("%s is not registered", key)
		}
		if tool.Category != "misc" {
			t.Errorf("%s belongs in misc, not %s", key, tool.Category)
		}
		if tool.Limitation == "" {
			t.Errorf("%s must say what it cannot do", key)
		}
	}

	// The three take three different kinds of target, which is the whole shape of this section.
	upload, _ := VectorToolByKey("upload-bypass")
	if upload.RowSource == nil {
		t.Error("Upload_Bypass takes the requests the operator marked as uploads")
	}
	if _, ok := upload.Options[graphqlEndpointsSetting]; !ok {
		t.Error("Upload_Bypass needs a Targets tab to mark uploads on")
	}
	jwt, _ := VectorToolByKey("jwt-tool")
	if jwt.RowSource == nil {
		t.Error("jwt_tool finds its own tokens rather than being given targets")
	}
	pphack, _ := VectorToolByKey("pphack")
	if pphack.RowSource == nil {
		t.Error("pphack takes the GET attack vectors")
	}

	found := false
	for _, category := range VectorCategories {
		if category.Key == "misc" {
			found = true
		}
	}
	if !found {
		t.Error("the misc category must be listed or the section never renders")
	}
}

const sampleJWT = "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJsb2dpbiI6InRpY2FycGkifQ.bsSwqj2c2uI9n7"

func warnsAbout(warnings []string, phrase string) bool {
	for _, w := range warnings {
		if strings.Contains(w, phrase) {
			return true
		}
	}
	return false
}

// jwt_tool replaces a token that is already in the request it sends. Without one it stops, and the run
// used to end as a note about the token on an application that accepts alg:none.
func TestJWTToolIsToldWhereTheTokenGoes(t *testing.T) {
	settings := map[string]any{"algNone": true, "targetURL": "http://app.example.com/profile", "canaryValue": "hi"}
	compose := func(place string, extra map[string]any) ([]string, []string) {
		all := map[string]any{}
		for _, from := range []map[string]any{settings, extra} {
			for key, value := range from {
				all[key] = value
			}
		}
		return jwtArgs(VectorInput{RawRequestOverride: sampleJWT, TokenPlace: place}, all)
	}

	if args, _ := compose("Cookie: session=", nil); !argsContainPair(args, "-rc", "session="+sampleJWT) {
		t.Errorf("a token from a cookie goes back into that cookie: %v", args)
	}
	if args, _ := compose("Cookie: session=", map[string]any{"cookies": "csrf=1; session=old"}); !argsContainPair(args, "-rc", "csrf=1; session="+sampleJWT) {
		t.Errorf("the operator's other cookies are kept: %v", args)
	}
	if args, _ := compose("Authorization: Bearer ", nil); !argsContainPair(args, "-rh", "Authorization: Bearer "+sampleJWT) {
		t.Errorf("a token from a header goes back into that header: %v", args)
	}
	args, _ := compose("Cookie: session=", map[string]any{"headers": "X-Token: " + sampleJWT})
	if argsContain(args, "-rc") || !argsContainPair(args, "-rh", "X-Token: "+sampleJWT) {
		t.Errorf("a token the operator placed must be the only one: %v", args)
	}
	if args, warnings := compose("", nil); args != nil || !warnsAbout(warnings, "Cookies setting") {
		t.Errorf("an unknown place is refused with what to do: %v %v", args, warnings)
	}
}

func TestJWTPlaceIsReadFromTheRequestTheTokenCameFrom(t *testing.T) {
	for blob, want := range map[string]string{
		`{"Accept":"*/*","Cookie":"a=b; session=` + sampleJWT + `; c=d"}`:                   "Cookie: session=",
		`{"authorization":"Bearer ` + sampleJWT + `"}`:                                      "authorization: Bearer ",
		"GET / HTTP/1.1\r\nHost: app.example.com\r\nX-Auth: " + sampleJWT + "\r\n\r\n":      "X-Auth: ",
		"GET / HTTP/1.1\nHost: app.example.com\nCookie: a=b; session=" + sampleJWT + "\n\n": "Cookie: session=",
		`{"Cookie":["a=b","session=` + sampleJWT + `"]}`:                                    "Cookie: session=",
		"POST / HTTP/1.1\nHost: app.example.com\n\ntoken=" + sampleJWT:                      "",
	} {
		if got := jwtPlaceIn(blob, sampleJWT); got != want {
			t.Errorf("%q: got %q, want %q", blob, got, want)
		}
	}
}

func TestJWTRunThatSentNothingIsUntested(t *testing.T) {
	stopped := "\x1b[31m[-] No substitution occurred - check that a token is included in a cookie/header in the request\x1b[0m\n"
	if got := jwtToolIncomplete(stopped, ""); !strings.Contains(got, "sent nothing") {
		t.Errorf("a run that sent no token is not a result: %q", got)
	}
	if got := jwtToolIncomplete("jwttool_68e6790b Exploit: \"alg\":\"none\" Response Code: 401, 14 bytes\n", ""); got != "" {
		t.Errorf("a refused forgery is a result: %q", got)
	}
}

// The forgery goes to the address in the settings, so that is the address of the finding.
func TestAnAcceptedForgeryNamesWhereItWasSent(t *testing.T) {
	row := vectorRow{ID: "v1", RawRequest: sampleJWT, SentTo: "http://app.example.com/profile"}
	stdout := "[+] FOUND \"hi\" in response:\njwttool_49bb89f6 Exploit: \"alg\":\"none\" Response Code: 200, 14 bytes\n"
	if got := parseJWTToolOutput(stdout, "", row); len(got) != 1 || got[0].URL != row.SentTo {
		t.Errorf("got %+v", got)
	}
}

func TestJWTCrackRunIsNotCalledADecode(t *testing.T) {
	_, warnings := jwtArgs(VectorInput{RawRequestOverride: sampleJWT},
		map[string]any{"crack": true, "password": "secret"})
	if warnsAbout(warnings, "only decodes") {
		t.Errorf("a crack run was described as one that does nothing: %v", warnings)
	}
}

// pphack exits 0 and prints nothing for a clean page and for a page it never loaded.
func TestPphackThatLoadedNoPageIsUntested(t *testing.T) {
	for stdout, want := range map[string]string{
		"banner only\n": "",
		"[page error] http://app.example.com/?a=1: page load error net::ERR_CONNECTION_REFUSED\n": "ERR_CONNECTION_REFUSED",
		"[\x1b[35mFTL\x1b[0m] error starting browser: chrome failed to start\n":                   "did not start",
	} {
		if got := pphackIncomplete(stdout, ""); (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("%q: got %q", stdout, got)
		}
	}
}
