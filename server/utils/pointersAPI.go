package utils

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"

	"ars0n-framework-v2-server/utils/triage"
)

// THE POINTER LAYER. Several evidence sources in, one ranked list of "spend an hour here" out.
//
// A POINTER IS NOT A FINDING. A finding says "this is vulnerable". A pointer says "there is
// evidence this vector MAY be vulnerable to this attack class, so it is worth testing deeply", and
// it names WHICH tool to point at it. It exists because the framework ships 31 confirmation
// scanners and sqlmap alone spends around 1690 requests on ONE vector: nobody can run everything
// on everything, so something has to choose, and the choice has to be explainable.
//
// =================================================================================================
// THE RULE THIS FILE IS BUILT AROUND: ABSENCE OF A POINTER IS NOT ABSENCE OF RISK
// =================================================================================================
//
// MEASURED on the engaged corpus, 2026-09-18: 1764 reflection probe rows, of which 34 are
// reflected_observed, 16 are not_reflected, and 1714 are unknown (1555 is_credential, 110 error,
// 49 probe_refused). A screen that lists 34 pointers and says nothing else invites the reading
// "the other vectors are fine", which is false and is exactly the false negative this layer exists
// to prevent. So Coverage is returned on EVERY response, never behind a filter and never behind a
// toggle, and it is computed over the WHOLE corpus.
//
// THE COUNTS ARE COMPUTED BEFORE THE FILTER IS APPLIED, for the same reason. This was caught in
// review once already on the reflection panel: "0 blocked while filtered to XSS High is not a fact
// about the target". So `count` is the filtered list length, `total` is the corpus, and every map
// under `counts` is over everything.
//
// NOTHING IS RE-DERIVED HERE. The XSS grade comes from XSSCandidateGrade, the evidence ranking from
// EvidenceRank, the delivery half of severity from ReflectionInsertionPointDeliverable and
// FindingDeliveryNote, the unproven-payload gate from triageUnprovenFidelity, and the attack class
// vocabulary from triage.ClassID. A second copy of any of them is how this codebase got two screens
// disagreeing about the same row.

// ---------------------------------------------------------------------------------------------
// Vocabulary
// ---------------------------------------------------------------------------------------------

// The three sources that can produce a pointer today. Carried on every pointer, because the
// operator cannot judge a pointer without knowing where it came from.
const (
	// PointerSourceReflection is the reflection probe: vector_reflection_probes.
	PointerSourceReflection = "reflection_probe"
	// PointerSourceFinding is a vector_findings row a tool wrote on an earlier scan.
	PointerSourceFinding = "vector_finding"
	// PointerSourceTriage is a triage_verdicts row, written by the Investigate triage run.
	//
	// WHETHER THIS SOURCE HAS ANYTHING TO SAY IS A FACT ABOUT THE DATA, never a claim made here.
	// PointerTriageCoverage derives it from triage_runs and triage_verdicts and says so on every
	// response. This comment used to read "empty today: the triage runner is built and not yet
	// wired", and it stayed that way after the runner was wired, which is how a screen comes to
	// tell an operator with real verdicts that their triage results do not exist. A sentence that
	// has to be edited when the system changes is a sentence that will be wrong, and wrong here
	// means a false negative.
	PointerSourceTriage = "triage_verdict"
	// PointerSourceAuthz is the authorization model joined to the stored corpus: the IDOR candidate
	// collector (CollectIDORCandidates) and the forbidden_to_do cells of authz_role_action_matrix.
	//
	// IT IS DELIBERATELY ABSENT FROM PointerSourceOrder. That order drives the coverage headline and
	// the forced-zero source rows, so a fourth source there would change the headline on every target
	// that has no authorization model at all, which is exactly the "behave as today" invariant this
	// feature must not break. A pointer from this source still filters and counts by its own Source
	// value like any other, it just does not appear in the ordered source vocabulary.
	PointerSourceAuthz = "authz_model"
)

// Pointer strength NAMES THE EVIDENCE rather than grading it on an invented scale.
//
// "delta_checked" against "passive_echo" is a fact about what was done. "high" against "low" would
// be this file's opinion, and the operator cannot audit an opinion. The order is EvidenceRank's,
// which is the one ranking in the codebase, so these labels cannot drift away from the sort.
const (
	PointerStrengthDeltaChecked  = "delta_checked"  // EvidenceRank 5
	PointerStrengthToolReported  = "tool_reported"  // EvidenceRank 4
	PointerStrengthProbeObserved = "probe_observed" // EvidenceRank 3
	PointerStrengthPriorFinding  = "prior_finding"  // EvidenceRank 2
	PointerStrengthPassiveEcho   = "passive_echo"   // EvidenceRank 1
	PointerStrengthUnattributed  = "unattributed"   // EvidenceRank 0
)

// PointerStrengthOrder is the strength vocabulary most-worth-an-hour first, as data, so the client
// reads the order rather than re-typing it.
func PointerStrengthOrder() []string {
	return []string{
		PointerStrengthDeltaChecked, PointerStrengthToolReported, PointerStrengthProbeObserved,
		PointerStrengthPriorFinding, PointerStrengthPassiveEcho, PointerStrengthUnattributed,
	}
}

// PointerSourceOrder is the source vocabulary, as data.
func PointerSourceOrder() []string {
	return []string{PointerSourceReflection, PointerSourceFinding, PointerSourceTriage}
}

// pointerStrengthFor turns an EvidenceRank into its label. An unknown rank falls to unattributed
// rather than to the top, because a rank nobody assigned is not evidence anybody checked.
func pointerStrengthFor(rank int) string {
	switch rank {
	case 5:
		return PointerStrengthDeltaChecked
	case 4:
		return PointerStrengthToolReported
	case 3:
		return PointerStrengthProbeObserved
	case 2:
		return PointerStrengthPriorFinding
	case 1:
		return PointerStrengthPassiveEcho
	}
	return PointerStrengthUnattributed
}

// pointerStrengthWhy is the one-sentence account of what that strength means. It is the honest half
// of the ranking: a delta-checked hit showed the payload CHANGED something, a bare signature match
// showed a string is present and that string may have been in the baseline all along.
func pointerStrengthWhy(rank int) string {
	switch rank {
	case 5:
		return "The framework sent a test value and compared the response with a normal one, so the value " +
			"changed something."
	case 4:
		return "A scanner reported it after a comparison of its own, which cannot be checked here."
	case 3:
		return "The framework sent a test value but had no normal response to compare with, so all this " +
			"shows is that a text was in the response."
	case 2:
		return "A tool reported this attack vector in an earlier scan. That is a lead, not a measurement of " +
			"the application today."
	case 1:
		return "The value was in a response that the crawl had saved. Nothing dangerous was sent, so it is " +
			"not known whether the application encodes it."
	}
	return "There is no record of where this came from, so it is hard to repeat."
}

// ---------------------------------------------------------------------------------------------
// Attack classes
// ---------------------------------------------------------------------------------------------

// FOUR CLASSES HAVE NO triage.ClassID and are spelled here: the triage catalogue models injection
// and its neighbours, and secret exposure, access control and request smuggling are not
// injections. They are NOT dropped for that. A dropped pointer is the false negative this whole
// layer exists to prevent, so they carry their own name, and a tool nobody has mapped still becomes
// a pointer under pointerClassUnclassified with its tool name kept.
const (
	pointerClassSecret        = "SECRET"
	pointerClassAccessBypass  = "ACCESS-BYPASS"
	pointerClassSmuggling     = "SMUGGLING"
	pointerClassUnclassified  = "UNCLASSIFIED"
	pointerClassLabelUnmapped = "Unclassified: this tool has no attack class yet"
	pointerNoToolReason       = "No tool here confirms this kind of problem, so the next step is a hand review of the " +
		"request and the response."
	// IDOR (object level) is an authorization class, not an injection, so like SECRET, ACCESS-BYPASS
	// and SMUGGLING it carries its own name here rather than a triage.ClassID.
	//
	// IDOR IS KEPT DISTINCT FROM ACCESS-BYPASS ON PURPOSE. ACCESS-BYPASS is a refused path (a 4xx)
	// reached by forcing the request through a bypass set, which is nomore403's job. IDOR is an
	// ALLOWED request whose object id belongs to another identity. They are different bugs with
	// different next steps, and merging them would point the operator at the wrong tool.
	pointerClassIDOR = "IDOR"
)

// pointerToolClass maps the tool that wrote a vector_findings row to the attack class a pointer
// from it belongs to.
//
// THE CLASS NAMES ARE triage.ClassID's, not this file's. One vocabulary across the three sources is
// what lets the operator filter "show me everything that says SQL" and get the reflection rows, the
// prior findings and the triage verdicts in one list.
var pointerToolClass = map[string]string{
	// XSS. dalfox is split by kind in pointerClassForFinding, because its A findings are DOM and
	// its V and R are not.
	"xssfuzz": triage.ClassXSSReflected.String(),
	"domdig":  triage.ClassXSSDOM.String(),
	"pphack":  triage.ClassPPClient.String(),
	// Injection.
	"sqlmap":       triage.ClassSQL.String(),
	"ghauri":       triage.ClassSQL.String(),
	"sqlidetector": triage.ClassSQL.String(),
	"commix":       triage.ClassCMDI.String(),
	"sstimap":      triage.ClassSSTI.String(),
	"tinja":        triage.ClassSSTI.String(),
	// File and path.
	"lfimap":  triage.ClassLFI.String(),
	"lfihunt": triage.ClassLFI.String(),
	// Cache.
	"wcvs":      triage.ClassCache.String(),
	"cacheboom": triage.ClassCache.String(),
	// GraphQL.
	"graphql-cop":  triage.ClassGraphQL.String(),
	"clairvoyance": triage.ClassGraphQL.String(),
	"graphw00f":    triage.ClassGraphQL.String(),
	// Secret exposure.
	"mantra":       pointerClassSecret,
	"trufflehog":   pointerClassSecret,
	"snallygaster": pointerClassSecret,
	"git-dumper":   pointerClassSecret,
	"gittools":     pointerClassSecret,
	// Access control.
	"nomore403": pointerClassAccessBypass,
	"forbidden": pointerClassAccessBypass,
	// Smuggling.
	"smugglex":   pointerClassSmuggling,
	"http2smugl": pointerClassSmuggling,
	// SSRF.
	"ssrfmap":    triage.ClassSSRF.String(),
	"recollapse": triage.ClassSSRF.String(),
}

// pointerClassLabels is the human name per class, for a list the operator reads rather than parses.
var pointerClassLabels = map[string]string{
	triage.ClassXSSReflected.String(): "Reflected XSS",
	triage.ClassXSSDOM.String():       "DOM XSS",
	triage.ClassXSSStored.String():    "Stored XSS",
	triage.ClassSQL.String():          "SQL injection",
	triage.ClassNoSQL.String():        "NoSQL injection",
	triage.ClassCMDI.String():         "Command injection",
	triage.ClassSSTI.String():         "Server side template injection",
	triage.ClassCSTI.String():         "Client side template injection",
	triage.ClassLFI.String():          "Local file inclusion",
	triage.ClassRFI.String():          "Remote file inclusion",
	triage.ClassTraversal.String():    "Path traversal",
	triage.ClassXXE.String():          "XML external entity",
	triage.ClassSSRF.String():         "Server side request forgery",
	triage.ClassRedirect.String():     "Open redirect",
	triage.ClassCRLF.String():         "CRLF injection",
	triage.ClassHostHeader.String():   "Host header attack",
	triage.ClassCache.String():        "Web cache poisoning",
	triage.ClassPPServer.String():     "Server side prototype pollution",
	triage.ClassPPClient.String():     "Client side prototype pollution",
	triage.ClassDeser.String():        "Insecure deserialization",
	triage.ClassMassAssign.String():   "Mass assignment",
	triage.ClassHPP.String():          "HTTP parameter pollution",
	triage.ClassGraphQL.String():      "GraphQL abuse",
	// THE CLASSES ADDED AFTER THIS MAP WAS WRITTEN. It was built when the triage layer shipped
	// ten classes and was not touched as it grew to nineteen, so ELI, CORS and ORM-LEAK rendered
	// as their bare token with nothing under it. TestEveryRegisteredTriageClassNamesALabelAndANextStep
	// walks the registry rather than this map, so the next class to register fails the build
	// instead of shipping a nameless card.
	triage.ClassELI.String():     "Expression language injection",
	triage.ClassCORS.String():    "CORS misconfiguration",
	triage.ClassORMLeak.String(): "ORM leak",
	pointerClassSecret:           "Exposed secret",
	pointerClassAccessBypass:     "Access control bypass",
	pointerClassSmuggling:        "Request smuggling",
	pointerClassIDOR:             "Insecure direct object reference",
	pointerClassUnclassified:     pointerClassLabelUnmapped,
}

// pointerClassLabel names a class, falling back to the class id itself rather than to blank: a row
// with no label still has to be readable.
func pointerClassLabel(class string) string {
	if label, ok := pointerClassLabels[class]; ok {
		return label
	}
	return class
}

// pointerClassForFinding decides which attack class a prior finding points at.
//
// dalfox is keyed on kind because its four types are not one class: an A finding is a static
// source-to-sink path in JavaScript, which is DOM XSS, while V and R are reflection. Sending an A
// to the reflected bucket would point the operator at dalfox again instead of at a browser.
func pointerClassForFinding(tool, kind string) string {
	t := strings.ToLower(strings.TrimSpace(tool))
	if t == "dalfox" {
		if strings.TrimSpace(kind) == "A" {
			return triage.ClassXSSDOM.String()
		}
		return triage.ClassXSSReflected.String()
	}
	if t == "nuclei-dast" || t == "nuclei" {
		k := strings.ToLower(strings.TrimSpace(kind))
		switch {
		case strings.Contains(k, "redirect"):
			return triage.ClassRedirect.String()
		case strings.Contains(k, "ssrf"):
			return triage.ClassSSRF.String()
		case strings.Contains(k, "xss"):
			return triage.ClassXSSReflected.String()
		case strings.Contains(k, "sql"):
			return triage.ClassSQL.String()
		}
		return pointerClassUnclassified
	}
	if class, ok := pointerToolClass[t]; ok {
		return class
	}
	return pointerClassUnclassified
}

// pointerVectorURL is the last-resort URL for a pointer whose source row carries none.
//
// A POINTER WITH NO URL IS NOT ACTIONABLE. One real row on the measured corpus has it: an xssfuzz
// finding stored with an empty url column on a vector whose evidence_url was also null, so the
// operator got "spend an hour here" with no here. The vector's own scheme, domain and path are
// always populated, so they are composed rather than left blank. The composition is a URL, not a
// request: it carries no query string and no payload, and the reproduction on the detail endpoint
// is where the real bytes are.
func pointerVectorURL(scheme, domain, path string) string {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return ""
	}
	scheme = strings.TrimSpace(scheme)
	if scheme == "" {
		scheme = "https"
	}
	path = strings.TrimSpace(path)
	if path == "" {
		path = "/"
	}
	return scheme + "://" + domain + path
}

// THE URL PROVENANCE VOCABULARY. A URL on this screen is either bytes somebody recorded or bytes
// this file assembled, and the two look identical in a text box.
const (
	// PointerURLFromProbe is the active reflection probe's own request URL. Captured.
	PointerURLFromProbe = "probe_request_url"
	// PointerURLFromTool is the URL the tool stored on its finding. Captured.
	PointerURLFromTool = "tool_reported_url"
	// PointerURLFromVector is attack_vectors.evidence_url, the URL the crawl recorded. Captured.
	PointerURLFromVector = "vector_evidence_url"
	// PointerURLComposed is scheme + domain + path, assembled here because no source row had one.
	PointerURLComposed = "composed_from_vector"
	// PointerURLNone is no URL at all, which is a pointer nobody can act on and has to say so.
	PointerURLNone = "none"

	pointerComposedURLNote = "This URL was built from the scheme, domain and path of the attack vector, because no URL " +
		"was recorded. It shows you where to look. Nobody sent exactly this request, and it has no " +
		"query string and no payload."
	pointerNoURLNote = "No URL was recorded and the attack vector has no host to build one from, so this pointer " +
		"names a kind of attack but not a place. Read the captured request of the attack vector."
)

// pointerURLWithOrigin picks the most captured URL available and SAYS which one it picked.
//
// The order is captured-before-composed, and within captured it is row-before-vector: the row's own
// URL is the request the evidence came from, while the vector's evidence_url is the request the
// crawl happened to record. The composition is the last resort and is labelled as one.
func pointerURLWithOrigin(rowURL, rowOrigin, vectorEvidenceURL, scheme, domain, path string) (string, string, string) {
	if u := strings.TrimSpace(rowURL); u != "" {
		return u, rowOrigin, ""
	}
	if u := strings.TrimSpace(vectorEvidenceURL); u != "" {
		return u, PointerURLFromVector, ""
	}
	if u := pointerVectorURL(scheme, domain, path); u != "" {
		return u, PointerURLComposed, pointerComposedURLNote
	}
	return "", PointerURLNone, pointerNoURLNote
}

// pointerReflectionURL is pointerURLWithOrigin with the passive rule in front of it.
//
// THE PROBE URL BELONGS TO THE ACTIVE PASS ONLY. vector_reflection_probes is keyed
// (vector_id, parameter), so the passive pass overwrites status, evidence and detail on a row whose
// probe_url and canary still hold an EARLIER ACTIVE ATTEMPT's values. MEASURED on the engaged
// corpus: 19 of the 34 passive rows carry a probe_url containing a canary such as
// rs0nR4f657925<>"'rs0nE, and all 34 carry a stale canary column. Handing either to the operator
// beside passive evidence shows them a request that was never sent for what they are reading, so a
// passive pointer never sees probe_url and never sees canary.
func pointerReflectionURL(evidenceSource, probeURL, vectorEvidenceURL, scheme, domain, path string) (string, string, string) {
	if evidenceSource == "passive" {
		return pointerURLWithOrigin("", "", vectorEvidenceURL, scheme, domain, path)
	}
	return pointerURLWithOrigin(probeURL, PointerURLFromProbe, vectorEvidenceURL, scheme, domain, path)
}

// pointerClassVictimDelivered names the classes where DELIVERY is part of severity at all.
//
// THE RULE IS NOT THIS FILE'S INVENTION and gating the wrong classes is an overclaim in the other
// direction. vectorExplain.go's findingVictimDelivered comment states it: everything outside the
// XSS family is exploited by the attacker sending their OWN request, so a cookie or body vector is
// exactly as reachable as a query one and there is no gate to apply.
//
// THIS WAS MEASURED WRONG FIRST. Without it, ReflectionInsertionPointDeliverable was asked about
// every class, so an exposed credential in env.js came back deliverable:false and was ranked below
// an equally strong pointer "an attacker can trigger with a link", which is a category error: a
// secret in a JavaScript bundle is read by fetching the file.
func pointerClassVictimDelivered(class string) bool {
	switch class {
	case triage.ClassXSSReflected.String(), triage.ClassXSSDOM.String(),
		triage.ClassXSSStored.String(), triage.ClassCSTI.String(), triage.ClassPPClient.String():
		return true
	}
	// IDOR is NOT listed above on purpose. It is exploited by the attacker sending their OWN
	// authenticated request, exactly like SQL or SECRET, so delivery is never a gate on it and
	// ReflectionInsertionPointDeliverable (an XSS insertion-point rule) must not be applied to it:
	// an id carried in a cookie is still fully attacker-controlled. It falls through here.
	return false
}

// pointerDeliverable answers "can an attacker put a value here" for the class that is actually
// being pointed at, which is the only question the delivery gate was written to answer.
func pointerDeliverable(class, insertionPoint string) bool {
	if !pointerClassVictimDelivered(class) {
		return true
	}
	return ReflectionInsertionPointDeliverable(insertionPoint)
}

// pointerDeliveryNote is FindingDeliveryNote with the class gate in front of it, so a note about
// cookies the victim's browser sets never lands on a server side class.
func pointerDeliveryNote(class, tool, insertionPoint string) string {
	if !pointerClassVictimDelivered(class) {
		return ""
	}
	return FindingDeliveryNote(tool, insertionPoint)
}

// pointerNextTool is the WHICH TOOL half of a pointer. A pointer that does not name the next move
// is a sentence, not an instruction.
//
// =================================================================================================
// declared IS THE VERDICT'S OWN TriageLabel.Tools AND IT OUTRANKS THE SWITCH
// =================================================================================================
//
// The switch below is a static guess made once per class. TriageLabel.Tools is what the classifier
// decided for THIS verdict from what it actually saw: ssti.go picks its tool list off the engine it
// fingerprinted, redirect.go off whether the redirect was header or body, xssreflected.go off the
// encoder the reflection survived. Reading the label first is the difference between "SSTI, so run
// sstimap" and "this looked like Jinja2, so run tinja".
//
// THE SWITCH WAS ALSO STALE, WHICH IS THE OTHER HALF. It was written when this layer shipped ten
// classes. It ships nineteen, and CRLF, DESER, CORS, HOSTHDR, HPP and ORM-LEAK were none of the
// ten: every one of them fell to the default arm, so the first positive any of them produced
// rendered a card with no next step on it. The stale entries are filled in below from each class's
// own declared Tools, and the registry-walking test is what stops the list going stale again.
//
// AN EMPTY LIST IS NOT AN ANSWER. HPP declares Tools: []string{} and DESER declares nil on every
// verdict they emit, which is the class saying it has nothing to add, not the class naming no
// tool. The switch answers for them.
func pointerNextTool(class string, declared []string) (string, string) {
	if tool, reason := pointerToolFromLabel(declared); tool != "" {
		return tool, reason
	}
	switch class {
	case triage.ClassXSSReflected.String():
		return "dalfox", "Dalfox tries to get the value into a place where it can run and reports where it landed."
	case triage.ClassXSSDOM.String():
		return "domdig", "domdig loads the page in a real browser. Checks that only read responses cannot see a DOM " +
			"sink."
	case triage.ClassXSSStored.String():
		return "dalfox", "Dalfox, because the value can appear on another page than the one that took it. Turn on its " +
			"stored XSS mode."
	case triage.ClassSQL.String():
		return "sqlmap", "sqlmap confirms the injection. It sends around 1690 requests for one attack vector, so run " +
			"it where it matters."
	case triage.ClassNoSQL.String():
		return "sqlmap", "sqlmap is the only tool here that tests NoSQL operators. Give it one parameter."
	case triage.ClassCMDI.String():
		return "commix", "Commix can tell the output of a command from a delay with another cause. A text match in " +
			"the response cannot."
	case triage.ClassSSTI.String():
		return "sstimap", "SSTImap finds out which template engine it is before it reports an injection. That is what " +
			"turns a suspicious calculation in the response into a finding."
	case triage.ClassCSTI.String():
		return "sstimap", "domdig loads the page in a real browser and sees whether its template evaluates an " +
			"expression. A plain request cannot show that."
	case triage.ClassLFI.String(), triage.ClassRFI.String(), triage.ClassTraversal.String():
		return "lfimap", "LFImap sends the path traversal and wrapper payloads that fit this insertion point."
	case triage.ClassCache.String():
		return "wcvs", "WCVS finds out which parts of a request belong to the cache key of an endpoint, so give it " +
			"this one URL."
	case triage.ClassRedirect.String():
		return "nuclei-dast", "nuclei DAST detects open redirects here. REcollapse comes after it, once there is a finding."
	case triage.ClassSSRF.String():
		return "ssrfmap", "SSRFmap needs a request that makes the server fetch something, and this pointer says that " +
			"this may be one."
	case triage.ClassGraphQL.String():
		return "graphql-cop", "graphql-cop checks this endpoint for open introspection and batching."
	case triage.ClassPPClient.String():
		return "pphack", "pphack opens the page in a real browser and checks whether a crafted URL changes the " +
			"prototype."
	case triage.ClassELI.String():
		return "nuclei-dast", "nuclei DAST has the tests for expression languages, and you already know which parameter to " +
			"test."
	case triage.ClassCRLF.String():
		return "nuclei", "nuclei is the tool here that detects header injection."
	case triage.ClassHostHeader.String():
		return "nuclei", "nuclei sends the headers that applications use for routing. That shows whether a Host " +
			"header that is repeated in the page can also poison a password reset."
	case triage.ClassCORS.String():
		return "nuclei", "nuclei checks which origins are accepted, including null and a domain that only ends like " +
			"the real one. One request does not cover these."
	case triage.ClassPPServer.String():
		return "", "No tool here tests server side prototype pollution, so the next step is a hand review. A " +
			"polluted property already changed a later response. What that is worth depends on which " +
			"code uses the property."
	case triage.ClassHPP.String():
		return "", "No scanner can decide this, so the next step is a hand review: find out which of the " +
			"repeated parameters the application uses. It is a finding only when that is not the one " +
			"that the front end checked."
	case triage.ClassDeser.String():
		return "", "No tool here sends a deserialization payload, and sending one blindly is an attempt to run " +
			"code on a server that you do not know. The next step is a hand review of the format that " +
			"was found, before you send anything else."
	case triage.ClassORMLeak.String():
		return "", "No tool here detects an ORM leak, so the next step is a hand review. Send the request that " +
			"worked again with Replay (replay_request), add __startswith to the leaked column and find " +
			"its value one character at a time with a binary search. Do not use __regex, because its " +
			"payload can hang the server."
	case pointerClassAccessBypass:
		return "nomore403", "nomore403 repeats the refused request with many changes, and checks whether a page with " +
			"another status is still the refusal."
	case pointerClassSmuggling:
		return "smugglex", "smugglex can tell a desync from a timeout. Taking a timeout for a desync is the usual " +
			"mistake with request smuggling."
	case pointerClassSecret:
		return "", "You confirm a secret by reading it and using it, not with another scanner. The evidence is " +
			"in the body of the response."
	case pointerClassIDOR:
		return "", "No scanner can decide who owns an object, so this is a hand review. Send exactly this " +
			"request again with the session of a second account. If the object of the first account " +
			"comes back, that is the finding. If you get an empty body, a 403 or only data of the second " +
			"account, the access check works."
	}
	return "", pointerNoToolReason
}

// triagePointerLabelTools reads Tools off a stored triage_verdicts.label, or returns nil.
//
// The column is JSONB written by RecordTriageVerdicts from triage.TriageLabel, so the shape is
// this codebase's own. It is still decoded defensively: this read is on the pointer path, which
// runs over every verdict of every run, and a row this function panicked on would take the whole
// list with it.
func triagePointerLabelTools(label string) []string {
	if strings.TrimSpace(label) == "" {
		return nil
	}
	var l triage.TriageLabel
	if err := json.Unmarshal([]byte(label), &l); err != nil {
		return nil
	}
	return l.Tools
}

// pointerToolFromLabel turns a verdict's own declared tool list into the card's next step.
//
// It returns an empty tool for an empty, nil or all-blank list, which is the common case: most
// classes declare Tools only on the verdicts where they identified something specific, and a
// declaration of nothing must not be mistaken for a declaration that there is nothing to run.
func pointerToolFromLabel(declared []string) (string, string) {
	tools := make([]string, 0, len(declared))
	for _, t := range declared {
		if t = strings.TrimSpace(t); t != "" {
			tools = append(tools, t)
		}
	}
	if len(tools) == 0 {
		return "", ""
	}
	if len(tools) == 1 {
		return tools[0], fmt.Sprintf("%s. The result of this check names it for what it saw here.", tools[0])
	}
	return tools[0], fmt.Sprintf("%s first, then %s. The result of this check names them for what it saw here.",
		tools[0], strings.Join(tools[1:], ", "))
}

// ---------------------------------------------------------------------------------------------
// The pointer
// ---------------------------------------------------------------------------------------------

// Pointer is one "spend an hour here", with enough on it to judge without opening anything else.
type Pointer struct {
	// ID is "<source>:<row uuid>" and is what the detail endpoint resolves. It is built from the
	// source row's own primary key rather than from a hash of the content, so it survives a
	// re-render and cannot collide across sources.
	ID     string `json:"id"`
	Source string `json:"source"`
	// SourceDetail names the run or the tool inside that source, because "reflection_probe" alone
	// does not tell the operator whether a request was sent.
	SourceDetail string `json:"source_detail"`

	AttackClass      string `json:"attack_class"`
	AttackClassLabel string `json:"attack_class_label"`

	// Grade is the SOURCE's own grade, carried unchanged. For a reflection row it is
	// XSSCandidateGrade's answer, for a prior finding it is the tool's severity, for a triage
	// verdict it is triage's grade. GradeSource says which, so two grades in one list cannot be
	// mistaken for one scale.
	Grade       string `json:"grade"`
	GradeSource string `json:"grade_source"`

	Strength     string `json:"strength"`
	StrengthRank int    `json:"strength_rank"`
	DeltaChecked bool   `json:"delta_checked"`

	// Rank is the 1-based position in the FULL ranked list, assigned before any filter runs, so a
	// filtered view still shows where a pointer sits among everything.
	Rank      int    `json:"rank"`
	WhyRanked string `json:"why_ranked"`

	VectorID string `json:"vector_id"`
	Method   string `json:"method"`
	URL      string `json:"url"`
	// URLOrigin says whether the URL above was CAPTURED or COMPOSED, and a reproduction built from
	// a composed URL that silently claims to be the real request is how an operator wastes an hour.
	// URLNote is the sentence version, set only when there is something to warn about.
	URLOrigin      string `json:"url_origin"`
	URLNote        string `json:"url_note,omitempty"`
	Domain         string `json:"domain"`
	Path           string `json:"path"`
	InsertionPoint string `json:"insertion_point"`
	Parameter      string `json:"parameter"`
	// SlotKey is the triage addressing scheme's key. Empty for the two sources that predate it.
	SlotKey string `json:"slot_key"`

	// Rule is what fired, named so the operator can disagree with it.
	Rule string `json:"rule"`
	// Evidence is what came back. A snippet, never the whole response: the detail endpoint carries
	// the bytes.
	Evidence    string `json:"evidence"`
	HTTPStatus  int    `json:"http_status"`
	ContentType string `json:"content_type"`

	Deliverable  bool   `json:"deliverable"`
	DeliveryNote string `json:"delivery_note,omitempty"`

	NextTool       string `json:"next_tool"`
	NextToolReason string `json:"next_tool_reason"`

	DetailURL string `json:"detail_url"`

	// severity is the source's own severity word, used only to break ties inside a strength band.
	// Not serialised: Grade already carries it for the sources that have one, and a second severity
	// field is a second thing to disagree.
	severity string
	// rowID is the source row's primary key, kept so the detail endpoint can fetch the bytes
	// without re-parsing ID.
	rowID string
	// authzCandidate is the IDOR candidate behind an authz IDOR pointer, stashed so the detail
	// endpoint renders from the deterministic join already computed in this same request rather than
	// scanning the corpus a second time. Nil on every other pointer. Not serialised.
	authzCandidate *IDORCandidate
}

// pointerSeverityWeight orders severities inside one strength band. An unrecognised word sorts last
// rather than first: a severity nobody assigned is not a claim of urgency.
func pointerSeverityWeight(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 5
	case "high", XSSCandidateHigh:
		return 4
	case XSSCandidateChain:
		return 3
	case "medium", XSSCandidateLow:
		return 2
	case "low":
		return 1
	}
	return 0
}

// rankPointers sorts most-worth-an-hour first and stamps Rank and WhyRanked.
//
// THE SORT IS EvidenceRank FIRST, always. A delta-checked native hit outranks a bare signature
// match whatever severity word the signature carried, because severity is a claim about impact IF
// TRUE and strength is how likely it is to be true at all. Severity only breaks ties inside a band.
// The last two keys make the order total: a ranking that changes between two identical requests is
// a ranking nobody can cite.
func rankPointers(pointers []Pointer) {
	sort.SliceStable(pointers, func(i, j int) bool {
		a, b := pointers[i], pointers[j]
		if a.StrengthRank != b.StrengthRank {
			return a.StrengthRank > b.StrengthRank
		}
		wa, wb := pointerSeverityWeight(a.severity), pointerSeverityWeight(b.severity)
		if wa != wb {
			return wa > wb
		}
		// A pointer an attacker can trigger with a link is worth more of an hour than one that
		// needs a chain demonstrated first. The same rule the XSS grade uses, applied to every class.
		if a.Deliverable != b.Deliverable {
			return a.Deliverable
		}
		if a.AttackClass != b.AttackClass {
			return a.AttackClass < b.AttackClass
		}
		return a.ID < b.ID
	})
	for i := range pointers {
		pointers[i].Rank = i + 1
		pointers[i].WhyRanked = pointerWhyRanked(pointers[i], len(pointers))
	}
}

// pointerWhyRanked is the short field that makes the order auditable. A ranking nobody can explain
// is a ranking nobody trusts.
func pointerWhyRanked(p Pointer, total int) string {
	parts := []string{fmt.Sprintf("%d of %d.", p.Rank, total), pointerStrengthWhy(p.StrengthRank)}
	if strings.TrimSpace(p.severity) != "" && pointerSeverityWeight(p.severity) > 0 {
		parts = append(parts, fmt.Sprintf("Its source rates it %s, which decides the order among equally strong pointers.",
			strings.ToLower(strings.TrimSpace(p.severity))))
	}
	if !p.Deliverable {
		parts = append(parts, "An equally strong pointer that works with a link ranks higher.")
	}
	return strings.Join(parts, " ")
}

// ---------------------------------------------------------------------------------------------
// The attack path
// ---------------------------------------------------------------------------------------------

// PointerAttackPath is how attacker-controlled input reaches the sink, and what happens next.
type PointerAttackPath struct {
	// Entry is where the attacker puts the value.
	Entry string `json:"entry"`
	// Reaches is what the evidence shows happening to it.
	Reaches string `json:"reaches"`
	// Deliverable is the half of severity that is not execution: can an attacker put the value there.
	Deliverable  bool   `json:"deliverable"`
	DeliveryNote string `json:"delivery_note,omitempty"`
	// PossibleAttacks is what an attacker could do next IF the class confirms. Conditional on
	// purpose: this is a pointer, and stating it as a consequence would make it a finding.
	PossibleAttacks []string `json:"possible_attacks"`
	// Next names the tool with the vector already selected for it.
	Next PointerNextStep `json:"next"`
}

// PointerNextStep carries the tool AND the selection, so the operator does not re-find the vector.
type PointerNextStep struct {
	Tool           string `json:"tool"`
	Reason         string `json:"reason"`
	VectorID       string `json:"vector_id"`
	InsertionPoint string `json:"insertion_point"`
	Parameter      string `json:"parameter"`
}

// pointerPossibleAttacks is what the class buys an attacker if it confirms. One line each, phrased
// as a conditional, because nothing here has been confirmed.
func pointerPossibleAttacks(class string, deliverable bool) []string {
	var out []string
	switch class {
	case triage.ClassXSSReflected.String(), triage.ClassXSSDOM.String(),
		triage.ClassXSSStored.String(), triage.ClassCSTI.String(), triage.ClassPPClient.String():
		out = []string{
			"Run a script in the victim's browser on this site: steal the session if the cookie can be " +
				"read, or act as the victim if it cannot.",
			"Take over the account, if the page lets a user change the email address or the password.",
		}
		if !deliverable {
			out = append(out, "Nothing, until you show how an attacker sets this value for the victim.")
		}
	case triage.ClassSQL.String(), triage.ClassNoSQL.String():
		out = []string{
			"Read data that the account should not see, starting with the table that this endpoint uses.",
			"Run a second statement, or read and write files, if the database driver allows it. That can " +
				"make the finding critical.",
		}
	case triage.ClassCMDI.String():
		out = []string{"Run commands on the host and use the credentials that are stored there."}
	case triage.ClassSSTI.String():
		out = []string{
			"Evaluate template code. On most engines that means running code, once you know which engine " +
				"it is.",
			"Read the configuration of the application from the template, before you try to run code.",
		}
	case triage.ClassLFI.String(), triage.ClassRFI.String(), triage.ClassTraversal.String():
		out = []string{
			"Read any file that the process can read. In a container that is usually the environment and " +
				"the mounted secrets.",
			"Run code, if a log file or an uploaded file can be included.",
		}
	case triage.ClassSSRF.String():
		out = []string{
			"Send requests from inside the network. The metadata service of the cloud is the first thing " +
				"to try.",
			"Reach internal services that have no sign-in, because nobody was meant to reach them.",
		}
	case triage.ClassRedirect.String():
		out = []string{
			"Phish for passwords with a link to the real domain, or steal tokens if an OAuth " +
				"redirect_uri accepts this host.",
		}
	case triage.ClassCache.String():
		out = []string{"Serve a poisoned page to every other user of the cache. A bug that affects only you then " +
			"affects everyone."}
	case pointerClassSecret:
		out = []string{
			"Use the credential with the service that issued it. How much damage that does depends on " +
				"that service and not on this host.",
		}
	case pointerClassAccessBypass:
		out = []string{"Reach the page that was refused, with an account that should not have access."}
	case pointerClassSmuggling:
		out = []string{"Change the requests of other users who share the same connection to the server. That can " +
			"hit everyone behind that front end."}
	case pointerClassIDOR:
		out = []string{
			"Read the object of another user by swapping the id in the request, starting with any " +
				"personal data in this response.",
			"Change or delete that object, if a request that writes accepts the same id. That gives " +
				"control over the record.",
		}
	default:
		out = []string{"There is no list for this kind of attack yet. Read the request and the response."}
	}
	return out
}

// pointerAttackPath assembles the path. The delivery half REUSES the framework's one copy:
// ReflectionInsertionPointDeliverable answers whether an attacker can put the value there, and
// FindingDeliveryNote names the chain when they cannot.
//
// FindingDeliveryNote IS CALLED WITH THE TOOL THIS POINTER RECOMMENDS, not with a placeholder. That
// is the honest reading of the gate: the note describes what a finding from THAT tool at THIS
// insertion point would and would not mean, and the tool being recommended is exactly the tool
// whose finding the operator will read next. For a class whose findings are not victim-delivered
// the note is empty, which is the same answer that file gives everywhere else.
func pointerAttackPath(p Pointer) PointerAttackPath {
	deliverable := pointerDeliverable(p.AttackClass, p.InsertionPoint)
	note := pointerDeliveryNote(p.AttackClass, p.NextTool, p.InsertionPoint)

	named := strings.TrimSpace(p.Parameter)
	if named == "" {
		named = strings.TrimSpace(p.SlotKey)
	}
	entry := "The insertion point is not recorded. An attacker controls a value"
	if where := strings.TrimSpace(p.InsertionPoint); where != "" {
		entry = fmt.Sprintf("An attacker controls the %s value", where)
	}
	if named != "" {
		entry += " " + named
	}
	if address := firstNonEmpty(p.URL, p.Path); address != "" {
		entry += fmt.Sprintf(" on %s %s.", strings.ToUpper(firstNonEmpty(p.Method, "GET")), address)
	} else {
		entry += " on the attack vector below."
	}
	// A composed URL in a sentence about what the attacker controls reads as a captured request,
	// and an operator who spends an hour reproducing an inferred URL has been misled by this file.
	switch p.URLOrigin {
	case PointerURLComposed:
		entry += " This URL was built from the attack vector and not taken from a request."
	case PointerURLNone:
		entry += " No URL was recorded for it."
	}

	reaches := strings.TrimSpace(p.Rule)
	if ct := strings.TrimSpace(p.ContentType); ct != "" {
		reaches += fmt.Sprintf(" The response was of type %s.", ct)
	}

	return PointerAttackPath{
		Entry:           entry,
		Reaches:         strings.TrimSpace(reaches),
		Deliverable:     deliverable,
		DeliveryNote:    note,
		PossibleAttacks: pointerPossibleAttacks(p.AttackClass, deliverable),
		Next: PointerNextStep{
			Tool: p.NextTool, Reason: p.NextToolReason, VectorID: p.VectorID,
			InsertionPoint: p.InsertionPoint, Parameter: p.Parameter,
		},
	}
}

// ---------------------------------------------------------------------------------------------
// Coverage: what is NOT in the pointer list, and why
// ---------------------------------------------------------------------------------------------

// PointerCoverage is returned on EVERY response and is never filtered. See the file header: 1714 of
// 1764 probe rows on the measured corpus are unknown, and a list of 34 pointers with no denominator
// beside it reads as "the rest are fine".
type PointerCoverage struct {
	Vectors    PointerVectorCoverage     `json:"vectors"`
	Reflection PointerReflectionCoverage `json:"reflection"`
	Findings   PointerFindingCoverage    `json:"findings"`
	Triage     PointerTriageCoverage     `json:"triage"`
	Authz      PointerAuthzCoverage      `json:"authz"`
	// Headline is the one sentence the card shows beside the count.
	Headline string `json:"headline"`
}

// PointerVectorCoverage is the denominator in the unit the operator selects for a scan.
//
// THE THREE NUMBERS ARE NOT "TESTED" AND "UNTESTED", and the first version of this struct was.
// It counted a vector as examined whenever it carried any reflection_status at all, which reported
// 218 examined and 0 unexamined on a corpus where 186 vectors have no conclusion of any kind: they
// carry is_credential, error or probe_refused, which are records of NOT having measured. That is
// the exact false clean this file exists to prevent, arriving through the coverage block.
// THE SECOND THING THIS STRUCT GOT WRONG, and the reason ConcludedBy exists: Concluded and Unknown
// were derived from reflectionGradeCountsDetailed ALONE. Two vectors on the measured corpus carry a
// tool's finding and a reflection_status of error, so they graded xss_unknown and were counted
// among the 186 "no conclusion from any source" while a tool had already reported a finding on
// them. A vector carrying a pointer is by definition concluded by SOME source, so the headline
// sentence was false. It erred safe, and a coverage number nobody can reconcile is still a coverage
// number nobody trusts.
type PointerVectorCoverage struct {
	Total int `json:"total"`
	// WithPointer is how many distinct vectors IN THIS CORPUS carry at least one pointer.
	WithPointer int `json:"with_pointer"`
	// Concluded is the UNION: how many vectors any source reached an actual claim about, either way.
	Concluded int `json:"concluded"`
	// Unknown is Total minus Concluded: how many vectors nothing has concluded anything about.
	// NOT CLEAN.
	Unknown int `json:"unknown"`
	// ConcludedBySource says WHICH SOURCE concluded what. The reflection entry is every vector the
	// probe reached a grade on, negatives included, because a measured negative is a conclusion.
	// The other entries are vectors carrying a pointer from that source. THE ENTRIES OVERLAP and do
	// not sum to Concluded: two sources can conclude about one vector, and Concluded is the union.
	ConcludedBySource map[string]int `json:"concluded_by_source"`
	// PointersWithoutVector is how many pointers name no vector at all. MEASURED: 7 of the 9
	// finding pointers here, from mantra, trufflehog and nomore403, which store a URL and no
	// vector. They are in the list and in no vector denominator, so without this the headline's
	// arithmetic cannot be reconciled by the operator reading it.
	PointersWithoutVector int `json:"pointers_without_vector"`
	// PointersOffCorpus is how many pointers name a vector that is not in this target's live
	// corpus, which is what a deleted vector with a surviving finding looks like.
	PointersOffCorpus int `json:"pointers_off_corpus"`
	// ByGrade is the vector-level grade breakdown, from the server's own derivation.
	ByGrade map[string]int `json:"by_grade"`
}

// PointerReflectionCoverage is the probe corpus, whole.
type PointerReflectionCoverage struct {
	ProbeRows int            `json:"probe_rows"`
	ByStatus  map[string]int `json:"by_status"`
	ByGrade   map[string]int `json:"by_grade"`
	// Unknown is every row that is neither a candidate nor a measured negative. NOT KNOWING IS NOT
	// CLEAN, so this sits beside the pointers rather than being folded into them.
	Unknown         int            `json:"unknown"`
	UnknownByReason map[string]int `json:"unknown_by_reason"`
	RunStatus       string         `json:"run_status"`
}

// PointerFindingCoverage says how a large stored finding count became a small pointer count.
type PointerFindingCoverage struct {
	Rows            int `json:"rows"`
	Pointers        int `json:"pointers"`
	ExcludedCanary  int `json:"excluded_canary"`
	ExcludedDismiss int `json:"excluded_dismissed"`
	// CanaryHost is the host the exclusion matched on, so the operator can check it against the
	// oracle they actually run rather than against a literal in this file.
	CanaryHost string `json:"canary_host"`
	// RowsByTool and CanaryByTool are the exclusion PER TOOL. The exclusion is large enough
	// (390 of 415 on the measured corpus) that "trust me" is not an acceptable account of it, and
	// per tool is the resolution at which an operator can see that dalfox is 223 of 223 control
	// while mantra is 0 of 17 and therefore entirely about their target.
	RowsByTool   map[string]int `json:"rows_by_tool"`
	CanaryByTool map[string]int `json:"canary_by_tool"`
	// CanaryUncheckable counts findings with no URL from any source, so the control filter could
	// not be applied to them at all. NOT KNOWING IS NOT CLEAN and it is not a silent drop either:
	// they are kept as pointers and counted here.
	CanaryUncheckable int `json:"canary_uncheckable"`
	// Note names the canary exclusion in words, because it is large and surprising.
	Note string `json:"note"`
}

// PointerTriageCoverage says what the triage source contributed, DERIVED ENTIRELY FROM THE ROWS.
//
// EVERY FIELD HERE IS A COUNT OR A COLUMN, and Status and Note are computed from them by
// triageCoverageStatus and triageCoverageNote at the moment the collector returns. Nothing in this
// struct states what the triage runner is or is not. That is not a style rule: this struct used to
// carry the sentence "the triage runner is built and not yet wired", and it kept saying so on
// every target with no run of its own long after the runner was wired and probing. An operator who
// reads that decides not to press the button, and never sees the verdicts the runner would have
// produced. That is a false negative shipped by a comment.
//
// A ZERO STILL NEEDS A REASON BESIDE IT. "0 triage pointers" is produced by six different
// situations: the tables could not be read, no run was ever started, a run is still going, a run
// was cancelled, a run ended in an error, or a run finished and concluded nothing positive. Only
// the last is anything like a clean, and Status names which one it is.
type PointerTriageCoverage struct {
	RunID string `json:"run_id"`
	// Status is DERIVED by triageCoverageStatus from the fields below. See the vocabulary under it.
	Status string `json:"status"`
	// RunStatus is triage_runs.status exactly as the runner wrote it: running, completed, cancelled
	// or error. Carried raw beside the derived Status so an operator can check the derivation
	// rather than take it on trust.
	RunStatus string `json:"run_status"`
	RunPhase  string `json:"run_phase"`
	StartedAt string `json:"started_at"`
	// PlannedPairs, CompletedPairs and ProbesSent are the run's own progress counters. A run that
	// reached 3 of 77 pairs has not measured this target, and without these three numbers that run
	// and an exhaustive one both render as "0 positive".
	PlannedPairs   int `json:"planned_pairs"`
	CompletedPairs int `json:"completed_pairs"`
	ProbesSent     int `json:"probes_sent"`
	Slots          int `json:"slots"`
	Pairs          int `json:"coverage_pairs"`
	Verdicts       int `json:"verdicts"`
	Positive       int `json:"positive"`
	Unknown        int `json:"unknown"`
	// PayloadUnproven counts verdicts whose probe cannot be shown to have reached the wire as
	// asked. Those are NEITHER pointers NOR cleans: they are unknowns. The gate is
	// triageUnprovenFidelity, used rather than reimplemented.
	PayloadUnproven int `json:"payload_unproven"`
	// FromEarlierRuns counts the pointers of earlier runs that no later run has answered again.
	FromEarlierRuns int `json:"from_earlier_runs"`
	// ReadError is set when a query against the triage tables failed. NOT KNOWING IS NOT CLEAN: an
	// unreadable table used to return exactly the zeros an unused one returns, so a missing
	// migration and a target nobody has triaged were indistinguishable on the card.
	ReadError string `json:"read_error,omitempty"`
	Note      string `json:"note"`
}

// The Status vocabulary. Every value is derived from rows; none of them describes the code.
const (
	// PointerTriageNoRun means triage_runs holds no run for this scope target.
	PointerTriageNoRun = "no_run_yet"
	// PointerTriageRunning means the newest run has not reached a terminal status, so its counts
	// are a snapshot of work still in progress.
	PointerTriageRunning = "running"
	// PointerTriageCancelled and PointerTriageRunFailed mean the newest run stopped early, so
	// everything it did not reach is unmeasured.
	PointerTriageCancelled = "cancelled"
	PointerTriageRunFailed = "run_error"
	// PointerTriageRead means the newest run finished and its verdicts were read.
	PointerTriageRead = "read"
	// PointerTriageUnreadable means a query failed. It is the one status that must never be
	// treated as a count of anything.
	PointerTriageUnreadable = "read_failed"
)

// HasRun answers "has triage ever run on this target" FROM triage_runs. The screen asks this
// function rather than reading a sentence, which is the whole point: the answer changes when the
// data changes and nobody has to remember to edit anything.
func (c PointerTriageCoverage) HasRun() bool { return c.RunID != "" }

// HasVerdicts answers "did that run record anything" FROM triage_verdicts. A run with no verdict
// is a run that measured nothing, which is not the same as a run that found nothing.
func (c PointerTriageCoverage) HasVerdicts() bool { return c.Verdicts > 0 }

// Measured is the only question the rest of the screen is entitled to ask before treating a zero
// from this source as meaningful: a run that was read in full, finished, and recorded verdicts.
// Everything else is an absence of evidence.
func (c PointerTriageCoverage) Measured() bool {
	return c.ReadError == "" && c.HasRun() && c.RunStatus == "completed" && c.HasVerdicts()
}

// ---------------------------------------------------------------------------------------------
// The list endpoint
// ---------------------------------------------------------------------------------------------

// pointerCounts are the totals. Computed over EVERY pointer, before any filter, always.
type pointerCounts struct {
	ByAttackClass    map[string]int `json:"by_attack_class"`
	BySource         map[string]int `json:"by_source"`
	ByGrade          map[string]int `json:"by_grade"`
	ByInsertionPoint map[string]int `json:"by_insertion_point"`
	ByStrength       map[string]int `json:"by_strength"`
}

func countPointers(pointers []Pointer) pointerCounts {
	c := pointerCounts{
		ByAttackClass: map[string]int{}, BySource: map[string]int{}, ByGrade: map[string]int{},
		ByInsertionPoint: map[string]int{}, ByStrength: map[string]int{},
	}
	for _, p := range pointers {
		c.ByAttackClass[p.AttackClass]++
		c.BySource[p.Source]++
		if p.Grade != "" {
			c.ByGrade[p.Grade]++
		}
		point := p.InsertionPoint
		if point == "" {
			point = "unrecorded"
		}
		c.ByInsertionPoint[point]++
		c.ByStrength[p.Strength]++
	}
	// Every source is present even at zero. An absent key reads as "not a thing"; a zero reads as
	// "nothing found there yet", and those are different facts.
	for _, s := range PointerSourceOrder() {
		if _, ok := c.BySource[s]; !ok {
			c.BySource[s] = 0
		}
	}
	return c
}

// GetAttackVectorPointers answers GET /attack-vectors/{scope_target_id}/pointers.
//
// Filters: ?attack_class=, ?source=, ?grade=, ?insertion_point=, each a comma separated list,
// parsed with the same csvSet the reflection results endpoint uses. The filter narrows `pointers`
// and NOTHING else: `total`, `counts` and `coverage` are the corpus.
func GetAttackVectorPointers(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	scopeTargetID := mux.Vars(r)["scope_target_id"]

	pointers, coverage, err := buildPointers(r.Context(), scopeTargetID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "pointers_failed", err.Error())
		return
	}
	counts := countPointers(pointers)

	q := r.URL.Query()
	wantClass := csvSet(q.Get("attack_class"))
	wantSource := csvSet(q.Get("source"))
	wantGrade := csvSet(q.Get("grade"))
	wantPoint := csvSet(q.Get("insertion_point"))

	filtered := []Pointer{}
	for _, p := range pointers {
		if len(wantClass) > 0 && !wantClass[p.AttackClass] {
			continue
		}
		if len(wantSource) > 0 && !wantSource[p.Source] {
			continue
		}
		if len(wantGrade) > 0 && !wantGrade[p.Grade] {
			continue
		}
		if len(wantPoint) > 0 && !wantPoint[p.InsertionPoint] {
			continue
		}
		filtered = append(filtered, p)
	}

	json.NewEncoder(w).Encode(map[string]any{
		"scope_target_id": scopeTargetID,
		"pointers":        filtered,
		"count":           len(filtered),
		"total":           len(pointers),
		"filters_applied": map[string][]string{
			"attack_class": setKeys(wantClass), "source": setKeys(wantSource),
			"grade": setKeys(wantGrade), "insertion_point": setKeys(wantPoint),
		},
		"counts":   counts,
		"coverage": coverage,
		"vocabulary": map[string]any{
			"sources":        PointerSourceOrder(),
			"strength_order": PointerStrengthOrder(),
			"class_labels":   pointerClassLabels,
		},
	})
}

// setKeys renders a filter set back as a sorted list, so the response says what it filtered on.
func setKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ---------------------------------------------------------------------------------------------
// The detail endpoint
// ---------------------------------------------------------------------------------------------

// PointerEvidenceBlob is one side of the wire, with its provenance attached.
//
// ORIGIN IS ALWAYS CARRIED. "These are bytes the target sent" and "these are bytes this framework
// composed for you to send" look identical in a text box and are not the same claim, and this
// project has been misled by exactly that before.
type PointerEvidenceBlob struct {
	Raw    string `json:"raw"`
	Origin string `json:"origin"`
	Note   string `json:"note,omitempty"`
}

// PointerBaseline is the comparison that makes the evidence mean something, and it says plainly
// when there was not one.
type PointerBaseline struct {
	Compared bool   `json:"compared"`
	What     string `json:"what"`
}

// PointerRule is the rule that fired, and the limit of what it established.
type PointerRule struct {
	Fired           string `json:"fired"`
	Means           string `json:"means"`
	DidNotEstablish string `json:"did_not_establish"`
}

// PointerGrade is the grade, where it came from, and why it is that and not something else.
type PointerGrade struct {
	Value  string `json:"value"`
	Source string `json:"source"`
	Why    string `json:"why"`
}

// PointerDetail is everything needed to reproduce the pointer by hand and decide whether to spend
// the hour on it.
type PointerDetail struct {
	Pointer  Pointer             `json:"pointer"`
	Request  PointerEvidenceBlob `json:"request"`
	Response PointerEvidenceBlob `json:"response"`
	Baseline PointerBaseline     `json:"baseline"`
	Rule     PointerRule         `json:"rule"`
	Grade    PointerGrade        `json:"grade"`
	Path     PointerAttackPath   `json:"attack_path"`
	// Explain is the hard-coded reference for the tool behind a prior finding, including the
	// what-it-did-not-prove field. Absent for the sources that have no tool behind them.
	Explain *FindingExplanation `json:"explain,omitempty"`
	// Reproduction is the framework's existing reproduction builder, so this screen and the
	// findings modal hand the operator the same curl rather than two.
	Reproduction *FindingReproduction `json:"reproduction,omitempty"`
	// Identity is the IDOR-specific panel: the object reference, the id to swap, the guessability
	// tier, the client-sent-not-enforced caveat and the one operator action. Present only on an IDOR
	// pointer; nil (and the client renders nothing) for every other class. The strings are the same
	// honesty-guarded phrasings used on the candidate, not new claims. See idorPointerDetail.
	Identity *PointerIdentity `json:"identity,omitempty"`
}

// PointerIdentity is the IDOR detail panel the client renders off detail.identity. Every field is
// descriptive and non-committal: it names where the id is, how guessable it is, a real id to swap,
// and the one thing the operator must do - it NEVER asserts whose object the id points at (guard d).
type PointerIdentity struct {
	GuessTier      string `json:"guess_tier,omitempty"`
	GuessNote      string `json:"guess_note,omitempty"`
	IDLocation     string `json:"id_location,omitempty"`
	ObjectRef      string `json:"object_ref,omitempty"`
	IDLeaked       bool   `json:"id_leaked,omitempty"`
	IDLeakSource   string `json:"id_leak_source,omitempty"`
	KnownIDValue   string `json:"known_id_value,omitempty"`
	AuthCaveat     string `json:"auth_caveat,omitempty"`
	OperatorAction string `json:"operator_action,omitempty"`
	OwnershipNote  string `json:"ownership_note,omitempty"`
}

// GetAttackVectorPointerDetail answers GET /attack-vectors/{scope_target_id}/pointers/{pointer_id}.
//
// The whole list is rebuilt to answer one pointer. That is deliberate: Rank is a property of the
// list and not of the row, and answering from the row alone would hand the operator a pointer whose
// "3 of 41" disagreed with the screen they clicked it from.
func GetAttackVectorPointerDetail(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	scopeTargetID := mux.Vars(r)["scope_target_id"]
	pointerID := mux.Vars(r)["pointer_id"]

	pointers, _, err := buildPointers(r.Context(), scopeTargetID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "pointers_failed", err.Error())
		return
	}
	var found *Pointer
	for i := range pointers {
		if pointers[i].ID == pointerID {
			found = &pointers[i]
			break
		}
	}
	if found == nil {
		writeJSONError(w, http.StatusNotFound, "pointer_not_found",
			"This pointer does not exist any more. Pointers come from results, so one goes away when its "+
				"result is deleted or the scan runs again. Refresh the list.")
		return
	}

	detail, err := buildPointerDetail(r.Context(), *found)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "detail_failed", err.Error())
		return
	}
	json.NewEncoder(w).Encode(detail)
}

// ---------------------------------------------------------------------------------------------
// Assembly
// ---------------------------------------------------------------------------------------------

// buildPointers reads every source and returns one ranked list plus the coverage that gives it
// context. The two are built together and returned together, because a caller that could get one
// without the other would eventually ship a screen that did.
func buildPointers(ctx context.Context, scopeTargetID string) ([]Pointer, PointerCoverage, error) {
	var cov PointerCoverage
	pointers := []Pointer{}

	reflectionPointers, reflectionCov, err := collectReflectionPointers(ctx, scopeTargetID)
	if err != nil {
		return nil, cov, err
	}
	pointers = append(pointers, reflectionPointers...)
	cov.Reflection = reflectionCov

	findingPointers, findingCov, err := collectFindingPointers(ctx, scopeTargetID)
	if err != nil {
		return nil, cov, err
	}
	pointers = append(pointers, findingPointers...)
	cov.Findings = findingCov

	triagePointers, triageCov, err := collectTriagePointers(ctx, scopeTargetID)
	if err != nil {
		return nil, cov, err
	}
	pointers = append(pointers, triagePointers...)
	cov.Triage = triageCov

	authzPointers, authzCov, err := collectAuthzPointers(ctx, scopeTargetID)
	if err != nil {
		return nil, cov, err
	}
	pointers = append(pointers, authzPointers...)
	cov.Authz = authzCov

	rankPointers(pointers)
	for i := range pointers {
		pointers[i].DetailURL = fmt.Sprintf("/attack-vectors/%s/pointers/%s", scopeTargetID, pointers[i].ID)
	}

	vectorCov, err := pointerVectorCoverage(ctx, scopeTargetID, pointers)
	if err != nil {
		return nil, cov, err
	}
	cov.Vectors = vectorCov
	cov.Headline = pointerCoverageHeadline(len(pointers), cov)
	return pointers, cov, nil
}

// pointerCoverageHeadline is the one sentence that has to sit beside the count. One sentence: the
// operator has said twice that this UI gets overbuilt, and a paragraph of warning gets skipped.
func pointerCoverageHeadline(total int, cov PointerCoverage) string {
	// The pointers that sit in no vector denominator, named rather than left for the operator to
	// discover by finding that 43 pointers do not fit across 28 vectors.
	where := " on"
	if n := cov.Vectors.PointersWithoutVector + cov.Vectors.PointersOffCorpus; n > 0 {
		where = fmt.Sprintf(", %d of them on no attack vector in the list. The others are on", n)
	}
	return fmt.Sprintf(
		"%s%s %d of %d attack vectors. No source has a result for %s yet. Attack vectors with a result: %s. %d of %d reflection results are unknown, which is not the same as clean.",
		plural(total, "pointer"), where, cov.Vectors.WithPointer, cov.Vectors.Total,
		plural(cov.Vectors.Unknown, "attack vector"), pointerConcludedPhrase(cov.Vectors.ConcludedBySource),
		cov.Reflection.Unknown, cov.Reflection.ProbeRows)
}

// pointerSourceLabel is the source's name in a sentence. The constants are wire values and read
// like them.
func pointerSourceLabel(source string) string {
	switch source {
	case PointerSourceReflection:
		return "reflection probe"
	case PointerSourceFinding:
		return "earlier finding"
	case PointerSourceTriage:
		return "triage"
	case PointerSourceAuthz:
		return "authorization"
	}
	return source
}

// pointerConcludedPhrase names which source concluded what, in PointerSourceOrder and including
// the zeros, because a source that is absent from the phrase reads as a source that does not
// exist.
//
// A ZERO HERE IS NOT SELF EXPLANATORY and must never be read as one. "triage 0" is produced by a
// target nobody has run triage on, by a run still in flight, by a run that was cancelled or
// errored, and by a run that finished and concluded nothing positive. Which of those it is lives
// in coverage.triage.status and coverage.triage.note, both derived from the rows by
// triageCoverageStatus and triageCoverageNote.
func pointerConcludedPhrase(by map[string]int) string {
	parts := make([]string, 0, len(by))
	for _, source := range PointerSourceOrder() {
		parts = append(parts, fmt.Sprintf("%s %d", pointerSourceLabel(source), by[source]))
	}
	return strings.Join(parts, ", ")
}

// pointerVectorCoverage counts vectors, not rows, because a vector is the unit the operator selects
// for a scan.
//
// THE GRADE BREAKDOWN COMES FROM reflectionGradeCountsDetailed, the same function the reflection
// status endpoint reads. Concluded and Unknown are derived from it rather than from a second SQL
// CASE expression, so the pointers card and the XSS card cannot report different denominators for
// the same corpus.
func pointerVectorCoverage(ctx context.Context, scopeTargetID string, pointers []Pointer) (PointerVectorCoverage, error) {
	// The empty shape, returned on the error paths below so a caller never gets nil maps.
	out := PointerVectorCoverage{ByGrade: map[string]int{}, ConcludedBySource: map[string]int{}}

	// One pass over the corpus for the denominator AND the per-vector reflection status, so the
	// union below can be taken by identity rather than by subtracting two counts that were never
	// counting the same vectors.
	rows, err := dbPool.Query(ctx, `
		SELECT id::text, COALESCE(reflection_status,'')
		FROM attack_vectors
		WHERE scope_target_id = $1 AND deleted_at IS NULL`, scopeTargetID)
	if err != nil {
		return out, fmt.Errorf("pointers: vector coverage: %w", err)
	}
	defer rows.Close()
	status := map[string]string{}
	for rows.Next() {
		var id, st string
		if err := rows.Scan(&id, &st); err != nil {
			return out, fmt.Errorf("pointers: scan vector coverage row: %w", err)
		}
		status[id] = st
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("pointers: read vector coverage rows: %w", err)
	}
	// The grade breakdown stays reflectionGradeCountsDetailed's, the same function the reflection
	// status endpoint reads, so the two cards cannot report different grades for one corpus. Its
	// unknown count and Total minus ConcludedBySource[reflection] are the same number by
	// construction: both are XSSCandidateGrade over the same statuses.
	byGrade, _ := reflectionGradeCountsDetailed(ctx, scopeTargetID)

	out = pointerVectorCoverageFrom(status, pointers)
	for grade, n := range byGrade {
		out.ByGrade[grade] = n
	}
	return out, nil
}

// pointerVectorCoverageFrom is the arithmetic on its own, with the corpus as a map from vector id
// to reflection status, so the union can be tested without a database. Everything the headline
// asserts is decided here.
func pointerVectorCoverageFrom(status map[string]string, pointers []Pointer) PointerVectorCoverage {
	out := PointerVectorCoverage{ByGrade: map[string]int{}, ConcludedBySource: map[string]int{}}
	for _, s := range PointerSourceOrder() {
		// Every source present even at zero, for the reason countPointers gives: an absent key
		// reads as "not a thing" and a zero reads as "nothing found there yet".
		out.ConcludedBySource[s] = 0
	}
	out.Total = len(status)

	concluded := map[string]bool{}
	for id, st := range status {
		if pointerStatusConcluded(st) {
			concluded[id] = true
			out.ConcludedBySource[PointerSourceReflection]++
		}
	}

	withPointer := map[string]bool{}
	bySource := map[string]map[string]bool{}
	for _, p := range pointers {
		id := strings.TrimSpace(p.VectorID)
		if id == "" {
			out.PointersWithoutVector++
			continue
		}
		if _, ok := status[id]; !ok {
			out.PointersOffCorpus++
			continue
		}
		withPointer[id] = true
		// A POINTER IS A CONCLUSION. Its source looked at this vector and said "there is evidence
		// here", which is the opposite of not knowing, whatever the reflection probe made of it.
		concluded[id] = true
		if bySource[p.Source] == nil {
			bySource[p.Source] = map[string]bool{}
		}
		bySource[p.Source][id] = true
	}
	for source, ids := range bySource {
		if source == PointerSourceReflection {
			// Already counted above, and counted wider: the probe concluded on the vectors it
			// graded a measured negative too, and those carry no pointer.
			continue
		}
		out.ConcludedBySource[source] = len(ids)
	}

	out.WithPointer = len(withPointer)
	out.Concluded = len(concluded)
	out.Unknown = out.Total - out.Concluded
	return out
}

// pointerStatusConcluded answers "did the reflection probe reach a claim about this vector", and it
// answers it BY CALLING THE GRADE FUNCTION rather than by listing the statuses again.
//
// The empty content type and nil survived set are safe inputs for this one question. Every branch
// of XSSCandidateGrade that reads them is already inside a status that concludes: the raw branch
// chooses between high, chain and low, and no value of either can turn a concluding status into
// xss_unknown. TestConcludedIsStatusAloneWhateverTheContentType locks that invariant, because if
// the grade rule ever gains a content-type path to unknown, this would start calling an unknown a
// conclusion, which is the false clean the whole file exists to prevent.
func pointerStatusConcluded(status string) bool {
	return XSSCandidateGrade(status, "", nil, "") != XSSCandidateUnknown
}

// ---------------------------------------------------------------------------------------------
// Source 1: the reflection probe
// ---------------------------------------------------------------------------------------------

// collectReflectionPointers turns reflection probe rows into XSS pointers, and counts everything
// that did not become one.
//
// THE GRADE COMES FROM XSSCandidateGrade, the same call the reflection results endpoint makes on
// the same columns. It is not re-derived here: a second derivation is how this codebase got two
// screens disagreeing about one row.
//
// A ROW IS A POINTER WHEN ITS GRADE IS ABOVE none. xss_candidate_none is a measured negative and
// xss_unknown is not a claim either way, so neither points anywhere. The unknowns are not dropped:
// they are counted in UnknownByReason under the status that produced them, which on this corpus is
// 1555 is_credential, 110 error and 49 probe_refused.
func collectReflectionPointers(ctx context.Context, scopeTargetID string) ([]Pointer, PointerReflectionCoverage, error) {
	cov := PointerReflectionCoverage{
		ByStatus: map[string]int{}, ByGrade: map[string]int{}, UnknownByReason: map[string]int{},
		RunStatus: "never_run",
	}
	_ = dbPool.QueryRow(ctx, `
		SELECT status FROM vector_reflection_runs WHERE scope_target_id = $1
		ORDER BY created_at DESC LIMIT 1`, scopeTargetID).Scan(&cov.RunStatus)

	rows, err := dbPool.Query(ctx, `
		SELECT p.id::text, p.vector_id::text, COALESCE(p.parameter,''),
		       COALESCE(p.insertion_point,''), p.status, COALESCE(p.survived, ARRAY[]::text[]),
		       COALESCE(p.content_type,''), p.http_status, COALESCE(p.evidence,''),
		       COALESCE(p.detail,''), COALESCE(p.probe_url,''), COALESCE(p.evidence_source,'active'),
		       COALESCE(av.method,'GET'), COALESCE(av.domain,''), COALESCE(av.path,'/'),
		       COALESCE(av.evidence_url,''), COALESCE(av.scheme,'https')
		FROM vector_reflection_probes p
		JOIN attack_vectors av ON av.id = p.vector_id
		WHERE p.scope_target_id = $1 AND av.deleted_at IS NULL`, scopeTargetID)
	if err != nil {
		return nil, cov, fmt.Errorf("pointers: reflection rows: %w", err)
	}
	defer rows.Close()

	out := []Pointer{}
	for rows.Next() {
		var id, vectorID, param, point, status, contentType, evidence, detail string
		var probeURL, evidenceSource, method, domain, path, evidenceURL, scheme string
		var survived []string
		var httpStatus int
		if err := rows.Scan(&id, &vectorID, &param, &point, &status, &survived, &contentType,
			&httpStatus, &evidence, &detail, &probeURL, &evidenceSource,
			&method, &domain, &path, &evidenceURL, &scheme); err != nil {
			return nil, cov, fmt.Errorf("pointers: scan reflection row: %w", err)
		}
		cov.ProbeRows++
		cov.ByStatus[status]++

		grade := XSSCandidateGrade(status, contentType, survived, point)
		cov.ByGrade[grade]++
		if grade == XSSCandidateUnknown {
			cov.Unknown++
			cov.UnknownByReason[status]++
			if status != ReflectionInLocation {
				continue
			}
		}
		if grade == XSSCandidateNone {
			continue
		}

		// PROVENANCE IS THE PASS THAT PRODUCED THE ROW, not a guess from the status. A passive row
		// is a value the crawl already sent found in a body the crawl already stored, which is
		// ProvenancePassiveCorpus by that constant's own definition. An active row is a canary this
		// framework sent and read back, and a canary that comes back CANNOT have been in the
		// baseline, so it is the delta EvidenceRank's top rank is about.
		provenance := ProvenanceNativeProbe
		deltaChecked := true
		sourceDetail := "Reflection probe: the framework sent a test value and read the response."
		if evidenceSource == "passive" {
			provenance = ProvenancePassiveCorpus
			deltaChecked = false
			sourceDetail = "Captured traffic: nothing was sent. The value was found in a response that the crawl had " +
				"saved."
		}
		// pointerReflectionURL carries the stale-probe_url rule. See its comment: a passive row's
		// probe_url is an earlier active attempt's canary URL on 19 of the 34 passive rows here.
		pointerURL, urlOrigin, urlNote := pointerReflectionURL(
			evidenceSource, probeURL, evidenceURL, scheme, domain, path)
		rank := EvidenceRank(provenance, deltaChecked)

		class := triage.ClassXSSReflected.String()
		gradeSource := "The grade comes from the reflection probe."
		if status == ReflectionInLocation {
			class, grade = triage.ClassRedirect.String(), string(triage.GradeLow)
			gradeSource = "One redirect whose address starts with the test value."
		}
		nextTool, nextReason := pointerNextTool(class, nil)
		p := Pointer{
			ID:               PointerSourceReflection + ":" + id,
			Source:           PointerSourceReflection,
			SourceDetail:     sourceDetail,
			AttackClass:      class,
			AttackClassLabel: pointerClassLabel(class),
			Grade:            grade,
			GradeSource:      gradeSource,
			Strength:         pointerStrengthFor(rank),
			StrengthRank:     rank,
			DeltaChecked:     deltaChecked,
			VectorID:         vectorID,
			Method:           method,
			URL:              pointerURL,
			URLOrigin:        urlOrigin,
			URLNote:          urlNote,
			Domain:           domain,
			Path:             path,
			InsertionPoint:   point,
			Parameter:        param,
			Rule:             reflectionPointerRule(status, evidenceSource),
			Evidence:         evidence,
			HTTPStatus:       httpStatus,
			ContentType:      contentType,
			Deliverable:      pointerDeliverable(class, point),
			DeliveryNote:     pointerDeliveryNote(class, nextTool, point),
			NextTool:         nextTool,
			NextToolReason:   nextReason,
			severity:         grade,
			rowID:            id,
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, cov, fmt.Errorf("pointers: read reflection rows: %w", err)
	}
	return out, cov, nil
}

// reflectionPointerRule states what fired, in the words of the pass that fired it.
func reflectionPointerRule(status, evidenceSource string) string {
	switch status {
	case ReflectionRaw:
		return "The test value came back with at least one of < > \" ' unencoded, in a response that a " +
			"browser shows as a page."
	case ReflectionObserved:
		if evidenceSource == "passive" {
			return "A value that the crawl sent appears in the response that the crawl saved. Nothing dangerous " +
				"was sent, so it is not known whether the application encodes it."
		}
		return "The input appears in the response."
	case ReflectionInLocation:
		return "The page redirects to an address that starts with the test value, so this input decides where the browser goes. Worth a look as an open redirect."
	case ReflectionEncoded:
		return "The test value came back encoded."
	}
	return "Result of the reflection probe: " + strings.ReplaceAll(status, "_", " ") + "."
}

// ---------------------------------------------------------------------------------------------
// Source 2: findings a tool already wrote
// ---------------------------------------------------------------------------------------------

// collectFindingPointers turns prior vector_findings rows into pointers.
//
// TWO EXCLUSIONS, BOTH COUNTED IN COVERAGE RATHER THAN SILENT.
//
//  1. THE POSITIVE CONTROL. Every run first fires the tool at the oracle container, a service this
//     framework runs and knows is vulnerable, to prove the tool works before believing its zero.
//     MEASURED on this corpus: 390 of 415 stored findings are oracle hits, including 223 of 223
//     dalfox, 126 of 126 sqlmap, 21 of 21 domdig and 8 of 9 xssfuzz. Listing those as pointers
//     would hand the operator 390 "spend an hour here" rows pointing at the framework's own test
//     fixture. findingIsCanary is the same filter the findings modal uses, called rather than
//     copied, and it is applied to the URL THE POINTER WILL CARRY so a row with an empty url
//     column cannot slip through it. The count is reported per tool in coverage rather than
//     dropped silently.
//
//  2. A DISMISSED FINDING. Triage means "worth testing deeply", and the operator has already said
//     this one is not. Severity is NOT the same as pointer strength, so a dismissed critical is
//     still not a pointer and an undismissed info still is one.
func collectFindingPointers(ctx context.Context, scopeTargetID string) ([]Pointer, PointerFindingCoverage, error) {
	cov := PointerFindingCoverage{
		CanaryHost:   canaryHost(),
		RowsByTool:   map[string]int{},
		CanaryByTool: map[string]int{},
	}
	rows, err := dbPool.Query(ctx, `
		SELECT f.id::text, COALESCE(f.vector_id::text,''), f.tool, f.kind, f.severity,
		       f.confidence, f.insertion_point, f.param, f.payload, f.method, f.url, f.evidence,
		       f.detection_method, f.triage, f.raw_request, f.raw_response,
		       COALESCE(av.domain,''), COALESCE(av.path,''), COALESCE(av.method,''),
		       COALESCE(av.raw_request,''), COALESCE(av.evidence_url,''),
		       COALESCE(av.scheme,'https')
		FROM vector_findings f
		JOIN vector_scans s ON s.id = f.scan_id
		LEFT JOIN attack_vectors av ON av.id = f.vector_id
		WHERE s.scope_target_id = $1`, scopeTargetID)
	if err != nil {
		return nil, cov, fmt.Errorf("pointers: finding rows: %w", err)
	}
	defer rows.Close()

	out := []Pointer{}
	for rows.Next() {
		var f struct {
			ID, VectorID, Tool, Kind, Severity, Confidence  string
			Point, Param, Payload, Method, URL, Evidence    string
			DetectionMethod, Triage, RawReq, RawResp        string
			Domain, VecPath, VecMethod, VecRawReq, VecEvURL string
			VecScheme                                       string
		}
		if err := rows.Scan(&f.ID, &f.VectorID, &f.Tool, &f.Kind, &f.Severity, &f.Confidence,
			&f.Point, &f.Param, &f.Payload, &f.Method, &f.URL, &f.Evidence, &f.DetectionMethod,
			&f.Triage, &f.RawReq, &f.RawResp, &f.Domain, &f.VecPath, &f.VecMethod,
			&f.VecRawReq, &f.VecEvURL, &f.VecScheme); err != nil {
			return nil, cov, fmt.Errorf("pointers: scan finding row: %w", err)
		}
		cov.Rows++
		cov.RowsByTool[f.Tool]++

		// THE CONTROL FILTER IS APPLIED TO THE URL THE POINTER WILL CARRY, not to the finding's own
		// url column. A finding stored with an empty url was invisible to findingIsCanary and came
		// back false, so a control hit whose runner forgot to store a URL would have been listed as
		// a pointer at the framework's own test fixture. The effective URL is resolved first and
		// the host check runs on that, so the exclusion holds for every tool rather than only for
		// the tools that happen to fill the column.
		pointerURL, urlOrigin, urlNote := pointerURLWithOrigin(
			f.URL, PointerURLFromTool, f.VecEvURL, f.VecScheme, f.Domain, f.VecPath)
		if findingIsCanary(pointerURL) {
			cov.ExcludedCanary++
			cov.CanaryByTool[f.Tool]++
			continue
		}
		if urlOrigin == PointerURLNone {
			// No URL from any source, so the control could not be checked either way. Kept, and
			// counted, because dropping it would be the false negative and hiding it would be the
			// false clean.
			cov.CanaryUncheckable++
		}
		if strings.EqualFold(strings.TrimSpace(f.Triage), "dismissed") {
			cov.ExcludedDismiss++
			continue
		}

		// ProvenancePriorFinding by that constant's own definition: a vector_findings row from an
		// earlier scan, useful as a pointer and worthless as a measurement of the application as it
		// is today. Which is exactly what this list is for.
		rank := EvidenceRank(ProvenancePriorFinding, false)
		class := pointerClassForFinding(f.Tool, f.Kind)
		nextTool, nextReason := pointerNextTool(class, nil)
		point := strings.TrimSpace(f.Point)

		p := Pointer{
			ID:               PointerSourceFinding + ":" + f.ID,
			Source:           PointerSourceFinding,
			SourceDetail:     fmt.Sprintf("%s reported %s in an earlier scan", f.Tool, firstNonEmpty(f.Kind, "a finding")),
			AttackClass:      class,
			AttackClassLabel: pointerClassLabel(class),
			Grade:            strings.TrimSpace(f.Severity),
			GradeSource:      "The severity comes from " + f.Tool + ". It says how bad this is if it is true, not how likely it is to be true.",
			Strength:         pointerStrengthFor(rank),
			StrengthRank:     rank,
			DeltaChecked:     false,
			VectorID:         f.VectorID,
			Method:           firstNonEmpty(f.Method, f.VecMethod, "GET"),
			URL:              pointerURL,
			URLOrigin:        urlOrigin,
			URLNote:          urlNote,
			Domain:           f.Domain,
			Path:             f.VecPath,
			InsertionPoint:   point,
			Parameter:        f.Param,
			Rule:             findingPointerRule(f.Tool, f.Kind, f.DetectionMethod),
			Evidence:         f.Evidence,
			ContentType:      "",
			Deliverable:      pointerDeliverable(class, point),
			DeliveryNote:     pointerDeliveryNote(class, firstNonEmpty(nextTool, f.Tool), point),
			NextTool:         nextTool,
			NextToolReason:   nextReason,
			severity:         f.Severity,
			rowID:            f.ID,
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, cov, fmt.Errorf("pointers: read finding rows: %w", err)
	}
	cov.Pointers = len(out)
	cov.Note = pointerCanaryNote(cov)
	return out, cov, nil
}

// pointerCanaryNote states the exclusion WITH ITS ARITHMETIC, per tool, because an exclusion this
// large is the one number on the card an operator is entitled to disbelieve. On the measured corpus
// it reads: 390 of 415 stored findings were the positive control at oracle:8000 (dalfox 223 of 223,
// sqlmap 126 of 126, domdig 21 of 21, xssfuzz 8 of 9, ghauri 4 of 4, and so on).
func pointerCanaryNote(cov PointerFindingCoverage) string {
	note := fmt.Sprintf(
		"Before a scan, the framework runs each tool against its own test application. Those hits "+
			"show that the tool works and say nothing about your target, so they are not pointers. %d of "+
			"%d recorded findings came from that test, on the host %s.",
		cov.ExcludedCanary, cov.Rows, firstNonEmpty(cov.CanaryHost, "(not set)"))
	tools := make([]string, 0, len(cov.RowsByTool))
	for tool := range cov.RowsByTool {
		tools = append(tools, tool)
	}
	sort.Slice(tools, func(i, j int) bool {
		if cov.RowsByTool[tools[i]] != cov.RowsByTool[tools[j]] {
			return cov.RowsByTool[tools[i]] > cov.RowsByTool[tools[j]]
		}
		return tools[i] < tools[j]
	})
	parts := make([]string, 0, len(tools))
	for _, tool := range tools {
		parts = append(parts, fmt.Sprintf("%s %d of %d", tool, cov.CanaryByTool[tool], cov.RowsByTool[tool]))
	}
	if len(parts) > 0 {
		note += " By tool: " + strings.Join(parts, ", ") + "."
	}
	if cov.CanaryUncheckable > 0 {
		note += fmt.Sprintf(" %s without a URL could not be checked for this and stayed in the list as pointers.",
			upperFirst(plural(cov.CanaryUncheckable, "finding")))
	}
	if cov.CanaryHost == "" {
		note += " ARS0N_CANARY_HOST is not set, so hits on the test application could not be left out."
	}
	return note
}

// findingPointerRule states what fired, using the tool's own vocabulary and its stable axis.
// vectorKindLabel is the framework's existing renderer for a kind, called rather than copied, and
// detection_method is named beside it because dalfox's own integrator guidance says the method is
// the stable field and the type letter is not.
func findingPointerRule(tool, kind, detectionMethod string) string {
	rule := fmt.Sprintf("%s reported %s", tool, vectorKindLabel(tool, kind))
	if d := strings.TrimSpace(detectionMethod); d != "" {
		rule += fmt.Sprintf(" (detection method %s)", d)
	}
	return rule + "."
}

// ---------------------------------------------------------------------------------------------
// Source 3: triage verdicts
// ---------------------------------------------------------------------------------------------

// collectTriagePointers reads the triage tables and reports, from those rows alone, what triage
// did and did not measure on this target.
//
// NOTHING IN THIS FUNCTION DESCRIBES THE STATE OF THE TRIAGE RUNNER. The status and the sentence
// the operator reads are both computed by triageCoverageStatus and triageCoverageNote from the
// counters, AFTER they have been filled, which is why they cannot fall out of date.
//
// THREE RULES, all of them from triage's own vocabulary rather than from this file:
//
//   - Only a POSITIVE state is a pointer. triage.TriageState.Kind is the authority, and
//     StateFinding's own meaning row reads "point the tool here".
//   - A verdict whose payload is unproven is NEITHER a pointer NOR a clean. It is an unknown, and
//     it is counted as one. The gate is triageUnprovenFidelity, the one definition in the store,
//     interpolated rather than rewritten.
//   - is_unknown is triage's own column, written from the Go rule table, so it is read and not
//     recomputed.
func collectTriagePointers(ctx context.Context, scopeTargetID string) ([]Pointer, PointerTriageCoverage, error) {
	var cov PointerTriageCoverage

	// THE RUN ROW, WITH ITS PROGRESS COLUMNS, in one query. The previous version selected the id
	// alone and then described the source in prose, which is how the prose came to disagree with
	// the database.
	err := dbPool.QueryRow(ctx, `
		SELECT id::text, status, phase, planned_pairs, completed_pairs, probes_sent, created_at::text
		FROM triage_runs WHERE scope_target_id = $1
		ORDER BY created_at DESC LIMIT 1`, scopeTargetID).
		Scan(&cov.RunID, &cov.RunStatus, &cov.RunPhase, &cov.PlannedPairs, &cov.CompletedPairs,
			&cov.ProbesSent, &cov.StartedAt)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		// No run on this target. Not an error and not a clean: the derived note says which, and
		// names the button that would fix it.
		return []Pointer{}, triageCoverageFinish(cov), nil
	case err != nil:
		// AN UNREADABLE TABLE IS NOT AN EMPTY ONE, and this is the path that used to be folded
		// into the one above: any failure at all, a missing migration or a dead connection
		// included, returned exactly the zeros a target nobody had triaged returns. Reported
		// rather than returned as an error, because the other two sources have real pointers to
		// show and failing the whole endpoint would hide those as well.
		cov.ReadError = err.Error()
		return []Pointer{}, triageCoverageFinish(cov), nil
	}
	runUUID := cov.RunID

	// The counters. A failure here is recorded rather than dropped: this was a bare underscore
	// assignment, so counts nobody could read rendered as zero slots, zero pairs, zero verdicts.
	if err := dbPool.QueryRow(ctx, `
		SELECT (SELECT count(*) FROM triage_slots WHERE run_id = $1),
		       (SELECT count(*) FROM triage_coverage WHERE run_id = $1),
		       (SELECT count(*) FROM triage_verdicts WHERE run_id = $1),
		       (SELECT count(*) FROM triage_verdicts WHERE run_id = $1 AND is_unknown)`,
		runUUID).Scan(&cov.Slots, &cov.Pairs, &cov.Verdicts, &cov.Unknown); err != nil {
		cov.ReadError = err.Error()
	}

	// A finding needs only its own evidence to have arrived as asked: the request it names, or the ones it
	// cites when it names none. Every other answer needs all requests of the pair.
	unprovenForThisPair := `
			SELECT count(*) FROM triage_fidelity fid
			WHERE fid.run_id = v.run_id AND fid.vector_id = v.vector_id
			  AND fid.slot_key = v.slot_key AND fid.class_id = v.class_id
			  AND (v.state_kind <> 'positive'
			       OR (v.evidence_ordinal > 0 AND fid.ordinal = v.evidence_ordinal)
			       OR (v.evidence_ordinal = 0 AND (cardinality(v.ordinals) = 0 OR fid.ordinal = ANY(v.ordinals))))
			  AND ` + triageUnprovenFidelity

	// A FINDING STAYS UNTIL ITS INPUT WAS ANSWERED AGAIN. A later run that was cancelled, was smaller or got
	// no answer says nothing about it. What replaces it is a new finding of the class, a negative answer that
	// is about the same rule or leaves nothing open, or an answer to the same request that proves nothing now.
	rows, err := dbPool.Query(ctx, `
		SELECT v.id::text, v.vector_id, v.slot_key, v.class_id, v.class_name, v.arm, v.state,
		       v.state_kind, v.is_unknown, v.reason, v.grade, v.oracle, v.provenance,
		       v.provenance_detail, v.delta_checked, COALESCE(v.evidence_phrase,''),
		       COALESCE(v.label::text,'{}'),
		       (`+unprovenForThisPair+`),
		       COALESCE(av.method,'GET'), COALESCE(av.domain,''), COALESCE(av.path,''),
		       COALESCE(av.evidence_url,''), COALESCE(av.insertion_point,''),
		       COALESCE(av.scheme,'https'),
		       v.run_id = $1, to_char(r.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI')
		FROM triage_verdicts v
		JOIN triage_runs r ON r.id = v.run_id
		LEFT JOIN attack_vectors av ON av.id::text = v.vector_id
		WHERE v.run_id = $1
		   OR (r.scope_target_id = $2 AND v.state_kind = 'positive' AND av.id IS NOT NULL
		       AND NOT EXISTS (
		           SELECT 1 FROM triage_runs nr
		           CROSS JOIN LATERAL (
		               SELECT COALESCE(bool_or(n.state_kind = 'positive'), FALSE) AS fired,
		                      COALESCE(bool_or(n.state_kind = 'negative' AND n.arm = v.arm), FALSE) AS same_rule_negative,
		                      COALESCE(bool_or(n.state_kind = 'negative'), FALSE) AS negative,
		                      COALESCE(bool_or(n.state_kind = 'unknown'), FALSE) AS open,
		                      COALESCE(bool_or(n.annotations ?| ARRAY['no_answer', 'auth_wall']), FALSE) AS no_answer
		               FROM triage_verdicts n
		               WHERE n.run_id = nr.id AND n.vector_id = v.vector_id AND n.slot_key = v.slot_key
		                 AND n.class_id = v.class_id) later
		           WHERE nr.scope_target_id = $2 AND nr.created_at > r.created_at
		             AND (later.fired OR later.same_rule_negative OR (later.negative AND NOT later.open)
		                  OR (NOT later.no_answer AND EXISTS (
		                      SELECT 1 FROM triage_fidelity was
		                      JOIN triage_fidelity again ON again.run_id = nr.id AND again.vector_id = v.vector_id
		                       AND again.slot_key = v.slot_key AND again.class_id = v.class_id AND again.probe_id = was.probe_id
		                      WHERE was.run_id = v.run_id AND was.ordinal = v.evidence_ordinal
		                        AND again.survived IN ('intact', 'encoded')
		                        AND (again.http_status BETWEEN 200 AND 299 OR again.http_status IN (400, 404, 422)
		                             OR again.http_status = was.http_status))))))
		ORDER BY v.created_at, v.id`, runUUID, scopeTargetID)
	if err != nil {
		return nil, cov, fmt.Errorf("pointers: triage verdicts: %w", err)
	}
	defer rows.Close()

	out := []Pointer{}
	// Two rules of one class that fire on one input are one thing to look at, so the stronger one is kept.
	samePlace := map[string]int{}
	for rows.Next() {
		var newestRun bool
		var measured string
		var id, vectorID, slotKey, className, arm, state, stateKind, reason, grade string
		var oracle, provenance, provenanceDetail, phrase string
		var method, domain, path, evidenceURL, vectorPoint, scheme string
		var label string
		var classID int16
		var isUnknown, deltaChecked bool
		var unproven int
		if err := rows.Scan(&id, &vectorID, &slotKey, &classID, &className, &arm, &state,
			&stateKind, &isUnknown, &reason, &grade, &oracle, &provenance, &provenanceDetail,
			&deltaChecked, &phrase, &label, &unproven, &method, &domain, &path, &evidenceURL,
			&vectorPoint, &scheme, &newestRun, &measured); err != nil {
			return nil, cov, fmt.Errorf("pointers: scan triage verdict: %w", err)
		}
		if unproven > 0 && !newestRun {
			continue
		}
		if unproven > 0 {
			// NEITHER A POINTER NOR A CLEAN. The payload cannot be shown to have reached the wire
			// as asked, so whatever the class concluded is an unknown, and it is counted as one.
			cov.PayloadUnproven++
			continue
		}
		if isUnknown || triage.TriageState(state).Kind() != triage.StateKindPositive {
			continue
		}
		if newestRun {
			cov.Positive++
		}

		rank := EvidenceRank(TriageProvenance(provenance), deltaChecked)
		class := firstNonEmpty(className, triage.ClassID(classID).String())
		// THE CLASS'S OWN ANSWER FIRST. triage_verdicts.label is the TriageLabel the classifier
		// wrote for THIS unit, and its Tools list is the class saying which scanner to point at
		// given what its probes actually saw here. A malformed label is ignored rather than
		// fatal: the switch still answers, so a bad byte in one row costs the class's nuance and
		// not the pointer.
		nextTool, nextReason := pointerNextTool(class, triagePointerLabelTools(label))
		point := firstNonEmpty(triageSlotInsertionPoint(slotKey), vectorPoint)
		// A triage verdict stores no URL of its own: the request it sent is in triage_fidelity and
		// the detail endpoint reads it from there. So the list URL is the vector's, captured or
		// composed, and it says which.
		pointerURL, urlOrigin, urlNote := pointerURLWithOrigin("", "", evidenceURL, scheme, domain, path)

		p := Pointer{
			ID:               PointerSourceTriage + ":" + id,
			Source:           PointerSourceTriage,
			SourceDetail:     fmt.Sprintf("Triage: attack class %s, state %s, method %s, run of %s UTC", class, state, firstNonEmpty(provenance, "unnamed"), measured),
			AttackClass:      class,
			AttackClassLabel: pointerClassLabel(class),
			Grade:            grade,
			GradeSource:      "The grade comes from triage.",
			Strength:         pointerStrengthFor(rank),
			StrengthRank:     rank,
			DeltaChecked:     deltaChecked,
			VectorID:         vectorID,
			Method:           method,
			URL:              pointerURL,
			URLOrigin:        urlOrigin,
			URLNote:          urlNote,
			Domain:           domain,
			Path:             path,
			InsertionPoint:   point,
			Parameter:        triageSlotName(slotKey),
			SlotKey:          slotKey,
			Rule:             triagePointerRule(class, state, arm, oracle, reason),
			Evidence:         phrase,
			Deliverable:      pointerDeliverable(class, point),
			DeliveryNote:     pointerDeliveryNote(class, nextTool, point),
			NextTool:         nextTool,
			NextToolReason:   nextReason,
			severity:         string(grade),
			rowID:            id,
		}
		place := vectorID + "\n" + slotKey + "\n" + class
		if at, seen := samePlace[place]; seen {
			if triagePointerStronger(p, out[at]) {
				out[at] = p
			}
			continue
		}
		samePlace[place] = len(out)
		out = append(out, p)
		if !newestRun {
			cov.FromEarlierRuns++
		}
	}
	if err := rows.Err(); err != nil {
		return nil, cov, fmt.Errorf("pointers: read triage verdicts: %w", err)
	}
	return out, triageCoverageFinish(cov), nil
}

// triagePointerStronger compares two pointers of one class on one input.
func triagePointerStronger(a, b Pointer) bool {
	if a.StrengthRank != b.StrengthRank {
		return a.StrengthRank > b.StrengthRank
	}
	return pointerSeverityWeight(a.severity) > pointerSeverityWeight(b.severity)
}

// triageCoverageFinish stamps the derived Status and Note onto the coverage block. It is called on
// every return path and nowhere else, so the sentence an operator reads is always computed from
// the counters as they finally stand rather than written before they were filled.
func triageCoverageFinish(cov PointerTriageCoverage) PointerTriageCoverage {
	cov.Status = triageCoverageStatus(cov)
	cov.Note = triageCoverageNote(cov)
	return cov
}

// triageCoverageStatus DERIVES the status from the rows that were read. The order matters: a read
// that failed outranks anything the numbers appear to say, because numbers nobody could read are
// not zeros.
func triageCoverageStatus(cov PointerTriageCoverage) string {
	switch {
	case cov.ReadError != "":
		return PointerTriageUnreadable
	case !cov.HasRun():
		return PointerTriageNoRun
	case cov.RunStatus == "running":
		return PointerTriageRunning
	case cov.RunStatus == "cancelled":
		return PointerTriageCancelled
	case cov.RunStatus == "error":
		return PointerTriageRunFailed
	}
	return PointerTriageRead
}

// triageCoverageNote WRITES THE SENTENCE FROM THE NUMBERS.
//
// There is no literal here that asserts anything about the triage runner, and there must never be
// one: the sentence this function replaced said the runner was "built and not yet wired" and went
// on saying it after the runner was wired and probing. Every branch below is selected by data, so
// the day the data changes the sentence changes with it.
func triageCoverageNote(cov PointerTriageCoverage) string {
	switch triageCoverageStatus(cov) {
	case PointerTriageUnreadable:
		what := "The results of triage"
		if cov.HasRun() {
			what = "Triage run " + cov.RunID
		}
		return fmt.Sprintf("%s could not be read completely (%s), so these numbers are not complete. Nothing from "+
			"triage counts as clean. Refresh the list to try again.",
			what, cov.ReadError)
	case PointerTriageNoRun:
		return "There is no triage run for this target yet, so no pointer here comes from triage. Click " +
			"Investigate to start one. Until then this is a gap, not a clean result."
	}

	note := fmt.Sprintf(
		"Triage run %s (%s) sent %s for %d of %d planned combinations of input and attack class. "+
			"It recorded %s on %s, with %s: %d became pointers, %d are unknown, and for %d it is not "+
			"certain that the payload was sent unchanged.",
		cov.RunID, cov.RunStatus, plural(cov.ProbesSent, "request"), cov.CompletedPairs, cov.PlannedPairs,
		plural(cov.Pairs, "combination"), plural(cov.Slots, "input"), plural(cov.Verdicts, "result"),
		cov.Positive, cov.Unknown, cov.PayloadUnproven)

	if cov.FromEarlierRuns > 0 {
		note += fmt.Sprintf(" %d of the pointers here come from earlier runs, because no later run has answered those inputs again.", cov.FromEarlierRuns)
	}

	switch triageCoverageStatus(cov) {
	case PointerTriageRunning:
		phase := strings.TrimSpace(cov.RunPhase)
		if phase == "" {
			phase = "phase unknown"
		}
		note += fmt.Sprintf(" The run is still going (%s). What it has not reached yet is not tested.", phase)
	case PointerTriageCancelled:
		note += " The run was cancelled. What it did not reach is not tested."
	case PointerTriageRunFailed:
		note += " The run ended with an error. What it did not reach is not tested."
	default:
		switch {
		case !cov.HasVerdicts():
			note += " The run finished without a single result. That is a gap, not a clean result."
		case cov.Positive == 0:
			note += " The run found nothing to point a tool at. Look at the number of unknown results before you " +
				"call this target clean."
		}
	}
	return note
}

// triagePointerRule states what fired, in triage's own words.
func triagePointerRule(class, state, arm, oracle, reason string) string {
	rule := fmt.Sprintf("Triage tested for %s and ended in the state %s", class, state)
	if a := strings.TrimSpace(arm); a != "" {
		rule += ", in the check " + a
	}
	if o := strings.TrimSpace(oracle); o != "" {
		rule += fmt.Sprintf(", recognized by %s", o)
	}
	rule += "."
	if r := strings.TrimSpace(reason); r != "" {
		rule += " Reason: " + r
	}
	return rule
}

// triageSlotInsertionPoint reads the insertion point out of a slot key such as "query:sort" or
// "path:2:*".
//
// IT VALIDATES AGAINST THE PROBED POINTS rather than returning whatever sits before the first
// colon. Four triage classes address something larger than a slot (a host, a vector, a container, a
// body document) and their key is not a slot grammar at all, so parsing one of those as an
// insertion point would invent a point that does not exist. An unrecognised prefix returns empty,
// and the caller falls back to the vector's own recorded point.
func triageSlotInsertionPoint(slotKey string) string {
	prefix := slotKey
	if i := strings.IndexByte(slotKey, ':'); i >= 0 {
		prefix = slotKey[:i]
	}
	prefix = strings.ToLower(strings.TrimSpace(prefix))
	for _, known := range ReflectionProbedPoints() {
		if prefix == known {
			return prefix
		}
	}
	return ""
}

// triageSlotName reads the parameter name out of a slot key, and returns empty when the key is not
// a slot grammar, for the reason triageSlotInsertionPoint records.
func triageSlotName(slotKey string) string {
	if triageSlotInsertionPoint(slotKey) == "" {
		return ""
	}
	if i := strings.IndexByte(slotKey, ':'); i >= 0 {
		return slotKey[i+1:]
	}
	return ""
}

// ---------------------------------------------------------------------------------------------
// Source 4: the authorization model joined to the stored corpus (IDOR)
// ---------------------------------------------------------------------------------------------
//
// THIS SOURCE IS 100% DETERMINISTIC AND SENDS NOTHING. CollectIDORCandidates reads only the stored
// corpus (manual_crawl_captures) and the authz_* tables; this file maps its output to pointers and
// reads the forbidden_to_do cells of the role-action matrix. No model call, no HTTP request. A
// candidate is SURFACED and RANKED, never auto-exploited: the operator runs the id-swap.
//
// FOUR HONESTY GUARDS ARE BAKED IN HERE AND IN THE MAPPERS BELOW:
//   (a) the auth is always labelled client-sent, never "enforced";
//   (b) schema-level PII never inflates strength or grade (IDOR pointers carry no grade/severity);
//   (c) the id-like-param blacklist lives in the collector, not here;
//   (d) nothing asserts owned-vs-third-party ownership: a candidate is "id-bearing plus a real id to
//       swap", and ownership is the operator's call via the two-identity replay.

// PointerAuthzCoverage is what this source contributed, derived from the counts, never a sentence
// about the state of any runner. A zero here is a gap in the authorization model, not a clean bill.
type PointerAuthzCoverage struct {
	IDORCandidates int `json:"idor_candidates"`
	// ReadError is set when the authz model could not be read. NOT KNOWING IS NOT CLEAN: an
	// unreadable table must never be mistaken for an empty one.
	ReadError string `json:"read_error,omitempty"`
	Note      string `json:"note"`
}

// collectAuthzPointers is source 4. IT FAILS CLOSED AND NEVER FAILS THE ENDPOINT: an unreadable
// authz model or a candidate-collector error is recorded in coverage and returns an empty slice with
// a nil error, because the other three sources have real pointers to show and failing the whole
// endpoint would hide those too. This is also what makes buildPointers behave exactly as today when
// there is no authorization data: an empty, clean return.
func collectAuthzPointers(ctx context.Context, scopeTargetID string) ([]Pointer, PointerAuthzCoverage, error) {
	cov := PointerAuthzCoverage{}

	candidates, err := CollectIDORCandidates(ctx, scopeTargetID)
	if err != nil {
		cov.ReadError = err.Error()
		cov.Note = authzCoverageNote(cov)
		return []Pointer{}, cov, nil
	}
	cov.IDORCandidates = len(candidates)

	cov.Note = authzCoverageNote(cov)
	return assembleAuthzPointers(candidates), cov, nil
}

// assembleAuthzPointers is the pure mapping from the join's output to pointers, with no database, so
// the mapping can be tested on seeded candidates. collectAuthzPointers does the read and hands the
// rows here. Only IDOR candidates become pointers: the RBAC forbidden-cell pointer kind was removed
// because a role-action matrix produces dozens of unattributed, ungraded rows that drown the list
// and are not an attack-vector lead; the RBAC model stays on the Authorization view, not here.
func assembleAuthzPointers(candidates []IDORCandidate) []Pointer {
	out := []Pointer{}
	for i := range candidates {
		out = append(out, idorCandidateToPointer(candidates[i]))
	}
	return out
}

// idorCandidateToPointer maps one IDOR candidate to a pointer.
//
// STRENGTH IS prior_finding (EvidenceRank 2) AND NO HIGHER. The candidate is a stored corpus
// observation, not a live two-identity replay diff, so it must rank below the external-tool and
// delta-checked bands. There is NO grade and NO severity: the worth of an IDOR is the object the
// swap reaches, which is unknown until the swap is run, and schema-level PII is a surface signal.
func idorCandidateToPointer(c IDORCandidate) Pointer {
	cc := c
	rank := EvidenceRank(ProvenancePriorFinding, false)
	nextTool, nextReason := pointerNextTool(pointerClassIDOR, nil)

	url := strings.TrimSpace(c.URL)
	urlOrigin := PointerURLFromVector
	urlNote := ""
	if url == "" {
		urlOrigin = PointerURLNone
		urlNote = pointerNoURLNote
	}

	return Pointer{
		ID:     PointerSourceAuthz + ":idor:" + authzCandidateKey(c),
		Source: PointerSourceAuthz,
		SourceDetail: "Authorization: this endpoint needs a sign-in, takes an id and returned an object that " +
			"belongs to a user.",
		AttackClass:      pointerClassIDOR,
		AttackClassLabel: pointerClassLabel(pointerClassIDOR),
		Grade:            "",
		GradeSource: "There is no grade, because the severity of an IDOR depends on the object that another id " +
			"returns. Fields for personal data in the response of an account without data are a hint, " +
			"not an impact.",
		Strength:       pointerStrengthFor(rank),
		StrengthRank:   rank,
		DeltaChecked:   false,
		VectorID:       c.VectorID,
		Method:         firstNonEmpty(c.Method, "GET"),
		URL:            url,
		URLOrigin:      urlOrigin,
		URLNote:        urlNote,
		Path:           c.Path,
		InsertionPoint: c.InsertionPoint,
		Parameter:      c.Param,
		Rule: "This endpoint needs a sign-in and returns an object that belongs to a user for the id in " +
			"the request. Swap the id and see whether the object of another account comes back.",
		Evidence:       idorCandidateEvidence(c),
		Deliverable:    pointerDeliverable(pointerClassIDOR, c.InsertionPoint),
		DeliveryNote:   pointerDeliveryNote(pointerClassIDOR, nextTool, c.InsertionPoint),
		NextTool:       nextTool,
		NextToolReason: nextReason,
		severity:       "",
		rowID:          firstNonEmpty(c.IdentityPatternID, c.VectorID),
		authzCandidate: &cc,
	}
}

// authzCandidateKey is a stable, single-path-segment id for an IDOR candidate, so the detail route
// {pointer_id} is never truncated by a slash in a url or a param name.
func authzCandidateKey(c IDORCandidate) string {
	key := firstNonEmpty(c.VectorID, c.URL) + "|" + c.InsertionPoint + "|" + c.Param
	return strings.NewReplacer("/", "_", " ", "_", "?", "_", "#", "_", ":", "_").Replace(key)
}

// idorCandidateEvidence is the one-line list snippet: the observed signals, never a claim of impact.
func idorCandidateEvidence(c IDORCandidate) string {
	parts := []string{}
	if c.HasOwnerField {
		parts = append(parts, "the response names an owner")
	}
	if c.HasPII {
		parts = append(parts, "the response has personal or financial fields")
	}
	if c.AuthClientSent {
		parts = append(parts, "the request sent its own credentials")
	}
	if strings.TrimSpace(c.KnownIDValue) != "" {
		parts = append(parts, "a real id to swap is known")
	}
	if c.IDLeaked {
		parts = append(parts, "another response shows the id")
	}
	if len(parts) == 0 {
		return strings.Join(c.Reasons, "; ")
	}
	return upperFirst(strings.Join(parts, "; ")) + "."
}

// authzCoverageNote writes the sentence from the counts. A read error says so; a double zero is a
// gap in the model, never a clean result.
func authzCoverageNote(cov PointerAuthzCoverage) string {
	if cov.ReadError != "" {
		return fmt.Sprintf("The authorization results could not be read completely (%s), so IDOR pointers can be "+
			"missing. This is not a clean result.", cov.ReadError)
	}
	if cov.IDORCandidates == 0 {
		return "There is no IDOR candidate for this target yet. Capture requests that need a sign-in and " +
			"have an id in them, then build the identity patterns in the Authorization section. Until " +
			"then this is a gap, not a clean result."
	}
	return fmt.Sprintf("%s from the captured traffic. Nothing was sent to test this, so swap the id yourself. The requests sent their own credentials, and nothing shows yet that the server checks who owns the id.",
		plural(cov.IDORCandidates, "IDOR candidate"))
}

// authzPointerDetail assembles the detail for an authz pointer. Only IDOR is served here now.
func authzPointerDetail(ctx context.Context, p Pointer, d PointerDetail) (PointerDetail, error) {
	return idorPointerDetail(ctx, p, d)
}

// idorPointerDetail surfaces the object-ref location, the guess tier, the id-leak source, the real
// id value, the client-sent caveat and the one operator action. The identity-pattern replay is read
// read-only when a pattern is attached; its absence is normal and said so.
func idorPointerDetail(ctx context.Context, p Pointer, d PointerDetail) (PointerDetail, error) {
	c := p.authzCandidate
	if c == nil {
		// Fail closed: still a valid record built from the pointer alone.
		c = &IDORCandidate{Method: p.Method, URL: p.URL, Path: p.Path, InsertionPoint: p.InsertionPoint, Param: p.Parameter}
	}

	var rawReq, respBody string
	var respStatus *int
	if id := strings.TrimSpace(c.IdentityPatternID); id != "" {
		_ = dbPool.QueryRow(ctx, `
			SELECT COALESCE(raw_request,''), response_status, COALESCE(response_body,'')
			FROM authz_identity_patterns WHERE id = $1`, id).Scan(&rawReq, &respStatus, &respBody)
	}

	if strings.TrimSpace(rawReq) != "" {
		d.Request = PointerEvidenceBlob{
			Raw:    rawReq,
			Origin: FindingRequestOrigin(rawReq),
			Note: "The recorded request of the identity pattern. Its id can be swapped. Send it again with the " +
				"session of a second account to see who may read the object.",
		}
	} else {
		d.Request = PointerEvidenceBlob{
			Raw:    "",
			Origin: "none",
			Note: "No recorded request is attached. The endpoint is listed below, with a real id if one is " +
				"known. Build the request from the captured request of the attack vector and send it with " +
				"the session of a second account.",
		}
	}

	respNote := "This is the object that the endpoint returned to the recorded account. The test is whether " +
		"the object of another account comes back when you swap the id."
	if respStatus != nil {
		respNote = fmt.Sprintf("HTTP %d. ", *respStatus) + respNote
	}
	if strings.TrimSpace(respBody) != "" {
		d.Response = PointerEvidenceBlob{Raw: respBody, Origin: "authz_identity_pattern_response", Note: respNote}
	} else {
		d.Response = PointerEvidenceBlob{Raw: p.Evidence, Origin: "idor_candidate_summary", Note: "A summary of what the captured traffic shows for this endpoint, not a full response."}
	}

	d.Baseline = PointerBaseline{
		Compared: false,
		What: "This is a possible IDOR and not a confirmed one. The id can be swapped and the endpoint " +
			"returns the object of a user. Whether the object of another account comes back is what you " +
			"have to test.",
	}

	means := []string{}
	if loc := strings.TrimSpace(c.IDLocation); loc != "" {
		means = append(means, "Where the id is: "+loc+".")
	}
	means = append(means, authzGuessTierSentence(*c))
	if c.IDLeaked {
		means = append(means, "You do not have to guess the id, because another response shows it ("+firstNonEmpty(c.IDLeakSource, "a list endpoint")+").")
	}
	if v := strings.TrimSpace(c.KnownIDValue); v != "" {
		means = append(means, "A real id to swap is already known: "+v+".")
	}
	d.Rule = PointerRule{
		Fired: p.Rule,
		Means: strings.Join(means, " "),
		DidNotEstablish: "It does not show that the server checks who owns the id. The request sent its own " +
			"credentials (a token or a cookie), and the server answered. Fields for personal data in the " +
			"response of an account without data are a hint, not an impact. To confirm it, send the " +
			"request with the session of a second account and compare the two bodies.",
	}
	d.Grade = PointerGrade{
		Value:  "",
		Source: "",
		Why:    "Test it with a second account to find out.",
	}

	// The IDOR panel. Built from the candidate only, in the same honesty-guarded phrasings used
	// elsewhere (idorAuthCaveat, authzGuessTierSentence), so it adds no new claim. object_ref names
	// what the endpoint returns WITHOUT asserting ownership (guard d); auth_caveat keeps it client-
	// sent (guard a); PII alone is named as a surface signal, never impact (guard b).
	objectRef := ""
	switch {
	case c.HasOwnerField:
		objectRef = "an object that names its owner or account"
	case c.HasPII:
		objectRef = "an object with fields for personal data (a hint, not a proven impact)"
	}
	d.Identity = &PointerIdentity{
		GuessTier:    c.GuessTier,
		GuessNote:    authzGuessTierSentence(*c),
		IDLocation:   c.IDLocation,
		ObjectRef:    objectRef,
		IDLeaked:     c.IDLeaked,
		IDLeakSource: c.IDLeakSource,
		KnownIDValue: c.KnownIDValue,
		AuthCaveat: "The recorded request sent its own credentials. Nothing here shows that the server checks " +
			"who owns the id.",
		OperatorAction: "Send exactly this request again with the session of a second account and the same id. If " +
			"the object of the first account comes back, that is the finding. If you get an empty body, " +
			"a 403 or only data of the second account, the access check works.",
		OwnershipNote: "Whose object this id belongs to is not known yet. The response to the swapped request shows " +
			"it.",
	}
	return d, nil
}

// authzGuessTierSentence turns the reused analyzeIdentifiers tier into one operator sentence,
// naming the needs-a-leak case for a UUIDv4.
func authzGuessTierSentence(c IDORCandidate) string {
	switch strings.ToLower(strings.TrimSpace(c.GuessTier)) {
	case "identifier_sequential", "uuid_v1", "sequential":
		return "The id counts up or contains a time, so you can try the ids next to it without a leak."
	case "object_id":
		return "The id looks like a MongoDB ObjectID. Part of it is a time, so there are far fewer possible " +
			"ids than it seems."
	case "uuid_v4", "uuid", "low":
		return "The id is a random UUID (version 4). It cannot be guessed, so you need a real one from " +
			"somewhere else before you can swap it."
	}
	if t := strings.TrimSpace(c.GuessTier); t != "" {
		return "How easy the id is to guess: " + t + "."
	}
	return "It is not known how easy this id is to guess."
}

// ---------------------------------------------------------------------------------------------
// The detail
// ---------------------------------------------------------------------------------------------

// buildPointerDetail fetches the bytes behind one pointer and assembles the full record.
func buildPointerDetail(ctx context.Context, p Pointer) (PointerDetail, error) {
	d := PointerDetail{Pointer: p, Path: pointerAttackPath(p)}
	switch p.Source {
	case PointerSourceReflection:
		return reflectionPointerDetail(ctx, p, d)
	case PointerSourceFinding:
		return findingPointerDetail(ctx, p, d)
	case PointerSourceTriage:
		return triagePointerDetail(ctx, p, d)
	case PointerSourceAuthz:
		return authzPointerDetail(ctx, p, d)
	}
	return d, fmt.Errorf("pointers: unknown source %q", p.Source)
}

// reflectionPointerDetail fills in the reflection pointer's evidence.
//
// THE RESPONSE IS A SNIPPET AND IS LABELLED AS ONE. vector_reflection_probes stores a window around
// the match rather than the whole body, and calling that "the response" would let an operator
// conclude from its absence that something was not in the response.
//
// THE CANARY COLUMN IS READ AND THEN USED ONLY ON THE ACTIVE BRANCH, for the reason
// pointerReflectionURL records: the passive pass overwrites status, evidence and detail on a row
// keyed (vector_id, parameter) and leaves probe_url and canary holding an earlier active attempt's
// values. All 34 passive rows on the measured corpus carry such a canary. Nothing this function
// emits for a passive row may come from either column.
func reflectionPointerDetail(ctx context.Context, p Pointer, d PointerDetail) (PointerDetail, error) {
	var evidenceSource, canary, detail, vectorRawRequest string
	err := dbPool.QueryRow(ctx, `
		SELECT COALESCE(pr.evidence_source,'active'), COALESCE(pr.canary,''), COALESCE(pr.detail,''),
		       COALESCE(av.raw_request,'')
		FROM vector_reflection_probes pr
		JOIN attack_vectors av ON av.id = pr.vector_id
		WHERE pr.id = $1`, p.rowID).Scan(&evidenceSource, &canary, &detail, &vectorRawRequest)
	if err != nil {
		return d, fmt.Errorf("pointers: reflection detail: %w", err)
	}

	d.Request = PointerEvidenceBlob{
		Raw:    vectorRawRequest,
		Origin: FindingRequestOrigin(vectorRawRequest),
		Note: "The captured request of the attack vector, with the real cookies, headers and body. The " +
			"probe puts its own value in one place of it, so this is not the exact request that the " +
			"probe sent.",
	}
	if evidenceSource == "passive" {
		d.Response = PointerEvidenceBlob{
			Raw:    p.Evidence,
			Origin: "evidence_snippet",
			Note:   "The part of the saved response around the match, not the whole body.",
		}
		d.Baseline = PointerBaseline{
			Compared: false,
			What: "Nothing was sent for this. The crawl sent the value and saved the response, and the value " +
				"was found in it. That is why this is the weakest kind of evidence.",
		}
	} else {
		d.Response = PointerEvidenceBlob{
			Raw:    p.Evidence,
			Origin: "evidence_snippet",
			Note:   "The part of the response around the test value, not the whole body.",
		}
		d.Baseline = PointerBaseline{
			Compared: true,
			What: "The probe sent the test value " + canary + ", which the application had never seen. It cannot have been in the response before, so it " +
				"is there because of the probe.",
		}
	}

	d.Rule = PointerRule{
		Fired: p.Rule,
		Means: "The input reaches the body of the response. The next question is whether it lands in a " +
			"place where it can run. This check did not test that.",
		DidNotEstablish: "It does not show that a script can run. " + detail + " Whether a browser runs a payload here was not tested, and for a value from captured " +
			"traffic nothing dangerous was ever sent.",
	}
	d.Grade = PointerGrade{
		Value:  p.Grade,
		Source: p.GradeSource,
		Why:    reflectionGradeWhy(p),
	}
	if p.AttackClass == triage.ClassRedirect.String() {
		d.Rule.Means = "This input reaches the address the browser is sent to."
		d.Rule.DidNotEstablish = "Whether the page also accepts an address on another site. The test word is not an address."
		d.Grade.Why = "Graded low until a redirect to another site has been seen."
	}
	return d, nil
}

// reflectionGradeWhy explains the grade in terms of the three things XSSCandidateGrade reads: the
// status, whether the content type renders, and whether the insertion point is attacker-deliverable.
func reflectionGradeWhy(p Pointer) string {
	renders := ReflectionContentTypeRenders(p.ContentType)
	parts := []string{}
	if renders {
		parts = append(parts, fmt.Sprintf("A browser shows %s as a page, so a payload has a place to run.",
			firstNonEmpty(p.ContentType, "a response without a content type, which the browser has to guess,")))
	} else {
		parts = append(parts, fmt.Sprintf("A browser does not show %s as a page, so a payload has no place to run unless you can "+
			"change the content type.", p.ContentType))
	}
	if !p.Deliverable {
		parts = append(parts, "A link alone cannot set this value, so this is self-XSS until you show another way.")
	}
	return strings.Join(parts, " ")
}

// findingPointerDetail fills in a prior finding's evidence, reusing the framework's own
// reproduction builder and explanation reference so this screen and the findings modal agree.
func findingPointerDetail(ctx context.Context, p Pointer, d PointerDetail) (PointerDetail, error) {
	var tool, kind, payload, rawReq, rawResp, evidence, vecRawReq, vecEvURL string
	err := dbPool.QueryRow(ctx, `
		SELECT f.tool, f.kind, f.payload, f.raw_request, f.raw_response, f.evidence,
		       COALESCE(av.raw_request,''), COALESCE(av.evidence_url,'')
		FROM vector_findings f
		LEFT JOIN attack_vectors av ON av.id = f.vector_id
		WHERE f.id = $1`, p.rowID).
		Scan(&tool, &kind, &payload, &rawReq, &rawResp, &evidence, &vecRawReq, &vecEvURL)
	if err != nil {
		return d, fmt.Errorf("pointers: finding detail: %w", err)
	}

	repro := BuildFindingReproduction(FindingForRepro{
		Tool: tool, Kind: kind, Method: p.Method, InsertionPoint: p.InsertionPoint,
		Param: p.Parameter, Payload: payload, URL: p.URL, Evidence: evidence,
		RawRequest: rawReq, VectorRawRequest: vecRawReq, VectorEvidenceURL: vecEvURL,
	})
	explain := ExplainFindingForVector(tool, kind, p.InsertionPoint)

	requestOrigin := FindingRequestOrigin(rawReq)
	responseOrigin := FindingResponseOrigin(rawResp)
	requestNote := findingEvidenceNote(tool, requestOrigin, responseOrigin)
	// THE REPRODUCTION IS BUILT FROM p.URL, so when that URL was composed rather than captured the
	// curl below is an inferred request and has to say so here, where the operator is about to
	// copy it. Papering over the empty url column is the right thing for this screen to do and a
	// silent paper over is not.
	if strings.TrimSpace(p.URLNote) != "" {
		requestNote = strings.TrimSpace(requestNote + " " + p.URLNote)
	}
	d.Request = PointerEvidenceBlob{
		Raw: rawReq, Origin: requestOrigin, Note: requestNote,
	}
	d.Response = PointerEvidenceBlob{Raw: rawResp, Origin: responseOrigin}
	d.Baseline = PointerBaseline{
		Compared: false,
		What: tool + " made its own comparison, which is not visible here. That is why an earlier finding ranks " +
			"below a test whose comparison is known, however severe the tool calls it.",
	}
	d.Rule = PointerRule{
		Fired:           p.Rule,
		Means:           explain.WhatItProved,
		DidNotEstablish: explain.WhatItDidNotProve,
	}
	d.Grade = PointerGrade{
		Value:  p.Grade,
		Source: p.GradeSource,
		Why:    strings.TrimSpace(explain.SeverityNote),
	}
	d.Explain = &explain
	d.Reproduction = &repro
	return d, nil
}

// triagePointerDetail fills in a triage verdict's evidence: the wire record of the probe the
// verdict cites, which is the answer to "did what we asked for actually go out" and the reason a
// triage pointer can be trusted further than a signature match.
func triagePointerDetail(ctx context.Context, p Pointer, d PointerDetail) (PointerDetail, error) {
	var reason, provenance, provenanceDetail, phrase, markerForm string
	var deltaChecked bool
	var evidenceOrdinal int64
	err := dbPool.QueryRow(ctx, `
		SELECT v.reason, v.provenance, v.provenance_detail, COALESCE(v.evidence_phrase,''),
		       COALESCE(v.evidence_marker_form,''), v.delta_checked, v.evidence_ordinal
		FROM triage_verdicts v WHERE v.id = $1`, p.rowID).
		Scan(&reason, &provenance, &provenanceDetail, &phrase, &markerForm, &deltaChecked,
			&evidenceOrdinal)
	if err != nil {
		return d, fmt.Errorf("pointers: triage detail: %w", err)
	}

	// The wire record for the probe this verdict cites. It is the answer to "did what we asked for
	// actually go out", and it is the reason a triage pointer can be trusted more than a signature.
	var logical, wire, container []byte
	var survived, containerName, transportErr string
	var httpStatus int
	_ = dbPool.QueryRow(ctx, `
		SELECT fid.logical, fid.wire, fid.container, fid.survived, fid.container_name,
		       fid.transport_err, fid.http_status
		FROM triage_fidelity fid
		JOIN triage_verdicts v ON v.run_id = fid.run_id
		WHERE v.id = $1 AND fid.ordinal = v.evidence_ordinal
		ORDER BY fid.attempt DESC LIMIT 1`, p.rowID).
		Scan(&logical, &wire, &container, &survived, &containerName, &transportErr, &httpStatus)

	d.Request = PointerEvidenceBlob{
		Raw:    string(container),
		Origin: "triage_fidelity_container",
		Note: fmt.Sprintf("The %s as it was sent. The test asked for %d bytes and %d were sent. State of the payload: "+
			"%s.",
			firstNonEmpty(containerName, "container"), len(logical), len(wire), survived),
	}
	d.Response = PointerEvidenceBlob{
		Raw:    phrase,
		Origin: "evidence_phrase",
		Note:   fmt.Sprintf("The text in the response that this check found (form %q, HTTP %d).", markerForm, httpStatus),
	}
	d.Baseline = PointerBaseline{
		Compared: deltaChecked,
		What: map[bool]string{
			true: "The response was compared with a normal one, so the payload changed something. This is more " +
				"than a text that was there anyway.",
			false: "A text matched, and it may have been in the normal response all along.",
		}[deltaChecked],
	}
	d.Rule = PointerRule{
		Fired:           p.Rule,
		Means:           firstNonEmpty(provenanceDetail, "Recorded by "+firstNonEmpty(provenance, "a source without a name")+"."),
		DidNotEstablish: "It does not show that the bug is real. This is a reason to run a tool here, not a finding.",
	}
	d.Grade = PointerGrade{Value: p.Grade, Source: p.GradeSource, Why: reason}
	return d, nil
}
