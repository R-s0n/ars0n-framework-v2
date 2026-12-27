package utils

import "strings"

// What a finding from a given tool actually means, as hard-coded reference attached to every
// matching result.
//
// GENERATED CONTENT, hand-reviewed. Every entry was drafted against the tool's own parser and
// documentation and then put through an adversarial pass whose only job was to find overclaiming.
// That pass changed real things: dalfox V was rewritten because its detection_method distinguishes
// a PARSED-position judgement from an out-of-band callback, and only the second is execution.
//
// The field this file exists for is WhatItDidNotProve. The gap between what a tool observed and
// what a reader will assume it proved is where this project has repeatedly been misled, so every
// entry has to state it and a test enforces that.
//
// Keyed by tool and kind, with a "*" entry per tool so an unenumerated kind degrades to something
// honest rather than to nothing.
//
// The access bypass and prototype pollution entries were TRIMMED BY HAND after review. The
// generated versions ran to twelve and twenty-one validation steps, most of which were triage and
// reporting advice rather than validation. An explanation nobody finishes reading protects nobody.

// FindingExplanation is the reference text shown beside a finding.
type FindingExplanation struct {
	Title             string   `json:"title,omitempty"`
	WhatItProved      string   `json:"what_it_proved,omitempty"`
	WhatItDidNotProve string   `json:"what_it_did_not_prove,omitempty"`
	WhyItMatters      string   `json:"why_it_matters,omitempty"`
	FalsePositive     string   `json:"false_positive_looks_like,omitempty"`
	SeverityNote      string   `json:"severity_note,omitempty"`
	ValidationSteps   []string `json:"validation_steps,omitempty"`
	References        []string `json:"references,omitempty"`
}

// ExplainFinding looks up the reference for one finding, falling back to the tool's default.
func ExplainFinding(tool, kind string) FindingExplanation {
	if entry, ok := findingExplanations[tool+"|"+kind]; ok {
		return entry
	}
	if entry, ok := findingExplanations[tool+"|*"]; ok {
		return entry
	}
	return FindingExplanation{}
}

// findingVictimDelivered is the set of tools in this file whose findings need a VICTIM to run the
// payload, which is the only case where delivery can gate severity.
//
// Everything else here is server side. A SQL injection, an access-control bypass or an error
// signature is exploited by the attacker sending their OWN request, so a cookie or header vector is
// exactly as reachable as a query one and there is no gate to apply. Gating those would be the same
// overclaim in the other direction, and this file exists to stop overclaiming.
var findingVictimDelivered = map[string]bool{
	"dalfox":  true,
	"domdig":  true,
	"pphack":  true,
	"xssfuzz": true,
}

// FindingDeliveryNote is the ONE place the DELIVERY half of severity lives for this file.
//
// SEVERITY IS EXECUTION AND DELIVERY. Every SeverityNote below reasons only about execution, so a
// payload that runs in a cookie the victim sets on themselves walked all the way to high while the
// MCP guidance layer called the same row not_enough_info. Two screens, opposite answers.
//
// THE RULE IS NOT THIS FILE'S INVENTION and the other copies are named so they can be kept in step:
// docker/mcp-server/src/guidance/scanning.js under manage_xss.rule says a query, path or fragment
// vector stays deliverable whatever its grade, while a cookie or header vector is self-XSS and
// not_enough_info until a NAMED chain is demonstrated. The Go copy that grades probe rows on it is
// XSSCandidateGrade in reflectionProbe.go, via XSSCandidateChain.
//
// WHICH POINTS THOSE ARE IS NOT RESTATED HERE. It calls ReflectionInsertionPointDeliverable, because
// two lists is how the content type rule diverged across three layers earlier in this project.
//
// One sentence, appended rather than copied into twenty-nine paragraphs, and empty whenever the
// gate does not bite: a note that fires on every row says nothing.
// findingVictimDelivered names the tools whose findings need a VICTIM to reach the payload. Only
// dalfox can currently trip the gate, because domdig, xssfuzz and pphack are all restricted to
// insertion points that are already deliverable (xssOptions.go, miscTools.go). The others are kept
// so a later widening of any of their InsertionPoints does not silently lose the gate.
func FindingDeliveryNote(tool, insertionPoint string) string {
	if !findingVictimDelivered[strings.ToLower(strings.TrimSpace(tool))] {
		return ""
	}
	if ReflectionInsertionPointDeliverable(insertionPoint) {
		return ""
	}
	// THE CHAIN IS NAMED PER POINT, because the three cookie chains do not reach a body and saying
	// they do is worse than saying nothing. A review caught the first version handing the operator
	// "CRLF into Set-Cookie, a cookie write from a sibling subdomain, a cache poison" for a BODY
	// vector, along with the claim that the victim's browser "sets" a body value. It does not, and
	// dalfox does reach body, so that wrong sentence was reachable in production.
	//
	// ReflectionInsertionPointDeliverable's own comment already knew the right answer for body and
	// this is where it gets said: a cross-site form POST reaches a form-encoded endpoint with no
	// CSRF token, which is a real chain and a named one, but a chain rather than a link.
	switch strings.ToLower(strings.TrimSpace(insertionPoint)) {
	case "body":
		return "A link cannot carry a value in the body, so on its own this is self-XSS. You can report it " +
			"once you show a chain that sends it for the victim. The usual one is a cross-site form POST " +
			"to an endpoint that accepts form data and has no CSRF token."
	default:
		return "The payload is in a " + strings.ToLower(strings.TrimSpace(insertionPoint)) +
			" that the victim's own browser sends, so this is self-XSS until you show a chain that sets it " +
			"for the victim: CRLF injection into Set-Cookie, a cookie written from another subdomain, or " +
			"cache poisoning."
	}
}

// ExplainFindingForVector is ExplainFinding with the delivery half of severity added for the
// insertion point the finding was actually aimed at. Callers that know the insertion point should
// use this one; ExplainFinding is the same answer for an unknown point.
func ExplainFindingForVector(tool, kind, insertionPoint string) FindingExplanation {
	out := ExplainFinding(tool, kind)
	if note := FindingDeliveryNote(tool, insertionPoint); note != "" {
		out.SeverityNote = strings.TrimSpace(out.SeverityNote + " " + note)
	}
	return out
}

// forbidden and nomore403 report the same finding, and so do the two pphack entries.
var accessBypassExplanation = FindingExplanation{
	Title:             "Possible access control bypass: check that the answer shows the protected content",
	WhatItProved:      "The tool changed a request that was refused, with another header, path or method, and got an answer that was not a refusal. The framework then sent the changed request again and compared it with a normal one: the same request without the added header or, when the change is in the address, a request for a made-up address of the same length. The two pages were different.",
	WhatItDidNotProve: "It did not prove that the answer shows the protected content. A page can differ from the denial and from the normal page and still show nothing private, for example a login page or a page that changes on its own. The status code alone proves nothing.",
	WhyItMatters:      "In a real bypass, someone reaches what the application meant to refuse. The cause is almost always that two parts of the application look at different things: the check looks at the path of the request, and the routing follows the header.",
	FalsePositive:     "The changed request reached a different address that is open to everyone, and the extra header did nothing. The tools themselves compare an answer only with the denial page, so an open page with another length looks like a bypass to them. On ginandjuice.shop, PortSwigger's practice site, two of three reported bypasses were exactly this. The comparison described above removes most of these, but a page that changes with every request can still get through.",
	SeverityNote:      "Treat it as a possible bypass, medium at most, until you have looked at the page. It is high or critical only when you can name something in the response that the denial did not show. A redirect is low, because it often leads to the login page.",
	ValidationSteps: []string{
		"Request the protected address normally and check that it is still refused. Note the status and the length.",
		"Request the URL of the finding without the extra header. This is the comparison that rules out most false positives.",
		"Send the request of the finding.",
		"Compare the result with that normal request first, and with the refusal second. If the page is the same as in the normal request, the header did nothing and this is not a bypass.",
		"If it is different, name the protected content: something in the response that the refusal did not show, such as a username or an admin control. Another length is not enough, because pages change on their own.",
	},
	References: []string{
		"https://portswigger.net/web-security/access-control",
		"https://cwe.mitre.org/data/definitions/284.html",
	},
}

// The two notes these tools leave are not bypasses, so the default entry would be wrong for them.
var bypassNoteExplanation = FindingExplanation{
	Title:             "Results that did not pass the check: a note, not a bypass",
	WhatItProved:      "The tool reported these results, and none of them passed the comparison with a normal request. The evidence lists each one with the reason and, if the tool gave one, its curl command.",
	WhatItDidNotProve: "It did not prove that there is no bypass. Some results could not be compared, for example because the request can change data, because the technique needs a special request that cannot be repeated here, or because there were too many results for one scan. Check those by hand.",
	SeverityNote:      "Info. There is nothing to report until you have confirmed one of the results by hand.",
	ValidationSteps: []string{
		"Read the reason for each result in the evidence. control-reproduced-it, empty-body and no-response mean that it is not a bypass.",
		"For any other reason, send the curl command of the result and a normal request, and compare the two pages.",
	},
	References: []string{
		"https://portswigger.net/web-security/access-control",
		"https://cwe.mitre.org/data/definitions/284.html",
	},
}

var bypassStaleExplanation = FindingExplanation{
	Title:             "This address does not refuse the request any more",
	WhatItProved:      "The unchanged request was answered, so there is nothing to bypass. The address refused it when it was added to the list.",
	WhatItDidNotProve: "It did not prove that the address is meant to be open. If it should be protected, the missing check is a finding of its own.",
	SeverityNote:      "Info, unless the page shows something that not everyone should see.",
	ValidationSteps: []string{
		"Request the address normally, without signing in, and look at the page.",
		"Decide whether everyone should see it. If not, report the missing access control.",
		"Consolidate again to update the list of addresses.",
	},
	References: []string{
		"https://portswigger.net/web-security/access-control",
		"https://cwe.mitre.org/data/definitions/284.html",
	},
}

var prototypePollutionExplanation = FindingExplanation{
	Title:             "Client-side prototype pollution: the pollution is proven, the impact is not",
	WhatItProved:      "pphack opened the page in a headless browser with a crafted query string and read the injected property back from Object.prototype. So the pollution was seen and not guessed.",
	WhatItDidNotProve: "It did not prove an impact. A polluted prototype is only a first step. It becomes a vulnerability when code on the page reads a property that it never set and does something dangerous with it. Such code is called a gadget.",
	WhyItMatters:      "With a gadget this becomes DOM XSS, a script loaded from an origin that the attacker controls, or a way around a check in the browser. Without one it is a weakness that nobody can use yet.",
	FalsePositive:     "The page sets the property itself, so it is there without any pollution. Open the same page without the payload to tell the two apart.",
	SeverityNote:      "The finding shows high, which is right once you have found a gadget. Until then, report it as a pollution without a known impact and say so. pphack does not give the same result every time: it found a real case in 3 of 6 identical runs, so one check without a result proves nothing.",
	ValidationSteps: []string{
		"Open the URL in a browser. curl cannot check this: the JavaScript of the page causes the pollution, so the HTML is the same either way.",
		"Read the injected property from the prototype in the console. The steps to reproduce name the key of this finding. pphack uses a new random key for each run.",
		"Check that the prototype has changed and not just one object: an empty object literal should have the value too.",
		"Open the same page without the payload and check again. The property has to be gone.",
		"If the check fails, reload the page a few times before you decide. Whether the pollution happens depends on the timing of the page, and pphack does not catch it every time.",
		"To show an impact, find a gadget: a place where the page reads a property that it never set. One example is a setting that it uses as the src of a script it adds.",
	},
	References: []string{
		"https://portswigger.net/web-security/prototype-pollution",
		"https://cwe.mitre.org/data/definitions/1321.html",
	},
}

var findingExplanations = map[string]FindingExplanation{
	"dalfox|*": {
		Title:             "Dalfox finding of another type: read the detection method and the evidence first",
		WhatItProved:      "Dalfox 3.2.1 has four types of finding. V means \"Dalfox asserts this input is exploitable. Act on it.\" R means \"The payload came back in the response, but its position was not confirmed exploitable.\" A is a label for a method, static analysis of the scripts, and not a level of proof. I means \"Not an XSS claim at all\": it reports an outdated JavaScript library (CWE-1104, not CWE-79) and appears only when you turn on --detect-outdated-libs, which is off by default. For any other letter, read three things: the type, the detection method (reflection, dom-verification, ast, oob or library) and the words in brackets at the end of the evidence, which name the check or the decoding that Dalfox used. Dalfox 3 has no headless browser, and its own guide uses the word \"executed\" only for the detection method oob.",
		WhatItDidNotProve: "The letter alone does not tell you how strong the proof is, and Dalfox plans to change it. Its guide says to select static analysis findings by the detection method ast and not by type A. So do not treat an unknown letter like a V. Severity and confidence are Dalfox's own ratings. Confidence is only ever high or low, and neither of the two measures an impact. The detection method oob means that a blind payload called back to a collector. That proves that it ran somewhere, but not which request, which user or which origin, and it happens only when you set a callback address (-b or --blind-oob). The detection method library is a version number read from a <script> tag. No payload is involved.",
		WhyItMatters:      "A newer version of Dalfox can add types that have no explanation here yet. Rely on the evidence and the detection method. The letter is the one part that Dalfox has said it will change.",
		FalsePositive:     "A finding that looks serious but has no request and no check in a browser behind it. An I finding read as an XSS: an outdated jQuery or AngularJS version is a fact about a component, but it appears in the same list as V and A. A library finding that shows Dalfox's default severity and no request that you can repeat. An oob finding reported for one parameter although every attack vector in the scan used the same callback address.",
		SeverityNote:      "Use Dalfox's severity as a starting point. Rely on it only after a browser shows that the script ran, or after a callback that belongs to exactly one injection point. Rate an unknown letter as medium or as Dalfox does, whichever is lower, until you understand its detection method. I findings are informational. Never report one as XSS.",
		ValidationSteps: []string{
			"Read the detection method first, not the letter. reflection: a payload was found in a response. dom-verification: Dalfox parsed a response and checked the position. ast: static analysis from source to sink, no payload was sent. oob: a blind payload called back. library: a version number.",
			"Read the words in brackets at the end of the evidence. For dom-verification they name one of five positions: Dalfox's marker found with a CSS selector; an executable scheme (javascript: or data:text/html) in a dangerous attribute; an injected element with a handler that calls a sink; a sink call inside a <script>, where the parsed code includes the payload; or a breakout from an inline handler. For reflection they say how Dalfox had to read the response to find its payload. If they mention decoding, the application encoded your characters. The exact words change between versions, so go by what they say.",
			"Check whether the finding has a request and a response. With them, you can send the request again. Without them, the finding comes from static analysis or from a version check, and there is nothing to send.",
			"If there is a request, send it again with curl, with the same request line, Host and headers, and check that the response is still the same.",
			"For every type, open the URL in a real browser with the developer tools open before you say that a script ran. Dalfox 3 never opened one.",
			"Check that Dalfox finished. If the scan ended early, for example with SESSION_LOST, \"no other findings\" means \"not scanned\" and not \"clean\".",
		},
		References: []string{
			"https://github.com/hahwul/dalfox",
			"https://dalfox.hahwul.com/guide/detection-model/",
			"https://dalfox.hahwul.com/reference/cli/",
			"https://portswigger.net/web-security/cross-site-scripting/",
			"https://cwe.mitre.org/data/definitions/79.html",
			"https://cwe.mitre.org/data/definitions/1104.html",
			"https://owasp.org/www-community/attacks/xss/",
		},
	},
	"dalfox|A": {
		Title:             "Dalfox A: a path from source to sink in the JavaScript. No payload was sent",
		WhatItProved:      "Dalfox read the scripts of the page and found that data flows from a named DOM source to a named dangerous sink. The evidence is the whole finding and looks like this: \"URL:LINE:COL - DOM-based XSS via SOURCE to SINK (Source: ..., Sink: ...)\". An example from ginandjuice.shop, PortSwigger's practice site: \"https://ginandjuice.shop/blog/?back=%2Fblog%2F&search=rs0n:7:29 - DOM-based XSS via URLSearchParams.get(search) to document.write (Source: URLSearchParams.get(search), Sink: document.write)\". You can check that path by eye: the page loads /resources/js/deparam.js and /resources/js/searchLogger.js, and the search value reaches a document.write of an <img src=...> string. Dalfox knows many sinks (including document.write, innerHTML, outerHTML, insertAdjacentHTML, createContextualFragment, setTimeout, setInterval, Function, location.href/assign, srcdoc, setAttribute, DOMParser.parseFromString, setHTMLUnsafe) and sources (including URLSearchParams.get, location.hash/search/pathname, document.referrer, document.cookie, window.name, postMessage event.data, localStorage.getItem, XHR responseText), so the names mean what they say.",
		WhatItDidNotProve: "No payload was sent and nothing came back. This is static analysis of code, so the finding has no request and no response. The payload shown, for example \"search=<img src=x onerror=alert(1) class=dlx65461efe>\", is a proof of concept that Dalfox built from the type of the sink. It was never delivered. Static analysis cannot see a sanitizer inside a function that it did not follow, a DOMPurify call that runs later, whether the code before the sink is ever reached, or whether the application accepts a value that gets there. The insertion point does not describe this finding either. Dalfox analyzes the page wherever the scan was aimed, so a scan of a cookie can report a source in the query string, such as URLSearchParams.get(search). Trust the source in the evidence, not the insertion point. Dalfox itself calls A a label for the method and not a claim that the input is exploitable.",
		WhyItMatters:      "Checks of the server's responses cannot see DOM XSS. Among these tools, this is the check that finds it without a browser. When it is right, it is a full CWE-79 that no proxy log would have shown. When it is wrong, you lose little, because the check is reading a dozen lines of JavaScript.",
		FalsePositive:     "The source and the sink exist, but no value from an attacker travels between them. Common cases: the value passes a sanitizer in a helper that Dalfox did not follow; the code before the sink runs only for values that the server never returns; the sink is location.assign and the code puts a fixed origin in front, so you control only a path; or the script belongs to a library and never runs. Watch for duplicates too. One scan had eight A findings with the same place in the script, the same source and the same sink. Only the loaded URL and Dalfox's random dlx class name were different. That is one bug, not eight. Group by script, source and sink before you count or report.",
		SeverityNote:      "Dalfox rates A as medium, and that is the right rating for now. High confidence means high confidence in the path through the code, not in an exploit. Raise it to high only after a browser shows that the script ran. Do not report it on its own: a path from source to sink without a working URL is a note from a code review, not a vulnerability report.",
		ValidationSteps: []string{
			"Write down three things from the evidence: the source, the sink and the URL that Dalfox looked at. Ignore the payload for now. It was never sent.",
			"Get the page and find the script: `curl -s \"URL_FROM_EVIDENCE\" -o page.html ; grep -n \"SINK_NAME\" page.html`. If the sink is not in the HTML, it is in a linked script: get each file in the <script src> list and search those. On ginandjuice.shop the code is in /resources/js/searchLogger.js and /resources/js/deparam.js, not in the page.",
			"Do not look for the place by the :LINE:COL at the end. Dalfox counts inside the script that it parsed, so the line often does not match the file. Search for the name and read the lines around it.",
			"Follow the value by hand and check that nothing encodes it between the source and the sink. Dalfox knows encodeURIComponent, encodeURI, DOMPurify.sanitize, escapeHtml, htmlEncode, he.encode and createTextNode. If one of them is on the path and Dalfox still reported it, the finding is wrong.",
			"Check that an attacker controls the source at that URL. URLSearchParams.get('search') is the query string. location.hash is the fragment, which never reaches the server. document.referrer and window.name need a visit to a page that you control first.",
			"Build a payload for the sink, not from the payload shown. A document.write of '<img src=\"...'+q+'...\">' needs you to close the attribute and the tag, so use \"><img src=x onerror=alert(1)> and not a bare <img>. An innerHTML sink needs an element other than <script> that has a handler. A setTimeout or Function sink needs a bare expression.",
			"Open the URL in a real browser with the developer tools open and check that the alert appears. Do not skip this: no browser was involved in this finding.",
			"Compare with a harmless value. Open the same URL with a plain marker in the source parameter, and check that nothing runs and that the marker appears at the sink. This shows that the sink works and that the alert does not come from somewhere else on the page.",
		},
		References: []string{
			"https://github.com/hahwul/dalfox",
			"https://dalfox.hahwul.com/guide/detection-model/",
			"https://dalfox.hahwul.com/reference/cli/",
			"https://portswigger.net/web-security/cross-site-scripting/dom-based",
			"https://portswigger.net/web-security/cross-site-scripting/dom-based/lab-document-write-sink",
			"https://portswigger.net/web-security/cross-site-scripting/cheat-sheet",
			"https://cwe.mitre.org/data/definitions/79.html",
		},
	},
	"dalfox|R": {
		Title:             "Dalfox R: the payload came back in the response, in a place that is not confirmed as exploitable",
		WhatItProved:      "Dalfox sent a payload and found it in the response. That is all, and Dalfox says so: \"The payload came back in the response, but its position was not confirmed exploitable.\" The most useful part is easy to miss: the words in brackets at the end of the evidence. They say how Dalfox had to read the response before it found its own payload. If they mention decoding, the application encoded your characters and Dalfox decoded them to get a match. The inject type can add a detail, such as inHTML-HPP for a parameter that was sent twice. The finding has the request and the response, so you can check the reflection yourself.",
		WhatItDidNotProve: "It did not prove that the payload is in a place where it can run. Dalfox checked the position too, and that check failed. If it had succeeded, this would be a V. So an R is closer to a negative result than to a positive one. If the evidence mentions decoding, it is weaker still: the response has &lt; and &gt; where the payload had < and >, which means that the application encodes correctly. Many R payloads are schemes such as javascript:alert(1). They mean nothing unless the value lands in an href, src, action or formaction attribute or in a location assignment. A javascript: string in the text of a page is harmless. The exact words in the evidence change between versions, so go by what they say.",
		WhyItMatters:      "Dalfox gives an R the severity info and low confidence, and it usually belongs there. Look closer in two cases. In the first, the evidence shows a plain reflection without decoding, the payload is a scheme, and it landed in an attribute that holds a URL. In the second, the same parameter also has a V or an A finding. Then the R supports that finding and is not one of its own.",
		FalsePositive:     "An R does not claim an exploit, so most R findings are not false but simply not findings. These cost the most time: a scheme such as javascript:alert(1) in normal page text or in a JavaScript string, where it means nothing; a reflection that exists only after decoding, which proves that the encoding works; and a reflection in a JSON response with a Content-Type that no browser shows as a page. An example from ginandjuice.shop, PortSwigger's practice site: category=javascript:alert(1) on /catalog lands in const selectedCategory = \"...\"; and a javascript: prefix does nothing inside a string in double quotes. The value is unencoded there, and encoded in the hidden input above it.",
		SeverityNote:      "Info, and it should stay info. Raising an R because the payload looks dangerous is the most common mistake with these results. If your check shows that a script runs, report a reflected XSS with the severity that the position and the session justify. If it does not, there is nothing to report.",
		ValidationSteps: []string{
			"Read the words in brackets at the end of the evidence first. If they mention decoding, the application encoded your characters and you can usually stop here.",
			"Send a marker that cannot be confused with the page: `curl -sG \"https://TARGET/PATH\" --data-urlencode \"PARAM=rs0nMARKER\" | grep -n rs0nMARKER`. Every match is a reflection of its own, with its own context.",
			"Name the context of each match: HTML text, an attribute value with quotes, an attribute value without quotes, a JavaScript string, JavaScript outside a string, an attribute that holds a URL, an HTML comment or JSON.",
			"Send the characters that this context needs in one request, URL encoded, and look for them unencoded in the response. HTML text needs < and >. An attribute with quotes needs its quote. A JavaScript string needs its quote or </script. An attribute that holds a URL needs an executable scheme at the start. If they come back encoded, the reflection is harmless.",
			"Only if they come back unencoded, build a payload for that context and open it in a browser with the developer tools open.",
			"Check the Content-Type: `curl -sI \"https://TARGET/PATH?PARAM=x\" | grep -i content-type`. A reflection in application/json that no browser shows as HTML is not XSS, and Dalfox does not check this.",
		},
		References: []string{
			"https://github.com/hahwul/dalfox",
			"https://dalfox.hahwul.com/guide/detection-model/",
			"https://dalfox.hahwul.com/reference/cli/",
			"https://portswigger.net/web-security/cross-site-scripting/reflected",
			"https://portswigger.net/web-security/cross-site-scripting/contexts",
			"https://cwe.mitre.org/data/definitions/79.html",
			"https://owasp.org/www-community/attacks/xss/",
		},
	},
	"dalfox|V": {
		Title:             "Dalfox V: Dalfox says that this input is exploitable. The detection method tells you whether anything ran",
		WhatItProved:      "Dalfox uses V for two different kinds of proof, so read the detection method first. With dom-verification, the usual case, Dalfox sent the payload, parsed the response and found the payload in a place where a browser would run it as script. The words in brackets at the end of the evidence name the place. Dalfox 3.2.1 has five: Dalfox's marker found with a CSS selector; an executable scheme (javascript: or data:text/html) in a dangerous attribute; an injected element with a handler that calls a sink; a sink call inside a <script>, where the parsed code includes the payload; and a breakout from an inline handler. With oob, a blind payload called back to a collector. That is Dalfox's only proof that something ran, and it happens only when you set a callback address (-b or --blind-oob). Dalfox's own text for a V is \"Dalfox asserts this input is exploitable. Act on it.\" The finding has the exact request and response, so you can send it again. An example from ginandjuice.shop, PortSwigger's practice site: GET /catalog?searchTerm=X puts X unencoded into a JavaScript string in single quotes, \"var searchText = 'rs0nMARKER';\", so a payload that closes the string and adds a statement lands where it can run.",
		WhatItDidNotProve: "With dom-verification, nothing ran. Dalfox 3 is a new version in Rust (the Go version is frozen on the v2 branch) and has no headless browser. It parses the text of the response and does not load the page. Its own guide says to avoid the word \"executed\" for anything but oob. Such a check cannot see a Content-Security-Policy that blocks the injected handler, a sanitizer that runs after the page is shown, a framework that encodes the value again when it starts in the browser, or whether the code is ever reached. With oob, a callback proves that the payload ran somewhere, but not which request, which user or which origin caused it, and not that it works the way you want to deliver it. Neither method proves an impact: alert(1) in a JavaScript string shows that you control the script, not that this origin holds anything valuable.",
		WhyItMatters:      "V is the strongest result that Dalfox gives, and the one that people act on without checking. It is right often enough to be trusted and wrong often enough to need a check: open a dom-verification V in a browser once. If it runs there, it is CWE-79 with real impact on a session of the same origin, and with the request at hand the report is easy to write.",
		FalsePositive:     "The payload is in the response and the place is plausible, but the browser never runs it. There are three common cases. First, a Content-Security-Policy: the page sends script-src 'self', the browser blocks the injected handler and shows a violation in the console, and the finding still says V. Second, a place that is real but harmless: a scheme in an attribute that the page never opens, or an element inside a <template> or <noscript> that never becomes part of the page. Third, a JavaScript string where the server encodes the quote, so the payload closes nothing. In all three no alert appears in the browser, and what you have is a reflection. With oob the usual mistake is where it came from: another injection point, another page, or a payload that an earlier scan left behind.",
		SeverityNote:      "Report it as high only after a browser confirms execution. Before that, a dom-verification V is medium at most: the position is well documented, but nothing has run yet. An oob V did run and can be high as a technical fact, but say in the report that the way it is delivered is unknown until you have tested again with a separate callback address for each attack vector. After that, the severity depends on what the origin holds. A reflected XSS that needs a crafted link is usually medium to high. The same script inside a signed-in session is high.",
		ValidationSteps: []string{
			"Read the detection method first. dom-verification: a parsed response and no browser. oob: a callback arrived, so the payload ran somewhere. reflection on a V: the position was judged from the text of the response alone, so doubt it as much as an R.",
			"Open the request of the finding and copy the request line and the Host header. This is the exact request that Dalfox sent.",
			"Send it with curl and look at where the value landed, not whether it is there: `curl -sG \"https://TARGET/PATH\" --data-urlencode \"PARAM=rs0nMARKER\" | grep -n rs0nMARKER`. On ginandjuice.shop, `curl -sG \"https://ginandjuice.shop/catalog\" --data-urlencode \"searchTerm=rs0nMARKER\"` returns the line \"var searchText = 'rs0nMARKER';\". Search for the text, because the line number changes with the page.",
			"Decide what this place needs. A JavaScript string needs its quote or </script. HTML text needs <. An attribute with quotes needs its quote. An href, src or action needs an executable scheme such as javascript: or data:text/html. Your answer should agree with the words in brackets in the evidence.",
			"Send only those characters, URL encoded, in one request and look for them unencoded in the response. If they come back as &#39;, &quot; or &lt;, the payload cannot leave its place and the V is wrong.",
			"Do what Dalfox did not do: open the URL of the finding in a real browser with the developer tools open. A dom-verification V is confirmed only when the alert appears, or when the Sources panel shows your statement as parsed JavaScript.",
			"Open the same URL with a harmless text of the same length in place of the payload. If the alert still appears, something else on the page causes it.",
			"Check for a Content-Security-Policy: `curl -sI \"https://TARGET/PATH?PARAM=x\" | grep -i content-security-policy`. A script-src without 'unsafe-inline' stops a payload in an inline handler even though Dalfox reported V, and the console of the browser says so.",
			"Do not report an oob V straight away. The callback tells you that the payload ran, not where. Send the same payload again with its own callback subdomain for each insertion point, and claim only the one whose address was called.",
		},
		References: []string{
			"https://github.com/hahwul/dalfox",
			"https://dalfox.hahwul.com/guide/detection-model/",
			"https://dalfox.hahwul.com/reference/cli/",
			"https://portswigger.net/web-security/cross-site-scripting/reflected",
			"https://portswigger.net/web-security/cross-site-scripting/contexts",
			"https://portswigger.net/web-security/cross-site-scripting/cheat-sheet",
			"https://cwe.mitre.org/data/definitions/79.html",
			"https://owasp.org/www-community/attacks/xss/",
		},
	},
	"domdig|*": {
		Title:             "domdig: this happened in a real Chromium browser. Check what the browser saw",
		WhatItProved:      "domdig loads the page in a real Chrome browser that it controls with puppeteer. So every finding describes something that happened on a live page and not a text match in a response. domdig knows five types: domxss, potentialdom, stored, templateinj and warning. The current version reports only domxss, stored and templateinj. For domxss and stored the proof is strong. domdig adds a function, window.___xssSink, to the page, and all its XSS payloads call window.___xssSink({0}) in place of alert(1). The finding is created when that function is called, so a script that domdig injected really ran. stored means that it ran on a later visit to the page, from a payload that an earlier visit left there.",
		WhatItDidNotProve: "Three details can mislead you. The severity is high for every type of domdig finding. That is a fixed value and not domdig's judgement. The confidence has a meaning only for domxss: \"confirmed\" means that the URL of the page contained the payload, and \"executed, route not established\" means that it did not. For the other types domdig does not check this, and they always say \"confirmed\". The parameter depends on the scan mode. In domscan mode it is a CSS selector for the input that domdig filled in. In fuzz mode it is \"GET/\" and the parameter name, or \"hash\". A hash finding exists only in the fragment, which never reaches the server, so a victim has to follow a link. And no domdig finding proves an impact. It proves that you control the script. What that is worth depends on the origin and the session.",
		WhyItMatters:      "domdig always uses a browser. When it says that its function was called, script ran. That makes these the findings most worth following up, and also the ones where people believe a high severity without checking it.",
		FalsePositive:     "The types that need a running script are hard to fake, so the event itself is almost always real. The mistakes are in what is claimed about it: a hash finding reported without saying that the payload never reaches the server; a finding with the confidence \"executed, route not established\" reported as a working link; a finding that needs a filled form and an event reported as a link that works with one click; and the \"confirmed\" of a type other than domxss taken as the result of a check. An empty result can mislead you as well: if domdig cannot find its browser, the scan ends normally and reports nothing.",
		SeverityNote:      "High is right for a confirmed domxss or a stored finding, because the script ran in a browser and you know how it gets there. A domxss with \"executed, route not established\" is high as a technical fact, but say in the report that the delivery is not proven. For types that do not need a running script, such as templateinj, use medium until you have made a script run yourself.",
		ValidationSteps: []string{
			"Read the parameter. \"GET/name\" is the name of a query parameter. \"hash\" is the fragment of the URL. Anything else is a CSS selector for a form field that domdig filled in, and you need that step to repeat the finding.",
			"Build the URL. domdig gives one for domxss but not for templateinj, so for some types you have to build it from the base URL of the attack vector and the parameter from the first step.",
			"Look at the payload before you send it. domdig puts alert(1) in place of its own function, so the payload is usually ready for a browser. If a {0} or the name ___xssSink is still in it, replace that with alert(1).",
			"Open the URL in a real browser with the developer tools open. For domxss and stored, the alert should appear. Watch the console and the Network tab while the page loads.",
			"If nothing happens while the page loads, repeat what domdig did. A finding from domscan mode can need the named field filled in and an input event. domdig also sends events of its own to elements that have handlers, and you will not do that by accident.",
			"Open the same URL with a harmless text of the same shape in place of the payload and check that nothing runs.",
			"For a hash finding, the server never sees the fragment. Check that the vulnerable script runs on the page without help from the server, and write in the report that the victim has to open your link.",
			"Take the confidence literally. \"executed, route not established\" means that the code ran but the URL did not contain the payload, so there is no link yet that works with one click.",
		},
		References: []string{
			"https://github.com/fcavallarin/domdig",
			"https://github.com/fcavallarin/htcrawl",
			"https://portswigger.net/web-security/cross-site-scripting/dom-based",
			"https://portswigger.net/web-security/cross-site-scripting/stored",
			"https://cwe.mitre.org/data/definitions/79.html",
		},
	},
	"domdig|templateinj": {
		Title:             "domdig templateinj: a template engine in the browser evaluated an injected expression",
		WhatItProved:      "This happened in a real Chromium browser. domdig opens the changed URL, lets the page run its scripts and events, reads the live page and searches it for /\\[object [A-Za-z]+\\]([0-9]+)\\[object [A-Za-z]+\\]/gm. Its three payloads are {{this+{0}+this}}, {this+{0}+this} and this+{0}+this, where {0} is a different whole number for each payload. A match means that a template engine on the page took the injected text, evaluated \"this + N + this\" as a JavaScript expression, turned this into [object Something] and wrote the result into the page. So the page evaluates expressions that you inject. domdig saw that happen and did not guess it.",
		WhatItDidNotProve: "It did not prove that a script runs. The template payloads do not call window.___xssSink, the function that domdig's XSS payloads use in place of alert(1). An evaluated expression is a first step, and whether it becomes XSS depends on the engine. AngularJS 1.2 to 1.5 runs expressions in a sandbox, so you need a published sandbox escape for the exact minor version. AngularJS 1.6 and later has no sandbox, so {{constructor.constructor('alert(1)')()}} runs directly. Vue 2 has no sandbox. Some template engines only insert values and cannot reach a constructor at all. Three details can mislead you. The confidence \"confirmed\" means nothing for this type: domdig checks it only for domxss. The URL is missing because domdig does not report one for this type. And the parameter is not an element of the page: \"GET/redirect\" is the query parameter called redirect, not a redirect, and \"hash\" is the fragment.",
		WhyItMatters:      "Scanners that look for reflections cannot see this, because it happens after the page is built. Dalfox's static analysis cannot see it either, because the expression is in the HTML and not in a script. On an engine without a sandbox it is CWE-79 with full control of the script in that origin. An example from ginandjuice.shop, PortSwigger's practice site: the login page has <body ng-app> and loads /resources/js/angular_1-7-7.js, a version without a sandbox, so one payload turns the first step into a running script.",
		FalsePositive:     "There are two cases. The first is the match itself. [object Something]<digits>[object Something] is unusual, but it is still a text search in the page. A page that shows your text in a debug output, or that prints objects around a number that happens to match, is reported without any template engine. A browser settles this at once, because a page that evaluates nothing shows {{7*7}} unchanged. The second case is more common and does more damage: the browser shows 49, the constructor payload never runs, and it is reported as XSS all the same. An engine with a sandbox, or one that only inserts values, gives you 49 and never gives you alert(1).",
		SeverityNote:      "Every domdig finding shows high. That is a fixed value and not domdig's judgement. High is right once the constructor payload runs. Until then you have a confirmed first step without an impact, so use medium, as you would for prototype pollution without a gadget. Do not copy the word \"confirmed\" into a report as if it were the result of a check.",
		ValidationSteps: []string{
			"Build the URL, because the finding has none. Take the base URL of the attack vector and the name from the parameter: \"GET/redirect\" on https://example.com/login means `https://example.com/login?redirect=`.",
			"Check that the braces survive the server. curl can show this: `curl -sG \"https://TARGET/PATH\" --data-urlencode \"PARAM={{7*7}}\" | grep -n \"PARAM\"`. On ginandjuice.shop this returns a hidden input whose value is {{7*7}} with the braces unchanged.",
			"That is all curl can show. The browser evaluates the expression, so {{7*7}} in the output of curl is expected and proves nothing on its own.",
			"Find out which engine it is before you build a payload: `curl -s \"https://TARGET/PATH\" | grep -niE \"angular|vue|ng-app|v-model|mavo|handlebars\"`. On ginandjuice.shop this finds angular_1-7-7.js and <body ng-app>.",
			"Open the URL with the braces in a real browser and inspect the element. If the value is now 49 and not {{7*7}}, the engine evaluated your expression, and you have confirmed what domdig saw.",
			"Try to run a script with a payload for that engine. AngularJS 1.6 and later, and Vue 2: {{constructor.constructor('alert(1)')()}}. AngularJS 1.2 to 1.5: use the published sandbox escape for the exact minor version. If you cannot find one, the finding stays an evaluated expression.",
			"Request the same URL with PARAM=7*7 and no braces, and check that the page shows 7*7. If it shows 49, something else evaluates it and the template is not the cause.",
		},
		References: []string{
			"https://github.com/fcavallarin/domdig",
			"https://github.com/fcavallarin/htcrawl",
			"https://portswigger.net/research/xss-without-html-client-side-template-injection-with-angularjs",
			"http://blog.angularjs.org/2016/09/angular-16-expression-sandbox-removal.html",
			"https://sites.google.com/site/bughunteruniversity/nonvuln/angularjs-expression-sandbox-bypass",
			"https://portswigger.net/web-security/cross-site-scripting/dom-based",
			"https://cwe.mitre.org/data/definitions/79.html",
		},
	},
	"forbidden|*":                          accessBypassExplanation,
	"forbidden|access-control-bypass":      accessBypassExplanation,
	"forbidden|bypass-candidates-rejected": bypassNoteExplanation,
	"ghauri|*": {
		Title:             "Ghauri finding: what to know about all of them",
		WhatItProved:      "Ghauri confirmed one technique on one parameter with a real comparison and not with one odd response. For boolean-based blind it sends pairs of true and false conditions, such as 2*3*8=6*8 and 2*3*8=6*9, and compares the status code, the content and its length. For time-based blind it uses the sleep function of the database, asks for different delays and checks that the measured time follows. Ghauri prints its results as text. The finding comes from the block that starts with \"Parameter:\" and has the lines Type, Title and Payload.",
		WhatItDidNotProve: "Ghauri has no report file, so whatever it printed outside that block is not shown here. Whether it read data depends on the settings of the scan. --banner, --current-db, --current-user, --dbs, --tables, --columns and --dump read data, and they are on only if you turned them on, so check before you write that nothing was read. The parameter is Ghauri's own label and includes the place, for example \"category (GET)\", so you cannot paste it into a request as it is. If the scan used a session cookie or an auth header, the finding does not show that the injection works without signing in.",
		WhyItMatters:      "Ghauri is a second opinion next to sqlmap. When both report the same technique on the same parameter, that is the strongest sign you can get before you check by hand, and it is worth a line in the report. When they disagree, that tells you something but is no reason to worry, because they use different techniques. Ghauri's own default is BEST (boolean, error, stacked and time), so it never reports UNION query or inline query, and its silence about those means nothing.",
		FalsePositive:     "The same cases as with sqlmap: a page that changes on its own breaks the comparison of content, and a slow or rate-limited target breaks the comparison of time. One case belongs to Ghauri: when it is run by hand without --flush-session, it can repeat an old result. You notice it when the result comes much too fast, when Ghauri reports very few HTTP requests, or when every attack vector on a host gets the same result. Also check that the parameter of the finding is one that the attack vector has.",
		SeverityNote:      "The technique decides the severity, on the same scale as for sqlmap: stacked queries critical, error-based and boolean-based blind high, time-based blind medium. \"confirmed by ghauri\" means that Ghauri's own second check passed, not that a person has repeated it.",
		ValidationSteps: []string{
			"Read the explanation for the technique of this finding. The four techniques that Ghauri knows have the same names as in sqlmap, and you check them the same way.",
			"Remove the part in brackets from the parameter before you build a request. \"category (GET)\" is the parameter category in the query string.",
			"Send a normal request first and then repeat the finding by hand, as with sqlmap. What the tool says is where you start, never the evidence that you submit.",
			"Check whether sqlmap reported the same technique on the same parameter. If it did, say so in the report: two independent tools found the same difference.",
			"If Ghauri found something and sqlmap found nothing on the same attack vector, doubt the sqlmap scan first. Check that its command really tested this insertion point. A cookie or a header is tested only when its value has the * marker, and with the default level a plain --cookie tests nothing and ends with exit code 0.",
			"Trust a clean Ghauri result only if --flush-session was in the command. Ghauri remembers results for each host and not for each URL and parameter, so without it Ghauri repeats its first result for that host and sends no request. Scans from here always use it. Add it when you run Ghauri yourself.",
		},
		References: []string{
			"https://github.com/r0oth3x49/ghauri",
			"https://deepwiki.com/r0oth3x49/ghauri/4-sql-injection-detection",
			"https://portswigger.net/web-security/sql-injection",
			"https://cwe.mitre.org/data/definitions/89.html",
		},
	},
	"ghauri|boolean-based blind": {
		Title:             "Boolean-based blind SQL injection, confirmed by Ghauri with true and false conditions",
		WhatItProved:      "Ghauri sent pairs of conditions that differ only in whether they are true, and the two responses had a different status code, content or length. So the database read and evaluated the injected condition. The payload shown is one half of such a pair, and there are two kinds. A WHERE or HAVING payload, such as category=Accessories' AND 09853=9853-- wXyW, adds a condition to a normal value. Its false version differs by one digit (09853=9854), and you see the difference in the results on the page. A \"Parameter replace\" payload, such as category=rs0n' AND 0546=(SELECT (CASE WHEN (02010=2010) THEN 03586 ELSE 3*(SELECT 2 UNION ALL SELECT 1) END))--, works differently. rs0n is a placeholder, used because no real value of the parameter was known. When the condition is false, the CASE makes the database raise an error, because a subquery that returns more than one row is used where only one value fits. Here the difference is between an error and no error, often 500 and 200, and not in the list of products.",
		WhatItDidNotProve: "No data came back. Each request answers one yes or no question, and nothing has been asked yet. The finding says nothing about tables, columns, numbers of rows or rights. The payload shown is only one half of the pair, so sending it alone shows nothing: a WHERE or HAVING payload returns a page that looks normal, and a Parameter replace payload returns the empty page for the placeholder. The finding does not show that the injection works without the cookies of the scan. For Parameter replace, it also does not show that the parameter behaves the same way with its real value.",
		WhyItMatters:      "Being able to ask the database yes or no questions gives full read access to everything that its user can SELECT, at about seven to eight requests per character with a binary search. The impact on confidentiality is the same as with a UNION finding. Only the cost is different. If sqlmap reports the same parameter on its own, that is the strongest sign you can get before you check by hand.",
		FalsePositive:     "(1) The page changes with every request, so any two responses differ. You notice it when two identical requests return two different sizes. (2) The application shows the parameter value on the page, so the two responses differ only in the digits that you changed. Compare the two bodies to see it. (3) For Parameter replace, the application returns a general 500 for any broken input, so the error says nothing about your condition. You notice it when a single quote also returns 500. That is so on ginandjuice.shop, PortSwigger's practice site, where category=' returns 500 with a normal HTML error page. In such a case you have to show that the error follows the inner condition and not the quote. (4) A web application firewall (WAF) blocks one half of the pair and lets the other through, so you compare a block page with a real one. You notice it by different status codes or by the firewall's message in one body.",
		SeverityNote:      "High. Do not lower it because nothing came back: nothing was asked for. Lower it only for a real limit on who can reach it, for example a parameter that exists only with the sign-in that the scan used, and say so in the report. If it is a Parameter replace finding and you cannot repeat it with the real value of the parameter, wait with the report until you can.",
		ValidationSteps: []string{
			"Check first that the page is stable. Send the normal request twice and note the size both times: `curl -s -G \"https://TARGET/PATH\" --data-urlencode \"category=Accessories\" -o /dev/null -w \"%{http_code} %{size_download}\\n\"`. If the sizes differ, do not compare sizes. Choose a text in the page that is always there and search for it. Measure your own numbers, because the size of a page changes over time.",
			"Read the evidence to see which kind of payload it is. \"AND boolean-based blind - WHERE or HAVING clause\" means that a condition was added. \"Boolean-based blind - Parameter replace\" means that Ghauri replaced the value, and the payload contains the placeholder rs0n and not the real value.",
			"For WHERE or HAVING: send the payload as it is, which is the true version. For the false version, change one digit in the comparison (09853=9853 becomes 09853=9854) and leave everything else exactly the same, including the random comment at the end (-- wXyW). Note the status and the size of both.",
			"For Parameter replace: send the payload as it is. Its inner condition is true (02010=2010), so it does not cause the error. Then send it with a false inner condition (02010=2011). The false version has to give a database error or a 500 while the true version returns a normal page. If both return the same status and the same body, the finding is not proven.",
			"Compare, and send both again. The two versions have to differ from each other, and each has to give the same result as before. On ginandjuice.shop, the pair ' AND 1=1-- and ' AND 1=2-- returns the normal page and a page with an empty product list.",
			"Rule out the form of the text. The two versions have the same length and differ in one character, so length, quotes and comments cannot explain the difference. Then send category=AccessoriesZZZ, an unknown value without SQL. If it returns the same page as your true version, what you see is not caused by SQL.",
			"For Parameter replace, repeat the pair with the real value of the parameter in place of the placeholder. A proof with rs0n alone does not show that a normal request behaves the same way, and whoever reviews your report will ask.",
			"Show that you control the answer and not only the payload. Use an expression that the database has to calculate and whose result you can predict, and check that the page follows it every time. Then read one harmless value for the report, such as the first character of the database version.",
		},
		References: []string{
			"https://portswigger.net/web-security/sql-injection/blind",
			"https://github.com/r0oth3x49/ghauri",
			"https://deepwiki.com/r0oth3x49/ghauri/4-sql-injection-detection",
			"https://portswigger.net/web-security/sql-injection/cheat-sheet",
			"https://cwe.mitre.org/data/definitions/89.html",
		},
	},
	"ghauri|error-based": {
		Title:             "Error-based SQL injection, confirmed by Ghauri with a calculated value in a database error",
		WhatItProved:      "Ghauri made the database raise an error that contains the result of an expression that Ghauri chose, and the application showed that error in the response. That proves two things: the database ran SQL from the request, and the application shows database errors to its visitors. This technique returns data, one value for each request. You do not have to match a number of columns or guess bit by bit. Ghauri prints only text, so the exact error is not part of the finding and you have to get it again yourself.",
		WhatItDidNotProve: "It did not show which data can be read, unless you turned on options that read data. Without them, Ghauri asked only for a test value of its own. It does not prove that errors appear in other parts of the application or for other kinds of error. It says nothing about UNION (Ghauri does not have that technique), stacked queries or write access. If the scan was signed in, it does not prove that a visitor who is not signed in can reach the error page.",
		WhyItMatters:      "Error-based is the cheapest way for Ghauri to read data: about one value for each request, visible in the response. Showing database errors to visitors is also a finding of its own. It gives an attacker the type and version of the database, and often the names of schemas and columns. It can also be missing for a good reason. If a page returns a 500 without any database text, as ginandjuice.shop (PortSwigger's practice site) does for a single quote, this technique cannot work, but boolean-based and time-based still can. A confirmed boolean-based finding without an error-based one is normal.",
		FalsePositive:     "(1) The application repeats your input on a general 500 or validation page, so your marker is there because you sent it. The test with a single quote shows this. (2) A WAF, a CDN or a web framework returns an error page with words that look like a database error. You notice it when the same page appears for any broken value, even without SQL. (3) The value does not change when you change the expression. You notice it when the test with two expressions returns the same number twice. (4) Ghauri repeats an old result for the host, because it was run by hand without --flush-session.",
		SeverityNote:      "High. The result comes back in the response, so reading data is cheap and the proof is direct. The visible database error is a second finding (CWE-209). If a target has no error-based finding, that does not mean that it is safe from SQL injection.",
		ValidationSteps: []string{
			"Send the payload URL encoded and read the body of the response, not only the status. Find the database error and the value in it. If the body is general or has no database text, this response does not support the finding and you have to look at it again.",
			"Prove that the value follows your expression and not your input. Send the payload twice, once with an expression that returns 1+1 and once with one that returns 2+2, and check that the value in the error changes from 2 to 4. Without this step, a repeated input is easily reported as data from the database.",
			"Check for repeated input. Send a payload that breaks the query but has nothing to calculate, such as a single quote, and check that the error page does not contain your marker. If it does, the application only repeats your input and nothing was calculated.",
			"Read one harmless real value to show the impact. On PostgreSQL, cast a text that contains (SELECT version()) to NUMERIC. On MySQL, use EXTRACTVALUE or the double-query form. On MSSQL, use CONVERT to int. Take a screenshot of the error page that shows it.",
			"Copy the exact error text into your notes. Ghauri did not keep it, and you can report the visible error separately.",
			"Repeat the step that shows the impact without the session cookie, if the page allows it. This shows whether the injection works without signing in.",
			"Compare with sqlmap. If sqlmap also reported error-based on this parameter, mention that. If sqlmap reported UNION query, check that one and put it first, because a UNION proof is harder to dispute.",
		},
		References: []string{
			"https://github.com/r0oth3x49/ghauri",
			"https://portswigger.net/web-security/sql-injection/cheat-sheet",
			"https://cwe.mitre.org/data/definitions/209.html",
			"https://cwe.mitre.org/data/definitions/89.html",
			"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection",
		},
	},
	"ghauri|stacked queries": {
		Title:             "Stacked queries: a second statement was accepted, shown by a delay",
		WhatItProved:      "Ghauri got the database to accept a second SQL statement after a semicolon. As with sqlmap, the proof is usually a delay that depends on a condition, because the result of a second statement never comes back to the application. The only thing you can see is how long the request took. The response took clearly longer when the second statement was told to sleep, and only then. That is strong evidence that the application's database driver runs several statements in one request, but it is a measured time and not data that came back. Read the payload to see what was used as the sign before you check it.",
		WhatItDidNotProve: "Nothing was written. No data was inserted, updated, deleted or dropped, and nobody tested whether the database user may do that. No data was read with this technique. Running commands on the operating system was not shown, however likely it is with this database. The evidence is a delay, so everything that can go wrong with time-based blind can go wrong here. Ghauri prints only text, so the times that it measured are not part of the finding.",
		WhyItMatters:      "This is the technique with the highest impact that Ghauri reports. It is rated critical because a second statement is not limited to SELECT. It can change data, create accounts, change rights, drop tables and, on some databases, open a way to the server. It also means that this query does not use parameters and that the driver allows several statements, which points to a general problem and not to one bad line.",
		FalsePositive:     "(1) The target is slow at times, and the normal times overlap with the delay. (2) A WAF or bot filter adds a fixed delay to suspicious input: the delay is the same whatever number you ask for, and it is still there with 0. (3) The scan itself uses up the connections to the database and slows everything down: normal requests are slow during the scan too and fast again afterwards. (4) The delay comes from the first statement, so this is really a time-based finding. Only the comparison with and without the semicolon shows that. (5) Ghauri repeats an old result for the same host, because --flush-session was left out.",
		SeverityNote:      "Critical, because it was shown that any statement can run, not because one was run. Say clearly in the report that the evidence is a controlled delay that follows your number, from a statement after a semicolon, and that nothing was written. If the comparison with the semicolon fails, lower it to time-based blind and explain why.",
		ValidationSteps: []string{
			"Measure the normal time. Send the normal request at least five times and note every result: `curl -s -G \"https://TARGET/PATH\" --data-urlencode \"param=value\" -o /dev/null -w \"%{time_total}\\n\"`. Note the median and the slowest.",
			"Send the payload with its delay. It has to take longer than your slowest normal request by nearly the full delay.",
			"Change the delay. This step decides the finding. Ask for 2 seconds and then for 8. The measured time has to follow your number. A slow page, a filter that delays requests or a rate limit cannot follow a number that you choose. Ghauri confirms its findings the same way.",
			"Set the delay to 0 and send the same payload. It has to be as fast as a normal request. This rules out the length or the form of the payload as the cause.",
			"Tell stacked queries from time-based blind, because this is what makes the finding. Put the delay where only a second statement can reach it, for example value'; SELECT pg_sleep(5)--, and compare it with a delay inside the original statement, for example value' AND (SELECT pg_sleep(5)) IS NOT NULL--. Only if the version with the semicolon is the one that delays have you shown stacked queries. If both delay, the technique is wrong and this is time-based blind.",
			"Repeat the step with 2 and 8 seconds and the comparison with the semicolon three times each, and keep the numbers for the report.",
			"Check that Ghauri ran with --flush-session, or run it again yourself with that option. It remembers results for each host, and a repeated result is not a measurement.",
			"Stop there. Do not run a statement that writes to show that you can. If someone needs that proof, get written permission first and use the statement that is easiest to undo, on an object that you created.",
		},
		References: []string{
			"https://github.com/r0oth3x49/ghauri",
			"https://github.com/sqlmapproject/sqlmap/blob/master/data/xml/payloads/stacked_queries.xml",
			"https://portswigger.net/web-security/sql-injection/cheat-sheet",
			"https://cwe.mitre.org/data/definitions/89.html",
		},
	},
	"ghauri|time-based blind": {
		Title:             "Time-based blind SQL injection, confirmed by Ghauri with different delays",
		WhatItProved:      "Ghauri controlled how long the response took. It injects the sleep function of the database and always tests with different delays, so it does not rely on one slow response. The true version is slower by about the time that was asked for, the false version is not, and the delay follows the number. So you can ask the database one yes or no question per request and read the answer from the time. This technique is usually used because the content of the page does not change.",
		WhatItDidNotProve: "No data was read. There is usually no difference in the content that could support the timing, so the timing is all the evidence. It does not prove that an attack is practical: at five seconds per bit, a value of 32 characters takes roughly an hour of requests. It says nothing about writing, about the tables, or about whether a technique that returns data works on the same parameter. Ghauri does not keep the times that it measured, so the numbers in your report must be your own.",
		WhyItMatters:      "This is still full read access to whatever the database user can SELECT, at the slowest speed of all techniques. It is also the weakest evidence and the finding that is most often disputed, so it needs the most careful check by hand. It is rated medium for that reason. The rating is about the evidence and the cost, not about the flaw.",
		FalsePositive:     "(1) The page is slow or uneven, and its slowest normal time overlaps with the delay. (2) A filter answers suspicious input with a fixed pause, so the delay does not follow your number. (3) A rate limit starts during the scan, so all later requests are slower, also those to the normal URL. (4) The scan itself overloads the target, so the delay is gone when you test by hand. (5) The network was slow for one request, which does not happen again. (6) Ghauri repeats an old result for the host and sends no request.",
		SeverityNote:      "Medium, because of the strength of the evidence and the cost of an attack, not because of the kind of bug. If you read a real value, or if you find a difference in the content, it is a high: report it as boolean-based blind and include the difference. Never submit a time-based finding with only one measurement.",
		ValidationSteps: []string{
			"Measure the normal time ten times, not three: `curl -s -G \"https://TARGET/PATH\" --data-urlencode \"param=value\" -o /dev/null -w \"%{time_total}\\n\"`. Note the median and the slowest, because your case is going to rest on seconds.",
			"Send the true version with its delay and note the time.",
			"Send the false version: the same payload with its inner condition changed so that it is false. The delay depends on the condition, so this has to be as fast as a normal request. This separates \"the database slept because I asked\" from \"this page is slow\".",
			"Change the delay. Ask for 2 seconds, then 8, then 2 again. The time has to follow the number every time. Ghauri does the same, and it is the strongest single proof for this kind of finding.",
			"Repeat the false version and the change of the delay three times each and keep every number. Put the table in the report, not a screenshot of one slow response.",
			"Look for a difference in the content. Send a condition that is clearly true and one that is clearly false, both without a delay, and compare the two bodies byte by byte. If they differ at all, you have a boolean-based blind injection. Check and report that one, because it is cheaper to prove and much harder to dispute.",
			"Rule out security filters. Send a value that is as long and as unusual but has no SQL in it, and check that it is as fast as a normal request.",
			"Check that --flush-session was set. Without it Ghauri repeats the result for the host, and a repeated result has no measurement behind it.",
		},
		References: []string{
			"https://github.com/r0oth3x49/ghauri",
			"https://deepwiki.com/r0oth3x49/ghauri/4-sql-injection-detection",
			"https://portswigger.net/web-security/sql-injection/blind",
			"https://owasp.org/www-community/attacks/Blind_SQL_Injection",
			"https://cwe.mitre.org/data/definitions/89.html",
		},
	},
	"nomore403|*":                            accessBypassExplanation,
	"nomore403|access-control-bypass":        accessBypassExplanation,
	"nomore403|bypass-candidates-rejected":   bypassNoteExplanation,
	"nomore403|stale-target":                 bypassStaleExplanation,
	"pphack|*":                               prototypePollutionExplanation,
	"pphack|client-side-prototype-pollution": prototypePollutionExplanation,
	"sqlidetector|*": {
		Title:             "SQLiDetector finding: a hint where to look, never a confirmed injection",
		WhatItProved:      "SQLiDetector added each of its 14 payloads to the value of a query parameter, sent plain GET requests and searched the responses for database error messages. Its list of messages (txt/sql_errors.txt) comes from sqlmap. Every finding is such a match and nothing more. The tool does not compare two responses, evaluate a condition, measure time or read a value back, so none of its findings can prove an injection. That is why each one says \"not confirmed\".",
		WhatItDidNotProve: "It never proves an injection. It sends only GET requests, so it never tested a request body, another method, a cookie or a header. It skips every address without a \"?\". Only query parameters were tested, and the other inputs of the same endpoint are not clean, they are not tested. The parameter field lists all parameters of the attack vector, so it does not say which one caused the error. And the same error message is reported only once, so the number of findings is the number of different messages, not the number of payloads that worked.",
		WhyItMatters:      "Used well, it shows sqlmap and Ghauri where to spend their time, and it finds visible database errors, which you can report on their own. Used badly, it misleads you in both directions. Many findings on one host usually mean one general error page and not many bugs. And finding nothing proves nothing: on ginandjuice.shop, PortSwigger's practice site, a single quote returns HTTP 500 without any database text, so SQLiDetector reports nothing while sqlmap confirms boolean-based blind and a UNION query on the same parameter.",
		FalsePositive:     "An exception page of a web framework or a database library that appears for any broken input; a block page of a WAF or CDN with a product name that matches; a validation message that repeats your payload, so your own text is what matched; and a page that is about databases anyway. In all of these, a value without SQL gives the same page. With many findings, the sign is a long list on one host that always shows the same error page.",
		SeverityNote:      "It is shown as medium and \"not confirmed\", but treat it as informational until a comparison of true and false, a delay that follows your number, or output from the database confirms it. Do not submit it as an SQL injection. If there are no such findings, that does not mean that the target is safe.",
		ValidationSteps: []string{
			"Treat every finding as a guess to check. The explanation of the type error-signature has all the steps. These are the short ones.",
			"Open the URL of the finding, which already contains the payload, and check that the error text is really in the body.",
			"Send the same parameter a broken value without any SQL characters. If the same page comes back, drop the finding.",
			"Read the URL to see which parameter has the payload. If the attack vector has several parameters, test them one by one.",
			"Confirm it with a real technique before you believe it: a true and a false condition, a delay that follows your number, or output that the database calculated. sqlmap and Ghauri do exactly that.",
			"Group the findings first. Many findings on one host with the same error and the same page are one possible issue, not many.",
			"Never call a target clean because SQLiDetector found nothing. Check that sqlmap and Ghauri ran on the same attack vector and that they really tested the insertion point. Cookies, headers and paths are tested only when the value has the * marker.",
			"If the database error is real, report it separately, even if the injection does not hold up.",
		},
		References: []string{
			"https://github.com/eslam3kl/SQLiDetector",
			"https://github.com/sqlmapproject/sqlmap/wiki/Techniques",
			"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection",
			"https://cwe.mitre.org/data/definitions/209.html",
			"https://portswigger.net/web-security/sql-injection",
		},
	},
	"sqlidetector|error-signature": {
		Title:             "A database error came back. This is not a confirmed injection",
		WhatItProved:      "SQLiDetector added one of its 14 payloads to the value of a query parameter and sent a plain GET request. The response matched one of the database error messages in its list, which comes from sqlmap (txt/sql_errors.txt, 153 lines). That is all: a text that looks like a database error came back for broken input. The URL and the payload shown are both the complete URL that was sent, so you can paste it as it is. The same error message is reported only once, so the URL is one of possibly several that caused it.",
		WhatItDidNotProve: "It did not prove an injection. The same error appears when a parameter goes into a query and is escaped correctly later, and when an application shows its exceptions for any broken input. No two responses were compared, no condition was evaluated, no value came back and no time was measured. The parameter field does not say which parameter is responsible. It lists all parameters of the attack vector, and only the URL shows where the payload went. The tool tests only query parameters with GET. It does not test cookies, request bodies, other methods or headers, and it skips every address without a \"?\".",
		WhyItMatters:      "It is a quick first look, and it helps if you read it correctly. A finding tells you where sqlmap or Ghauri should spend their time. No finding proves nothing: on ginandjuice.shop, PortSwigger's practice site, a single quote returns HTTP 500 with a full HTML page and no database text. So SQLiDetector finds nothing there, while sqlmap and Ghauri both confirm boolean-based blind and sqlmap also confirms a UNION query on the same parameter. The common mistake with this tool is to take an empty result as a sign of safety. If a real database error reaches visitors, you can report that on its own, even if the injection turns out to be wrong.",
		FalsePositive:     "This is by far the most common case. A web framework or database library shows an exception page for any broken input, and the name of a driver matches. A WAF or CDN shows a block page with a product name that matches. The application repeats the value in a validation message, so your own payload is what matched. The page is about databases anyway, for example documentation, a list of error codes or a log viewer for administrators. In all of these, a value without SQL characters gives the same page. Expect many of these findings in one scan. A long list on one host almost always means one general error page and not many injections.",
		SeverityNote:      "It is shown as medium and \"not confirmed. Check it with sqlmap or Ghauri\". Treat it as informational until a comparison of true and false, a delay that follows your number, or output that the database calculated confirms it. Never submit it as an SQL injection on its own. It will be closed as informative and hurts your reputation as a reporter. If there are no such findings, that does not mean that the target is safe.",
		ValidationSteps: []string{
			"Request the URL of the finding, which already contains the payload: `curl -s -i \"URL\"`. Check that the error text is really in the body and copy it exactly.",
			"Check for a general error page. Send the same parameter a value that is broken but has no SQL characters, for example a long row of letters, a percent sign or a bracket. If the same error page appears, the application fails on bad input in general and the message says nothing about SQL.",
			"Find the parameter. If the finding lists more than one name, read the URL to see which value has the payload, and test each parameter on its own. Do not copy the list of names into a report.",
			"Check that the error comes from a database and not from a web framework or a WAF. Look for the name of a database product, an SQLSTATE code, the name of a driver class or a part of a query. A 500 page that happens to contain a matching word is not a database error.",
			"Check that your input causes the error. Send the normal value and make sure that you get a normal 200, so you can show that the page was not broken before.",
			"Compare a true and a false condition before you believe it, for example value' AND 1=1-- and value' AND 1=2--, and look at the status and the size as described for boolean-based blind. Only that comparison, a delay that follows your number, or output that the database calculated turns this into an injection.",
			"Check whether sqlmap or Ghauri reported something on the same attack vector. If they did, report their finding and drop this one. If they did not, make sure that their scan really tested this parameter before you call it clean.",
			"If the error is real and shows details, report it separately under CWE-209, even if the injection does not hold up.",
		},
		References: []string{
			"https://github.com/eslam3kl/SQLiDetector",
			"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection",
			"https://cwe.mitre.org/data/definitions/209.html",
			"https://cwe.mitre.org/data/definitions/89.html",
			"https://portswigger.net/web-security/sql-injection",
		},
	},
	"sqlmap|*": {
		Title:             "sqlmap finding: what to know about all of them",
		WhatItProved:      "sqlmap confirmed one technique on one parameter. It works in two steps: it tries a payload, and then it tests the same difference again before it reports anything. So a finding means that this second test passed, not that one response looked interesting. Each finding is one technique on one parameter, so several findings on the same parameter are several confirmations and not duplicates. The insertion point is the one of the attack vector. sqlmap uses other names for some of them, for example \"(custom) HEADER\" for a cookie, and you see its name in the detection method. The name of the parameter comes from sqlmap.",
		WhatItDidNotProve: "Whether data was read depends on the settings of the scan, so check them. A scan adds none of these options by itself, but you can turn on --dbs, --tables, --columns, --dump, --current-db, --banner, --users, --privileges and --schema in the Enumeration group. If they were off, nothing was read from the database and the finding only shows that the injection exists. If the scan used a session cookie or an auth header, the finding does not prove that someone who is not signed in can reach it. It does not prove the same behavior on another environment, another host or behind another WAF. The payload shown is an example of the technique and often only one half of a pair, so pasting it into a browser usually shows a page that looks completely normal.",
		WhyItMatters:      "sqlmap is the most reliable detector for SQL injection here, and the name of the technique decides what you do next. Techniques that return data (UNION query, error-based and inline query) give you a screenshot with one request. Techniques that answer yes or no (boolean-based blind and time-based blind) reach the same data at a much higher cost, about seven to eight requests per character. Stacked queries is the only one that allows statements other than SELECT. So read the technique first.",
		FalsePositive:     "The page changes with every request, for example with a banner, a CSRF token, a time, an advert or a request ID. This is behind nearly every disputed sqlmap finding, and you notice it when two identical requests return two different sizes. Other cases: the scan was signed in, but the finding is reported as if it was not; the proof was a delay on an unstable or rate-limited target; or one injection is reported for each version of a URL and looks like several bugs. In that last case the payload and the technique are identical and the URLs differ only in another query parameter.",
		SeverityNote:      "The technique decides the severity, not the kind of bug: stacked queries critical; UNION query, error-based, boolean-based blind and inline query high; time-based blind medium. The order shows what the technique proves and how cheap it is to read data with it. It does not say that some SQL injections are minor.",
		ValidationSteps: []string{
			"Read the technique of the finding and go to the explanation for it. Each technique is checked in its own way.",
			"Measure a normal request first. Send it twice and note the status, the size and the time: `curl -s -G \"https://TARGET/PATH\" --data-urlencode \"param=originalvalue\" -o /dev/null -w \"%{http_code} %{size_download} %{time_total}\\n\"`. Every proof is a comparison with this. If the two sizes differ, the page is not stable and you cannot compare whole pages. Compare one specific text in the body.",
			"Repeat the finding without the tool. Send the exact payload with curl or Burp Repeater, URL encoded, and check that you see what sqlmap saw. Never report something only because the tool says so.",
			"Check whether the scan was signed in. If it used a session cookie or an auth header, repeat your test without it and note whether the injection works without signing in. This changes the severity, and it is what reports most often leave out.",
			"Check whether options that read data were on before you write \"no data was extracted\". If --dump or --schema was on, data was read. Say so in the report and handle that data with care.",
			"Check that the parameter and the insertion point of the finding match the request that you send. sqlmap tests cookies, headers and paths through a * marker on the value, so their payload does not look like a normal query string, and the parameter name is sqlmap's label for the marked value.",
			"If there are several techniques for the same parameter, check one that returns data first (UNION query, error-based or inline query). It is the cheapest to prove and the hardest to dispute.",
			"Do not read or dump tables to \"confirm\" the finding unless the rules of the program allow it. None of these findings needs it. A harmless value such as the database version is enough to show the impact.",
		},
		References: []string{
			"https://github.com/sqlmapproject/sqlmap/wiki/Techniques",
			"https://github.com/sqlmapproject/sqlmap/wiki/Usage",
			"https://portswigger.net/web-security/sql-injection",
			"https://cwe.mitre.org/data/definitions/89.html",
			"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection",
		},
	},
	"sqlmap|UNION query": {
		Title:             "UNION-based SQL injection, confirmed by output from the database in the response",
		WhatItProved:      "sqlmap added a UNION part to the original query, and its own marker came back in the body of the response. The marker is the important part. In a payload such as UNION ALL SELECT NULL,NULL,(CHR(113)||CHR(122)||CHR(118)||CHR(106)||CHR(113))||..., the request contains it only as CHR() codes, and the response contains it as plain text. A page that repeats your request cannot produce the decoded text, so the database calculated it and the application showed it. The payload also shows the form of the query: NULL,NULL,marker,NULL,NULL,NULL,NULL,NULL,NULL means that the original SELECT returns nine columns and that column three appears on the page as text. The || and CHR() point to PostgreSQL or Oracle, or a database related to them.",
		WhatItDidNotProve: "No real data was read, unless options that read data were on, so check that. The value that came back is a text that sqlmap made up. The finding does not show that any table, column or row can be read, and it proves nothing about write access. The line \"Generic UNION query (NULL) - 1 to 20 columns\" in the evidence is the range that sqlmap tried and not a fact about the application. The real number of columns is the number of items in the payload.",
		WhyItMatters:      "UNION returns data in the response, so reading something costs one request per query and not one request per bit. Everything that the database user can SELECT is one request away, including the data of other customers if they share the table. This is the technique that turns \"the parameter is injectable\" into a screenshot of a customer table. If there are blind findings too, put this one first in the report.",
		FalsePositive:     "(1) The marker comes back because the application shows the value of the parameter, for example in \"no results for X\" or on an error page. The CHR() codes prevent this, so it happens only when a tamper script, a proxy or a change by hand put the plain marker into the request. You notice it when the rest of your payload stands around the marker. (2) The page comes from a cache and has a marker from an earlier request. You notice it when you change the marker and the page still shows the old one. (3) Every number of columns seems to work, which means that nothing from your query is shown at all. You notice it when the test with the number of columns never fails.",
		SeverityNote:      "High, and the finding to put at the top of a report, because the evidence is a value that the database returned and not something that a tool concluded. Raise it to critical only when you have really read data of other users, passwords or secrets and attach that evidence. Do not raise it because a dump would be possible.",
		ValidationSteps: []string{
			"Send the payload URL encoded and read the body of the response, not only the status: `curl -s -G \"https://TARGET/PATH\" --data-urlencode \"param=<the payload exactly as shown>\" -o u.html`. Then find the text between sqlmap's two markers (in the example above they are qzvjq and qzzxq).",
			"Check that the page does not only repeat your request. This is the most important step. Search the request that you sent for the plain marker. It must not be there, because the request has only the CHR() codes. If you find the decoded text anywhere in your request line, headers or body, the page repeats your input and the finding is not proven.",
			"Prove that the database calculates any value you like. Put CHR(65)||CHR(66)||CHR(67) in place of the marker and check that the page shows ABC and not the text CHR(65). Change it to CHR(88)||CHR(89)||CHR(90) and check that the page now shows XYZ. The page has to follow what you send.",
			"Find the real number of columns. Keep the number and move the marker one place along, and note which places appear on the page. Then use one column more and one less and check that you get an error or an empty result. If every number \"works\", the page does not show your UNION at all and the step before showed you something else.",
			"Show the impact with one harmless real value. Use a database function in place of the marker: version() on PostgreSQL, @@version on MySQL or MSSQL, banner FROM v$version on Oracle. Take a screenshot of the page. Prefer the version, the name of the database or its user to anything that belongs to a user of the application.",
			"Break the syntax on purpose. Remove the comment at the end and check that the request now gives an error or another page. If the page is identical with a payload that is cut off, the application may ignore the parameter and you are looking at a static page.",
			"If the scan used a session cookie or an auth header, repeat the step that shows the impact without it and note whether the injection works without signing in.",
		},
		References: []string{
			"https://portswigger.net/web-security/sql-injection/union-attacks",
			"https://portswigger.net/web-security/sql-injection/cheat-sheet",
			"https://github.com/sqlmapproject/sqlmap/blob/master/data/xml/payloads/union_query.xml",
			"https://cwe.mitre.org/data/definitions/89.html",
		},
	},
	"sqlmap|boolean-based blind": {
		Title:             "Boolean-based blind SQL injection, confirmed by different responses to true and false",
		WhatItProved:      "sqlmap sent two requests with the same payload except for one condition, true in the first and false in the second. The two responses differed, also after sqlmap had checked for parts of the page that change on their own. The payload shown is only the true version. For a payload such as category=Accessories' AND 5470=5470 AND 'yLfC'='yLfC, sqlmap also sent the false one (5470=5471) and compared the two. So the database read the added text as SQL, and its result changes what the application returns to you. You can ask the database any yes or no question, one per request.",
		WhatItDidNotProve: "No data came back, unless options that read data were on, so check that. This technique never returns data. It answers one bit at a time. The finding does not say which tables or columns exist, how many rows can be reached or what the database user may do. It does not prove that the injection works without the cookies or headers of the scan. Most important: the payload shown is not a proof on its own. If you send it alone, the page looks completely normal, because it is the true version. The proof is the difference to the false version, which is not part of the finding.",
		WhyItMatters:      "Being able to ask yes or no questions gives full read access to everything that the database user can SELECT. It is slow, not limited: about seven to eight requests per character with a binary search, and sqlmap can do that for you. The impact on confidentiality is the same as with a UNION finding. Only the cost is different. The database really evaluates your condition here, so the same place usually accepts other techniques too. Check it for UNION, error-based and stacked queries.",
		FalsePositive:     "(1) The page changes with every request, so any two responses differ. sqlmap removes the parts that change, but not always all of them. You notice it when two normal requests return two different sizes. (2) The application shows the parameter value on the page, so the two responses differ only in 5470 and 5471. Compare the two bodies to see it. (3) A WAF or bot filter blocks one version and lets the other through, so you compare a block page with a real one. You notice it by different status codes or by a block message in one body. (4) A cache answers one version and the application the other. You notice it when the difference disappears or turns around after you add a random extra parameter.",
		SeverityNote:      "High. Do not lower it because \"no data came back\". Nothing was asked for. The impact on confidentiality is the same as with UNION, and the difference is time and not reach. Lower it only if the parameter can be reached only with the sign-in that the scan used and that a real attacker would not have, and say so in the report.",
		ValidationSteps: []string{
			"Check first that the page is stable. Send the normal request twice and note the size both times: `curl -s -G \"https://TARGET/PATH\" --data-urlencode \"category=Accessories\" -o /dev/null -w \"%{http_code} %{size_download}\\n\"`. If the sizes differ, you cannot compare sizes on this page. Choose a text in the body that is always there and search for it. Measure your own numbers every time, because the size of a page changes over time.",
			"Send the true version exactly as shown: `curl -s -G \"https://TARGET/PATH\" --data-urlencode \"category=Accessories' AND 5470=5470 AND 'yLfC'='yLfC\" -o /dev/null -w \"%{http_code} %{size_download}\\n\"`. Note the status and the size.",
			"Make the false version yourself. Change one digit so that the condition is false (5470=5470 becomes 5470=5471) and leave everything else exactly the same, including the last part that closes the quote. Send it and note the status and the size.",
			"Compare the three results. The true version has to match the normal page or be very close to it, and the false version has to differ from the true one. On ginandjuice.shop, PortSwigger's practice site, ' AND 1=1-- returns the normal page and ' AND 1=2-- returns a page with an empty product list, which has a different size. What counts is that true and false differ from each other and that each gives the same result every time.",
			"Rule out the form of the text. The two versions have the same length and differ in one character, so length, quotes and comments cannot explain the difference. Then send category=AccessoriesZZZ, an unknown value without SQL. It is fine if it returns the same page as your false version, because neither finds anything. If it returns the same page as your true version, what you see is not caused by SQL and the finding is not proven.",
			"Send the true and the false version once more each. Both have to return the same size as before. A difference that you see only once is noise.",
			"Show that you control the answer and not only the payload. Use an expression that the database has to calculate and whose result you can predict, for example ' AND (SELECT 1)=1-- and ' AND (SELECT 1)=2--, and then a comparison of a length that is clearly true or clearly false. The page has to follow the result every time. The PortSwigger cheat sheet has the right form for each database.",
			"Read one harmless real value for the report. Find the first character of the database version with a few comparisons, or give the confirmed parameter to sqlmap with only --current-db. Do not dump user data to prove a point.",
		},
		References: []string{
			"https://portswigger.net/web-security/sql-injection/blind",
			"https://portswigger.net/web-security/sql-injection/cheat-sheet",
			"https://github.com/sqlmapproject/sqlmap/blob/master/data/xml/payloads/boolean_blind.xml",
			"https://owasp.org/www-community/attacks/Blind_SQL_Injection",
			"https://cwe.mitre.org/data/definitions/89.html",
		},
	},
	"sqlmap|error-based": {
		Title:             "Error-based SQL injection, confirmed by a calculated value in a database error",
		WhatItProved:      "sqlmap made the database raise an error whose text contains the result of an expression that sqlmap chose, and the application showed that error in the response. That proves two things: the database ran SQL from the request, and the application shows database errors to its visitors. The value between sqlmap's two markers in the error is the answer to the injected query. So this technique returns data, one value for each request, and you do not have to match the number of columns of the original query.",
		WhatItDidNotProve: "It did not show which data can be read, unless options that read data were on. Without them, sqlmap asked for its own marker and a test value, not for your table of users. It does not prove that errors are visible everywhere. The leak may exist only on this endpoint or for this kind of error. It says nothing about UNION, stacked queries or write access. If the scan was signed in, it does not prove that a visitor who is not signed in can reach the error page.",
		WhyItMatters:      "After UNION, this is the fastest way for sqlmap to read data: about one value for each request, without matching columns and without guessing bit by bit. Showing database errors to visitors is also a finding of its own. It gives an attacker the type and version of the database, and often the names of schemas and columns. It can also be missing for a good reason. On ginandjuice.shop, PortSwigger's practice site, a single quote in the category parameter returns HTTP 500 with a full error page that has no database text at all (no match for sql, postgres, syntax error or exception). So error-based is not reported there, although the parameter is injectable. A confirmed boolean-based finding without an error-based one is normal.",
		FalsePositive:     "(1) The application repeats your input on a general 500 or \"invalid value\" page. Your marker is there because you sent it, and it is easy to take that for data. The test with a single quote shows this. (2) A WAF, a web framework or a CDN shows an error page with words that look like a database error. You notice it when the same page appears for any broken value, even without SQL. (3) The value never changes when you change the expression. You notice it when the test with two expressions returns the same number twice.",
		SeverityNote:      "High. The data comes back in the response, so reading it is cheap and the proof is direct. The visible database error is a second issue that you can report separately (CWE-209). If a target has no error-based finding, that does not mean that it is safe from SQL injection: a 500 without database text hides this technique completely, while boolean-based and time-based still work.",
		ValidationSteps: []string{
			"Send the payload and read the body of the response. Find sqlmap's two markers and the value between them. If the body is general or has no database text, this response does not support the finding and you have to look at it again. This technique needs an error text that you can read, not only a 500.",
			"Prove that the value follows your expression and not your input. Send the same payload twice, once with an expression that returns 1+1 and once with one that returns 2+2, and check that the value changes from 2 to 4. This is what separates a calculated value from repeated input. Do not skip it.",
			"Check for repeated input. Send a payload that breaks the query but has nothing to calculate, such as a single quote, and check that the error page does not contain your marker. If it does, the application repeats your input on its error page and nothing was calculated.",
			"Read one harmless real value to show the impact. On PostgreSQL, cast a text that contains (SELECT version()) to NUMERIC. On MySQL, use EXTRACTVALUE or the double-query form. On MSSQL, use CONVERT to int. Take a screenshot of the error page that shows it.",
			"Check that visitors who are not signed in can see it. Repeat the step that shows the impact without the session cookie, if the page allows it.",
			"Copy the exact error text and note which database it reveals. You can report the visible error separately from the injection, and the exact text avoids an argument later.",
			"Send the normal request again afterwards and check that the application still works. This shows that your input caused the error and that the page was not broken before.",
		},
		References: []string{
			"https://portswigger.net/web-security/sql-injection/cheat-sheet",
			"https://github.com/sqlmapproject/sqlmap/blob/master/data/xml/payloads/error_based.xml",
			"https://cwe.mitre.org/data/definitions/209.html",
			"https://cwe.mitre.org/data/definitions/89.html",
			"https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection",
		},
	},
	"sqlmap|inline query": {
		Title:             "Inline query SQL injection, confirmed by the result of a nested query in the response",
		WhatItProved:      "sqlmap put a query inside the original statement, in a place whose result the application shows, and its marker came back in the body of the response. Like UNION, this technique returns data. Unlike UNION, the number of columns does not have to match, because the injected SELECT sits inside the existing query and does not add a second result to it. So the database ran the nested SELECT and the application showed its result.",
		WhatItDidNotProve: "The value that came back is sqlmap's own marker and not real data, unless options that read data were on. The finding does not say which tables can be read, whether you can write, or whether UNION or stacked queries also work on this parameter. sqlmap has far fewer payloads for this technique than for the others. If it does not report this one for a parameter, that means very little.",
		WhyItMatters:      "The impact is the same as with UNION: one request for each value, visible on the page, without guessing bit by bit. It often works where UNION fails, for example in an ORDER BY, in a GROUP BY or in the place of a column name, where you cannot add a second SELECT. Developers see these places as structure and not as data, so nobody has usually checked them for injection. The fix is different too: allow only known names. A parameter for the value does not help.",
		FalsePositive:     "(1) The marker is repeated from your request and not calculated by the database. The test for repeated input and the test with a calculation show this. (2) The page comes from a cache and still has the marker from before, so a new marker does not change it. (3) The application shows the value of the parameter, for example in \"showing results for X\", which has nothing to do with SQL. You notice it when the rest of your payload stands around the marker and the marker is not alone in a field.",
		SeverityNote:      "High, the same as UNION query, because the output comes back to you. The name of the technique is less known, but the speed and the impact on confidentiality are the same, so say that in the report. If the injection is in an ORDER BY or in the place of a name, also say that a parameterized query alone does not fix it.",
		ValidationSteps: []string{
			"Send the payload URL encoded and find the marker in the body of the response.",
			"Check that the page does not only repeat your request, which is as important here as with UNION. The plain marker must not appear anywhere in the request that you sent. If sqlmap wrote it as CHR() or as CONCAT of character codes, a repeated input cannot produce the decoded text. If the plain text is in your request, the finding is not proven.",
			"Prove that the database calculates it. Use a calculation in place of the marker whose result is not in your request, for example a query that returns 61*3, and check that the page shows 183 and not 61*3. Change it to 61*4 and check that the page now shows 244.",
			"Find out where the injection is, because that changes the attack and the fix. If the payload works only as a complete query in parentheses, it sits in the place of a column or in an ORDER BY and not in a value in quotes. Test it: a normal payload with a quote should fail where the nested query works.",
			"Read one harmless real value to show the impact, for example the database version or the name of the database, and take a screenshot.",
			"Rule out a cache. Send the same payload with a nested query that is broken on purpose, and check that you get an error or an empty place and not the old value. If the old marker stays, the page comes from a cache and the steps before are not reliable.",
			"If the scan was signed in, repeat the step that shows the impact without the sign-in.",
		},
		References: []string{
			"https://github.com/sqlmapproject/sqlmap/blob/master/data/xml/payloads/inline_query.xml",
			"https://github.com/sqlmapproject/sqlmap/wiki/Techniques",
			"https://portswigger.net/web-security/sql-injection/cheat-sheet",
			"https://portswigger.net/web-security/sql-injection",
			"https://cwe.mitre.org/data/definitions/89.html",
		},
	},
	"sqlmap|stacked queries": {
		Title:             "Stacked queries: a second statement was accepted, shown by a delay",
		WhatItProved:      "sqlmap got the database to accept a second SQL statement after a semicolon. Read this carefully, because the severity sounds like more. The result of a second statement never comes back to the application. So almost every payload that sqlmap has for this (stacked_queries.xml) uses a delay that depends on a condition, with the placeholders [INFERENCE] and [SLEEPTIME]. What sqlmap saw is a response that took clearly longer when the second statement was told to sleep, and only then. That is strong evidence that the application's database driver runs several statements in one request. It is a measured time and not output that came back. Read the payload: if it has no sleep function, sqlmap used another sign, and you should find out which one before you check it.",
		WhatItDidNotProve: "sqlmap wrote nothing. No data was inserted, updated, deleted or dropped, and nobody tested whether the database user may do that. No data was read with this technique, because a second statement returns nothing to the page. It did not prove that commands can run on the operating system (xp_cmdshell on MSSQL, COPY TO PROGRAM on PostgreSQL), although people often expect that when they read \"stacked\". And the evidence is a delay, so everything that can go wrong with time-based blind can go wrong here.",
		WhyItMatters:      "This technique has the highest impact of all. It is rated critical because a second statement is not limited to SELECT. It can change data, create accounts, change rights, drop tables and, on some databases, open a way to the operating system. It also means that this query does not use parameters and that the driver allows several statements, which is a general problem and not one badly built string.",
		FalsePositive:     "(1) The target is slow, or slow at times. You notice it when your normal times vary so much that they overlap with the delay. (2) A WAF, a rate limit or a bot filter adds a fixed delay to suspicious input. You notice it when the delay is the same whatever number you ask for, and still there with 0. (3) The scan itself uses up the connections to the database and slows everything down. You notice it when normal requests are slow during the scan too and fast again afterwards. (4) The delay comes from the first statement and not from a second one, so this is really a time-based finding. Only the comparison with and without the semicolon shows that.",
		SeverityNote:      "Critical, because it was shown that any statement can run, not because one was run. Say clearly in the report that the evidence is a controlled delay that follows your number, from a statement after a semicolon, and that nothing was written. Claiming more is the fastest way to get the report rejected. If the comparison with the semicolon fails, lower it to time-based blind and say why.",
		ValidationSteps: []string{
			"Measure the normal time. Send the normal request at least five times and note every result: `curl -s -G \"https://TARGET/PATH\" --data-urlencode \"param=value\" -o /dev/null -w \"%{time_total}\\n\"`. Write down the median and the slowest.",
			"Send the payload with its delay and note the time. It has to take longer than your slowest normal request by nearly the full delay, not by a part of it.",
			"Change the delay. This step decides the finding. Ask for 2 seconds and then for 8. The time has to follow your number each time. A slow page, a WAF that delays requests, a rate limit or a full connection pool cannot follow a number that you choose.",
			"Set the delay to 0 and send the same payload. It has to be as fast as a normal request. This rules out the length or the form of the payload as the cause.",
			"Tell stacked queries from time-based blind, because this is what makes the finding. Put the delay where only a second statement can reach it, for example value'; SELECT pg_sleep(5)--, and compare it with a delay inside the original statement, for example value' AND (SELECT pg_sleep(5)) IS NOT NULL--. Only if the version with the semicolon is the one that delays have you shown stacked queries. If both delay, you have time-based blind and the technique is wrong.",
			"Repeat the step with 2 and 8 seconds and the comparison with the semicolon at least three times each, and keep the numbers. One measurement of time is not evidence, and whoever reviews the report will say so.",
			"Stop there. Do not run a statement that writes to \"confirm\" it. If the program asks for that proof, get written permission first and use the statement that is easiest to undo, on an object that you created yourself.",
		},
		References: []string{
			"https://github.com/sqlmapproject/sqlmap/blob/master/data/xml/payloads/stacked_queries.xml",
			"https://github.com/sqlmapproject/sqlmap/wiki/Techniques",
			"https://portswigger.net/web-security/sql-injection/cheat-sheet",
			"https://cwe.mitre.org/data/definitions/89.html",
		},
	},
	"sqlmap|time-based blind": {
		Title:             "Time-based blind SQL injection, confirmed by a delay that sqlmap controls",
		WhatItProved:      "sqlmap controlled how long the response took. It injected a delay that depends on a condition. The version with a true condition took longer by about the time that was asked for, and the false version did not. By default sqlmap checks this with statistics over several requests and does not rely on one measurement. So you can ask the database one yes or no question per request, as with boolean-based blind, but you read the answer from the time and not from the content. This technique is usually used because the content does not change.",
		WhatItDidNotProve: "No data was read. sqlmap usually found no difference in the content, which is why it used this technique, so there is no second proof and the timing is all the evidence. It does not prove that an attack is practical: at five seconds per bit, one value of 32 characters takes roughly an hour of requests. It proves nothing about writing or about the tables, and it does not say whether a technique that returns data works on the same parameter.",
		WhyItMatters:      "This is still full read access to whatever the database user can SELECT, at the slowest speed of all techniques. It is also the weakest evidence and the finding that is most often disputed, so it needs the most careful check by hand. It is rated medium for exactly that reason. The rating is about the evidence and the cost, not about how serious the bug behind it is.",
		FalsePositive:     "(1) The page is slow or uneven. You notice it when your slowest normal request is close to your \"delayed\" one. (2) A security filter answers suspicious input with a fixed pause. You notice it when the delay is the same for 2 and for 8 seconds. (3) A rate limit starts during the scan and slows down every later request. You notice it when the effect starts only after a number of requests and also affects the normal URL. (4) The scan itself overloads the target. You notice it when the delay is gone as soon as you test by hand. (5) The network was slow for one request. You notice it when it does not happen again.",
		SeverityNote:      "Medium, because of the strength of the evidence and the cost of an attack, not because of the kind of bug. If you read a real value, or if you find a difference in the content, it is a high: report it as boolean-based blind and include the difference. Never submit a time-based finding with only one measurement.",
		ValidationSteps: []string{
			"Measure the normal time carefully. Send the normal request at least ten times and note each result: `curl -s -G \"https://TARGET/PATH\" --data-urlencode \"param=value\" -o /dev/null -w \"%{time_total}\\n\"`. Note the median and the slowest. Ten and not three, because your case is going to rest on seconds.",
			"Send the true version of sqlmap's payload with its delay and note the time.",
			"Send the false version: the same payload with its inner condition changed so that it is false. The delay depends on the condition, so this request has to be as fast as a normal one. This separates \"the database slept because I asked it to\" from \"this page is slow\".",
			"Change the delay. Ask for 2 seconds, then 8, then 2 again. The time has to follow the number each time. Nothing else can follow a number that you choose, so this is the strongest single proof for this kind of finding.",
			"Repeat the false version and the change of the delay three times each and keep every number. Put the table in the report, not a screenshot of one slow response.",
			"Look for a difference in the content. Send a condition that is clearly true and one that is clearly false, both without a delay, and compare the two bodies byte by byte. If they differ, you have a boolean-based blind injection. Check and report that one, because it is faster, cheaper to prove and much harder to dispute.",
			"Rule out security filters. Send a value that is as long and as unusual but has no SQL in it, and check that it is as fast as a normal request. If it is slow too, a filter delays unusual input and the delay does not come from the database.",
		},
		References: []string{
			"https://portswigger.net/web-security/sql-injection/blind",
			"https://owasp.org/www-community/attacks/Blind_SQL_Injection",
			"https://github.com/sqlmapproject/sqlmap/blob/master/data/xml/payloads/time_blind.xml",
			"https://portswigger.net/web-security/sql-injection/cheat-sheet",
			"https://cwe.mitre.org/data/definitions/89.html",
		},
	},
	"xssfuzz|*": {
		Title:             "xssFuzz: read the type first. R is a match in the text, V is an alert in a real browser",
		WhatItProved:      "The type tells you what xssFuzz saw. R means that one request came back with the text ><randomstring unchanged. xssFuzz prints this as \"[+] Parameter NAME not handling dangerous characters properly!\", without a browser and without reading the page as HTML. If a whole payload came back unchanged, it prints \"[+] Got Something! <url>\". The type is still R, and the finding shows that payload and URL. V means that an alert appeared in a real headless Chromium. xssFuzz prints this as \"[+] XSS Validated at <url>\" or \"[+] XSS Validated on <url>\", and only when Validate in a browser (-V) is on. xssFuzz has no report format of its own, so the findings are read from these lines.",
		WhatItDidNotProve: "xssFuzz can test only query parameters. It always sends GET requests and changes only the URL, so a finding never says anything about a body, a header, a cookie or a path. Two limits apply to the check in the browser. It stops after the first URL that works, so there is at most one such result in a scan. And it waits three seconds and looks only for a JavaScript alert, so a payload that runs without an alert counts as clean.",
		WhyItMatters:      "The browser is the difference between the two types. An R says that characters came back unchanged. A V says that a script ran. A scan without Validate in a browser can only give an R, so a missing V says nothing then.",
		FalsePositive:     "For an R, the text is in a place where it does nothing, such as a JavaScript string, an HTML comment, a <textarea> or a JSON response that no browser shows as a page. For a V, the page shows an alert of its own. The test with a harmless marker below shows that.",
		SeverityNote:      "Go by the detection method and not by the letter. An R (reflection) is low or informational until a browser shows that a script runs. The medium shown is only a starting point. A V (browser-execution) really ran, and it is high once the test with a harmless marker has passed, depending on the origin and the session. Never put both into one line such as \"xssFuzz found XSS\" in a report.",
		ValidationSteps: []string{
			"Read the detection method. reflection means a match in the text and no browser. browser-execution means that an alert appeared in headless Chromium.",
			"For an R, repeat the request with your own marker: `curl -sG \"https://TARGET/PATH\" --data-urlencode \"PARAM=><rs0nMARKER\" -o r.html ; grep -n rs0nMARKER r.html`. Look at every place where the marker appears and name its context.",
			"Do the test in the browser yourself and do not wait for the tool. Build a payload for the context that you found, open it with the developer tools open and check that the alert appears.",
			"For both types, request the same URL with a harmless marker without special characters. If the response and the browser behave the same way, the finding tells you nothing new.",
			"Check that xssFuzz really changed the parameter. It can do so only when the parameter is in the URL and has a value. If it was missing, xssFuzz requested the URL unchanged and any match comes from the page itself.",
			"If the insertion point of a finding is anything other than query, do not trust it, because xssFuzz cannot reach such an input.",
			"xssFuzz ends without an error code even when something went wrong. Such a scan is shown as not tested, so read the reason there before you call the attack vector clean.",
		},
		References: []string{
			"https://github.com/Asperis-Security/xssFuzz",
			"https://portswigger.net/web-security/cross-site-scripting/contexts",
			"https://portswigger.net/web-security/cross-site-scripting/reflected",
			"https://cwe.mitre.org/data/definitions/79.html",
			"https://owasp.org/www-community/attacks/xss/",
		},
	},
	"xssfuzz|R": {
		Title:             "xssFuzz R: the characters >< came back unchanged somewhere in the response",
		WhatItProved:      "This proves one small thing. xssFuzz put the 14 characters ><randomstring in place of the parameter value, sent one request and found exactly this text somewhere in the response. So the application returned < and > unencoded in at least one place. That is real, and it is worth something.",
		WhatItDidNotProve: "It proved nothing else. xssFuzz does not read the page as HTML, does not look at the context, uses no browser and sends no second request for this. It is a plain substring test on the whole response. A match counts the same in an HTML comment, a JSON string, a JavaScript string, a <textarea>, an error page that repeats the URL, or a response that no browser shows as HTML. That is why the confidence says \"reflected, dangerous characters unfiltered\" and the detection method says reflection. The payload and the URL shown are the first whole payload that came back, or ><randomstring if none did.",
		WhyItMatters:      "It is a cheap hint for a parameter that no other tool reported, and nothing more. ginandjuice.shop, PortSwigger's practice site, shows why. category=><rs0nMARKER on https://ginandjuice.shop/catalog comes back twice: encoded and harmless as value=\"&gt;&lt;rs0nMARKER\" in a hidden input, and unencoded a few lines later in const selectedCategory = \"><rs0nMARKER\";. xssFuzz reports the second one. The application encodes the characters where < and > matter and leaves them alone where they do not, because inside a JavaScript string in double quotes the characters that matter are \" and </script. So the finding is correct, but the parameter is not vulnerable to this.",
		FalsePositive:     "The text really was there, so the finding itself is not false. What people conclude from it can be. Common cases: the match is inside a JavaScript string, where < and > do nothing, as in the example above; it is inside a <textarea> or an HTML comment; it is in a JSON response that no browser shows as a page; or the page uses an encoded copy and the unencoded one is in a hidden debug field. The tool can also be wrong in two ways. If the parameter is not in the URL with a value, xssFuzz sends the URL unchanged, and a ><randomstring that was already on the page is reported for a parameter that was never tested. And if the name of the parameter contains special characters of a regular expression, xssFuzz replaces the wrong part of the URL or nothing at all.",
		SeverityNote:      "The medium shown is generous. Treat it as low or informational until a browser shows that a script runs. < and > that come back somewhere are a hint and not a finding. If you report this as XSS because of the exclamation mark in the output, the report will be closed as informative.",
		ValidationSteps: []string{
			"Repeat the request with your own marker: `curl -sG \"https://TARGET/PATH\" --data-urlencode \"PARAM=><rs0nMARKER\" -o r.html ; grep -n \"rs0nMARKER\" r.html`",
			"Expect several matches. Look at each one and write down its context. < and > mean something only in HTML text or in an attribute without quotes.",
			"Drop every match where the marker is encoded, is in a string inside a <script>, is in a <textarea>, a <title> or a comment, or is in a response with a Content-Type other than text/html.",
			"If a match is left, test the characters that this context needs and not the ones that xssFuzz tested. An attribute with quotes needs its quote. A JavaScript string needs its quote or </script. HTML text needs < and >, and you have those already.",
			"Only then build a payload and open it in a browser with the developer tools open.",
			"Find out whether the tool told you anything new: send PARAM=rs0nMARKER without the ><. If the marker appears in exactly the same places, all you know is that the application repeats this parameter.",
			"If the scan ran without Validate in a browser, xssFuzz never checked whether a script runs. Turn it on and scan again, or do the test in the browser yourself.",
		},
		References: []string{
			"https://github.com/Asperis-Security/xssFuzz",
			"https://portswigger.net/web-security/cross-site-scripting/contexts",
			"https://portswigger.net/web-security/cross-site-scripting/cheat-sheet",
			"https://cwe.mitre.org/data/definitions/79.html",
			"https://owasp.org/www-community/attacks/xss/",
		},
	},
}
