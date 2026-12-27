package utils

import (
	"encoding/json"
	"net/http"
	"sort"

	"github.com/gorilla/mux"
)

// THE METHODOLOGY AN EXPERIENCED HUNTER WOULD BRING, available to whoever is driving.
//
// WHY THIS FILE EXISTS. The framework already carried this knowledge, in the Help Me Learn modals,
// and it was reachable only by a human clicking an accordion in a browser. An AI operating the same
// framework through the MCP server got the tool descriptions and nothing else: no ordering, no sense
// of which step matters, no idea what a real hunter does first.
//
// That produced a concrete, expensive failure. On the first full engagement the fuzzing flow was
// built as ten steps that fuzzed query parameters, headers and cookies against endpoints that were
// ALREADY KNOWN. Not one step put FUZZ in the path. Content discovery at the web root, which is the
// first thing anyone does on day one, never ran at all. As a direct consequence /admin was never
// requested, never returned its 403, never entered any table, and the entire access-bypass section
// had nothing to work on. The framework was not missing the capability: ffuf-wordlist-5000.txt ships
// with the framework and its fourth line is literally "admin". Nobody asked.
//
// So the knowledge lives here, in Go, served over the API, and read by BOTH the client and the MCP
// server. One source of truth. An operator, human or otherwise, that is about to run a step can ask
// what the step is for, what to do first, and what people habitually get wrong.

// MethodologyStep is the guidance for one step of a workflow.
type MethodologyStep struct {
	Key   string `json:"key"`
	Title string `json:"title"`
	// Stage locates this step in the overall methodology, so a caller can tell whether they are
	// skipping ahead.
	Stage string `json:"stage"`
	// Order is the position within the workflow. Callers that want to know what to do next sort by it.
	Order int `json:"order"`
	// Why the step exists at all, in terms of what it changes about the rest of the engagement.
	Why string `json:"why"`
	// DoFirst is the ordered opening moves. Deliberately opinionated: "it depends" is useless to
	// someone deciding what to run in the next thirty seconds.
	DoFirst []string `json:"do_first"`
	// HowHuntersWorkIt is what separates a competent pass from going through the motions.
	HowHuntersWorkIt []string `json:"how_hunters_work_it"`
	// CommonMistakes are the failures actually observed, on this framework, against real targets.
	CommonMistakes []string `json:"common_mistakes"`
	// Prerequisites names the steps whose output this one consumes, so a caller can tell when they are
	// about to run something that will find nothing because its input is empty.
	Prerequisites []string `json:"prerequisites,omitempty"`
	Tools         []string `json:"tools,omitempty"`
	References    []string `json:"references,omitempty"`
}

// MethodologyFor returns the guidance for one step, and whether it exists.
func MethodologyFor(key string) (MethodologyStep, bool) {
	step, ok := methodologySteps[key]
	return step, ok
}

// GetMethodology answers GET /methodology and GET /methodology/{step}.
func GetMethodology(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	if key := mux.Vars(r)["step"]; key != "" {
		step, ok := MethodologyFor(key)
		if !ok {
			writeJSONError(w, http.StatusNotFound, "unknown_step",
				"There is no guidance for the step "+key+". Call /methodology for the list of steps.")
			return
		}
		json.NewEncoder(w).Encode(step)
		return
	}

	out := make([]MethodologyStep, 0, len(methodologySteps))
	for _, step := range methodologySteps {
		out = append(out, step)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Order < out[j].Order })
	json.NewEncoder(w).Encode(map[string]any{
		"steps": out,
		"note": "The steps of the URL workflow, in the order to run them. A step finishes without an error " +
			"and finds nothing when the steps before it gave it no input. That is the most common way to " +
			"waste time on a target.",
		"target_fit": targetFitByClass,
		"target_fit_note": "How to choose a target for each bug class, and how to see whether it can be tested. Use " +
			"this before you crawl or scan. A good target for one class can be a bad one for another: " +
			"for cache poisoning you want a CDN or a cache in front, for IDOR and SQL injection you want " +
			"a plain origin. Each class has its good_signals and a testability_prerequisite, which " +
			"decides whether the target can be tested at all. Check that prerequisite first, with the " +
			"recon_checks. An application full of objects is no target if you cannot get an account for " +
			"it. The target-selection step explains how to do this.",
	})
}

var methodologySteps = map[string]MethodologyStep{
	"target-selection": {
		Key: "target-selection", Title: "Target selection and testability check", Stage: "Selection", Order: 5,
		Why: "Decide before any crawling or scanning whether this target can be tested for the bug class " +
			"that you want. All later steps assume that you can already use the application as a real " +
			"user, and that is the check that people skip. Every class has a prerequisite for testing " +
			"(see target_fit, which comes with these steps). If it is not met, the target is a dead end, " +
			"however good it looks. The prerequisites differ, and some are the opposite of each other: " +
			"IDOR and SQL injection want a plain origin where you can sign in, cache poisoning needs a " +
			"cache or a CDN in front, DOM XSS needs a source and a sink in the JavaScript and a real " +
			"browser, and reflected XSS needs an HTML response and not a JSON API.",
		DoFirst: []string{
			"Name the bug classes that you are looking for. Then read them in target_fit: good_signals, " +
				"testability_prerequisite, anti_signals and recon_checks. The prerequisite decides.",
			"Confirm the prerequisite with the recon_checks before you spend time on the target. They " +
				"are cheap. For classes that need a sign-in (IDOR and BOLA, access control, stored XSS, most " +
				"of GraphQL, authentication, mass assignment, business logic, race conditions, file upload) " +
				"ask this: can you get an account that works, or do the endpoints with objects answer " +
				"without a sign-in? If neither is true, you cannot test it. Choose another target.",
			"Check that you can sign up without help. For every class that needs a sign-in, you must be " +
				"able to register with an email address and a password, or with Google or another SSO, and " +
				"be signed in right after it. The company must not have to do anything. You also need a " +
				"second account in the same way, because most of these tests compare two users. These do not " +
				"count: \"Start a free trial\" or \"Request a free trial\", \"Request access\", \"Contact sales\", " +
				"\"Book a demo\", accounts by invitation or from an administrator, a signup that the vendor " +
				"has to approve, and paid plans only. A sign-up link proves nothing. Go through the signup " +
				"until you are signed in, or be sure that it is an instant one, before you decide on the " +
				"target.",
			"Find out how the application checks who you are. Request an object or a protected endpoint " +
				"without signing in, and see whether you get a 401 or 403 or a 200. Then look at what the " +
				"login or token endpoint asks for: an account that anyone can create, or a secret that the " +
				"company hands out for machines.",
			"Write the result and the bug class that you chose into the notes of the target, so that the " +
				"next step starts from a decision and not from a guess.",
		},
		HowHuntersWorkIt: []string{
			"They know that public API documentation or many object ids are necessary but not enough. " +
				"The list of objects looks attractive, but what decides is whether you can get an account.",
			"They choose the class that fits the target and not the target that fits a wish. A site " +
				"behind a CDN is wrong for IDOR and right for cache poisoning. A plain JSON API is wrong for " +
				"reflected XSS and right for IDOR and injection.",
			"They prefer targets where two accounts cost nothing, because the clean proof of an access " +
				"control bug is account A that reads an object of account B.",
		},
		CommonMistakes: []string{
			"Recommending a target for IDOR because its public Swagger file is full of paths like " +
				"/api/users/{id} and /api/fund/{userId}, without checking the sign-in. Every endpoint " +
				"answered 401 Bearer, and the token endpoint wanted an appName and an appToken that the " +
				"company hands out. There was no way to register, so nothing could be tested. One request " +
				"at the start would have shown that.",
			"Using the rules of one class for another. Examples: looking for a plain origin without a " +
				"WAF for cache poisoning, which needs a cache in front, or giving up on IDOR because of a " +
				"CDN, which does not matter: the requests of an IDOR test look normal, so a WAF does not " +
				"block them.",
			"Believing that a target can be tested because it has a sign-up link or a free trial button, " +
				"without going through the signup. This led to the wrong target twice: at a B2B service the " +
				"free trial was a request that the vendor had to approve, and at an enterprise application " +
				"the signup went to the sales team. A link is not an account. Most B2B trials are set up by " +
				"the vendor. Consumer applications with an instant signup by email or Google are the " +
				"reliable source of the two accounts that a proof of an access control bug needs.",
		},
	},
	"manual-crawl": {
		Key: "manual-crawl", Title: "Manual crawling", Stage: "Mapping", Order: 10,
		Why: "Every later step inherits what this step misses, and nothing tells you. If you never use a " +
			"feature, there is no captured request, so there is no attack vector, and every scanner " +
			"calls that feature clean forever. Tools find what exists. Only a person who works with the " +
			"application understands what matters.",
		DoFirst: []string{
			"Browse the whole application with the capture extension, signed in, as a real user would.",
			"Submit every form. Looking at the page with the form is not enough, because without a " +
				"submit there is no attack vector for the body.",
			"Use every role that you can get, and write down what each one can reach.",
			"Write down every object id that you see: order numbers, user ids, document ids.",
		},
		HowHuntersWorkIt: []string{
			"They spend longer here than feels comfortable, because this is where you learn the business " +
				"logic, and that is where the valuable bugs are.",
			"They look for decisions about trust: every place where the application decides who may see " +
				"or do something.",
			"They watch the traffic and not only the page. The interesting request is often one that the " +
				"page never mentions.",
		},
		CommonMistakes: []string{
			"Clicking links and never submitting forms. That gives attack vectors for the query string " +
				"and almost none for the body.",
			"Missing controls that are not forms. On a practice site the newsletter signup was a div " +
				"with a data-action attribute that sent an XHR. Nobody used it, so it was never captured and " +
				"never tested, and every section called it clean although it had a real XSS.",
		},
		Tools: []string{"browser extension capture"},
	},

	"content-discovery": {
		Key: "content-discovery", Title: "Content discovery: fuzzing for hidden paths",
		Stage: "Mapping", Order: 20,
		Why: "This is the first day of every bug bounty hunt, and it finds what nothing links to. " +
			"Crawling finds what the application shows, and archives find what it used to show. Neither " +
			"finds the admin panel without a link, the backup file, the staging route or the forgotten " +
			"version of the API. Those are often the least protected parts of a target, because nobody " +
			"remembers that they are there.",
		DoFirst: []string{
			"Fuzz the root of the web server first: https://target/{{p01}}, where {{p01}} is the place " +
				"for the word list. Do this before parameters, headers or anything clever. It is the " +
				"first command on a new target.",
			"Start with a small list (common.txt or quickhits.txt) to learn how the target answers and " +
				"to set the filters, before you send tens of thousands of requests.",
			"Find out what a path returns that surely does not exist. If every miss is a 200 with a " +
				"designed \"not found\" page, the status tells you nothing, and you have to filter by size, " +
				"words or lines.",
			"Then run a larger list with those filters: raft-medium-directories first, then raft-large.",
			"Search inside the directories that you find, with a limit for the depth.",
			"Run it again with the file extensions of the technology that you identified: -e " +
				".php,.bak,.old,.zip,.sql,.json.",
		},
		HowHuntersWorkIt: []string{
			"They choose the word list for the target and do not always take the biggest one. A list for " +
				"the right framework finds more with fewer requests than a general one with a million lines.",
			"They treat 401 and 403 as findings and not as noise. A 403 can mean that the page exists " +
				"and that you may not see it, and that is the best start for an access control bypass.",
			"They fuzz for files with extensions separately from directories, because the normal answers " +
				"differ, and mixing them breaks the filters of both.",
			"They repeat content discovery on every host and in every directory that they find, not only " +
				"once at the root.",
			"They run it again later, because a path from a JavaScript file or an error message suggests " +
				"others that are worth a try.",
		},
		CommonMistakes: []string{
			"Not running it at all. In one real test there were ten fuzzing steps, and all of them " +
				"fuzzed parameters, headers or cookies on endpoints that were already known. No step had " +
				"FUZZ in the path, so nobody ever requested /admin, and the access bypass section had no " +
				"target at all.",
			"Trusting -ac blindly. It hides responses that look like the normal \"not found\" answer. If " +
				"real pages of the target look like that answer too, it hides real findings.",
			"Fuzzing only the root and never the directories that were found.",
			"Reading a long list of 404 responses as \"nothing here\" when the filter was wrong.",
		},
		Prerequisites: []string{},
		Tools:         []string{"ffuf"},
		References: []string{
			"https://codingo.com/posts/2020-08-29-everything-you-need-to-know-about-ffuf/",
			"https://github.com/danielmiessler/SecLists/tree/master/Discovery/Web-Content",
		},
	},

	"archive-discovery": {
		Key: "archive-discovery", Title: "Archive and JavaScript mining", Stage: "Mapping", Order: 30,
		Why: "Public archives remember URLs that the application no longer shows, and JavaScript files " +
			"name endpoints that no crawler reaches by following links. Together they bring back old and " +
			"undocumented parts, which are often the worst maintained ones.",
		DoFirst: []string{
			"Run the archive tools and the JavaScript tool together. They have few results in common.",
			"Read the JavaScript yourself as well. A tool finds complete strings, and a person also " +
				"finds the endpoint that is built from three variables.",
			"Use everything you learn here as new directories for content discovery.",
		},
		HowHuntersWorkIt: []string{
			"They test an old version of an API from an archive first. It often still runs, and hardly " +
				"anyone maintains it.",
			"They compare the JavaScript between two visits, because a new file names new endpoints.",
		},
		CommonMistakes: []string{
			"Believing an empty archive result. A tool that fails and returns nothing looks the same as " +
				"a domain without a history.",
			"Using one archive tool instead of all of them. On a practice site, leaving out one source " +
				"cost 85 percent of the archived URLs.",
		},
		Tools: []string{"waybackurls", "gau", "katana", "gospider", "linkfinder"},
	},

	"parameter-discovery": {
		Key: "parameter-discovery", Title: "Hidden parameter enumeration", Stage: "Mapping", Order: 40,
		Why: "A parameter that is not documented is one that nobody checked for injection or " +
			"authorization. An endpoint with three hidden parameters is four things to test and not one.",
		DoFirst: []string{
			"Run this after content discovery and not instead of it. It looks for parameters on known " +
				"endpoints, so it can only cover the endpoints that you have.",
			"Use it on endpoints that probably react to input, and not on static pages.",
			"Let the name of a parameter suggest the bug class: id for IDOR, url for SSRF, file for path " +
				"traversal, debug or admin for a logic flaw.",
		},
		HowHuntersWorkIt: []string{
			"They also try well-known switches: debug, test, admin, is_admin, role and preview, set to 1 " +
				"or true. These unlock behavior instead of injecting something.",
			"They run two tools, because the tools compare responses in different ways and use different " +
				"word lists, so each one finds what the other misses.",
		},
		CommonMistakes: []string{
			"Starting the fuzzing with the search for parameters. It looks for parameters on endpoints " +
				"that you already have, and it cannot find a new endpoint.",
		},
		Prerequisites: []string{"content-discovery", "archive-discovery"},
		Tools:         []string{"arjun", "x8", "ffuf"},
	},

	"consolidate-vectors": {
		Key: "consolidate-vectors", Title: "Consolidate attack vectors", Stage: "Planning", Order: 50,
		Why: "Every scanner below works with this list, so what is missing here is never tested. This is " +
			"the last cheap moment to notice that a whole kind of input was never captured.",
		DoFirst: []string{
			"Look at the number of attack vectors for each insertion point. Five of them are sent to the " +
				"server: query, body, header, cookie and path. If one of these is zero, every tool reports " +
				"nothing there, because nothing was sent. The sixth is the fragment, and zero is usually " +
				"right for it: a fragment never leaves the browser, so only domdig can test it, and only " +
				"where a page with one was seen.",
			"Compare the list with the features of the application that you remember. If something is " +
				"missing, you can still crawl it or add the attack vector by hand.",
			"Look for a cookie in a response that repeats the value of a request parameter. That is the " +
				"same input on a second way into the application that nobody has tested.",
		},
		HowHuntersWorkIt: []string{
			"If there are very few attack vectors, they first suspect their own crawl, and not that the " +
				"application is simple.",
		},
		CommonMistakes: []string{
			"Taking a good total for good coverage. On a practice site there were 19 attack vectors for " +
				"cookies, which looks fine, but all of them were cookies that the browser had anyway. The " +
				"server built the one that mattered from a parameter that could be injected, and that cookie " +
				"was not in the list.",
		},
		Prerequisites: []string{"manual-crawl", "content-discovery", "parameter-discovery"},
	},

	"vector-scanning": {
		Key: "vector-scanning", Title: "Running the vulnerability scanners", Stage: "Testing", Order: 60,
		Why: "This is where the scanners run. Their result is only as good as the input that you give " +
			"them. Most of them also stay silent when something is wrong: a scanner that does not " +
			"understand an option can stop without testing anything and still look clean.",
		DoFirst: []string{
			"Make sure that the session works and lasts long enough. When the session ends during a " +
				"scan, the scanner only sees the sign-in page, and the rest of the attack vectors look clean.",
			"Look at the result of the scan and not only at the number of findings. Zero findings only " +
				"mean something if the scan finished everything that it planned.",
			"Open \"What ran\" when something surprises you. A scan of fifty attack vectors that ends " +
				"after forty seconds did not test fifty attack vectors.",
		},
		HowHuntersWorkIt: []string{
			"They confirm every finding by hand before they report it. The confidence that a scanner " +
				"shows is about its own method and not about the application.",
			"They read what a tool did not test as carefully as what it did test.",
		},
		CommonMistakes: []string{
			"Believing a clean result of a tool that never sent a request. This happened many times: a " +
				"refused option, a saved result from an earlier run, a session that had ended and an empty " +
				"value all gave a fast scan that found nothing.",
		},
		Prerequisites: []string{"consolidate-vectors"},
	},

	"access-bypass": {
		Key: "access-bypass", Title: "Access control bypass", Stage: "Testing", Order: 70,
		Why: "A 403 can mean that the page exists and that you may not see it. That is the most promising " +
			"start on a target. Most bypasses work because one part of the system checks the rule and " +
			"another part decides which page to send.",
		DoFirst: []string{
			"Find some 401 and 403 responses first. They come from content discovery, and this section " +
				"is empty without them. If nobody has fuzzed for paths, there is nothing to do here.",
			"Make the counter test for every candidate: request the URL of the finding without the extra " +
				"header and compare. Most candidates turn out to be wrong here.",
			"Compare the bodies and never only the status codes.",
		},
		HowHuntersWorkIt: []string{
			"They name the text that proves it: something in the body that the refused response did not " +
				"have. Without that text there is only a status code and no finding.",
			"When a technique works, they try it at once on every other protected path.",
		},
		CommonMistakes: []string{
			"Having no targets here and thinking that the application is well protected. In one real " +
				"test there was not a single 401 or 403, because nobody had fuzzed for paths. There was a " +
				"real bypass on /admin with one header and without signing in, and it was found by hand " +
				"later.",
		},
		Prerequisites: []string{"content-discovery"},
		Tools:         []string{"nomore403", "forbidden"},
	},

	"threat-model": {
		Key: "threat-model", Title: "STRIDE threat modelling", Stage: "Analysis", Order: 80,
		Why: "No scanner recognizes bugs in access control and business logic, because a successful " +
			"attack looks like a normal 200. You only find them if you wrote down first what should be " +
			"allowed.",
		DoFirst: []string{
			"Write down the mechanisms, the objects and the controls before the threats. A threat that " +
				"does not name anything concrete cannot be tested.",
			"Start with spoofing and elevation of privilege. The tools cannot help with these at all.",
			"Write every threat so that it names one endpoint and one test.",
		},
		HowHuntersWorkIt: []string{
			"They treat every threat as an idea to test. They also close the ones that turn out to be " +
				"wrong, so that the model shows what was tested and not only what was found.",
		},
		CommonMistakes: []string{
			"Writing threats that are too vague to test. \"The API might have authorization problems\" " +
				"does not help. \"A standard user can read the order of another user by changing orderId\" can " +
				"be checked with one request.",
		},
		Prerequisites: []string{"manual-crawl"},
	},
}

// GetAttackVectorModel answers GET /attack-vector-model: the taxonomy the framework is built on.
//
// Served rather than described in prose because it is the vocabulary everything else uses, and an
// operator who has not got it will use the tools without understanding what a "vector" is or why two
// requests that look different are the same one.
func GetAttackVectorModel(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"injection_attack_vector": map[string]any{
			"definition": "The unique combination of four things in an HTTP request: the HTTP verb, " +
				"the domain and port, the endpoint, and the injection point.",
			"implication": "Two requests that differ only in the value are the same attack vector. Two requests with " +
				"different parameters, or with the payload in a different place, are different attack " +
				"vectors. The list of attack vectors uses exactly this rule.",
			"why_it_matters": "Without this rule, a crawl of forty requests with forty search terms would look like forty " +
				"things to test, and one path with an attack vector in the query and one in the body would " +
				"look like a single one.",
		},
		"logic_attack_vector": map[string]any{
			"definition": "One of four things. A scanner cannot find any of them.",
			"types": []map[string]string{
				{"type": "Mechanism that is too complex",
					"why": "The more requests and parameters a mechanism needs, the more likely it is that one of them " +
						"can be left out or sent in another order."},
				{"type": "Database query using an id from the HTTP request",
					"why": "The user sends the id of the object that the server loads. Only a check of the owner " +
						"prevents an IDOR, and that check is easy to forget."},
				{"type": "Fine-grained access control",
					"why": "The more detailed the permissions are, the harder it is to enforce them everywhere, and the " +
						"more likely it is that one route was missed."},
				{"type": "Hacky implementation",
					"why": "Everything that looks as if it was built under time pressure. Developers are not lazy. They " +
						"finished a ticket and went on to the next one, and the shortcut is the bug."},
			},
		},
		"insertion_points": map[string]any{
			"points": VectorInsertionPoints,
			"note": "There are six insertion points, and they are not alike. Query and body are tested all the " +
				"time and are protected better for that reason. Header, cookie and path are often left out, " +
				"so input there is often not filtered. If one of these five has no attack vector, every tool " +
				"in every section reports nothing there, because nothing was sent. The sixth, the fragment, " +
				"is different: it never reaches the server, so no tool that only sends requests can test it. " +
				"Only domdig can, and only where a page with a fragment was seen. If the application does " +
				"not use fragments for its pages, zero is the right number and not a gap.",
		},
		"ffuf_purposes": FuzzFlowPurposes,
		"working_principle": map[string]string{
			"name": "Ebb and flow",
			"detail": "Work through the recon steps until you have three to five attack vectors on a target. Test " +
				"them, but not for too long. When you get stuck, write down where you are and go back to an " +
				"earlier recon step. Try new tools and techniques, and everything else that shows you more " +
				"of the attack surface. Then choose three to five new attack vectors and start again.",
		},
		"source": "rs0n (Harrison Richardson), workshop at the DEFCON 32 Bug Bounty Village. This framework " +
			"follows that methodology.",
	})
}

// GetToolGuidance answers GET /tool-guidance: what a scanner proves and how it lies.
//
// Backed by the same hard-coded content the results modal renders, so the AI and the human are told
// the same thing about the same finding rather than two teams maintaining two explanations.
func GetToolGuidance(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	tool := r.URL.Query().Get("tool")
	kind := r.URL.Query().Get("kind")
	// Optional, and the reason it exists is that severity is execution AND delivery: without a point
	// this endpoint answers for an unknown one, which is the answer the results modal used to give
	// for a cookie vector while the MCP layer called the same row not_enough_info.
	point := r.URL.Query().Get("insertion_point")

	if tool != "" {
		explanation := ExplainFindingForVector(tool, kind, point)
		if explanation.Title == "" {
			writeJSONError(w, http.StatusNotFound, "no_guidance",
				"There is no guidance for the tool "+tool+" yet. That does not mean that the tool is simple.")
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"tool": tool, "kind": kind,
			"insertion_point": point, "guidance": explanation})
		return
	}

	// The whole catalogue, so a caller can see which tools have guidance and which do not.
	out := map[string]any{}
	for key := range findingExplanations {
		out[key] = findingExplanations[key].Title
	}
	json.NewEncoder(w).Encode(map[string]any{
		"available": out,
		"note": "Name one tool to get its full guidance: what a finding of it proves and does not prove, " +
			"what a false positive looks like, how to check it by hand and how to judge the severity. A " +
			"tool can fail without an error, so a clean result is only worth something when you know " +
			"that the tool did its tests.",
	})
}
