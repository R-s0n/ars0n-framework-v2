package utils

// PER-BUG-CLASS TARGET FIT AND TESTABILITY, for the operator deciding WHETHER a target is worth
// picking for a given bug class, BEFORE any crawling or scanning.
//
// WHY THIS EXISTS. The methodology in methodology.go tells you how to WORK a target you have already
// chosen and can already reach. It presupposes you are "logged in as a real user" and can "exercise
// every role you can obtain". It never asks the question that actually decides an engagement: can you
// reach the thing this bug class lives in AT ALL?
//
// TWO expensive misses taught this, both IDOR, and they are the reason the idor-bola entry below is
// written the way it is:
//   (1) An API was picked as an "excellent IDOR target" because it exposed a Swagger doc full of
//       /api/users/{id} object endpoints. Every one answered 401 Bearer and the token endpoint needed
//       a provisioned appName+appToken with no self-registration. The object map was perfect and
//       completely untestable - no obtainable context.
//   (2) A second API was then called an "unauthenticated IDOR" because object-looking paths returned
//       200/404/500 with no 401. Reading the BODIES killed it: the 200 was a soft auth failure
//       ({"error":"need authorization header"}), the 404s were Express "Cannot GET /x" (the paths were
//       client-side routes, not API routes), and the one real endpoint errored identically for an int,
//       a GUID and a big number - so the id was almost certainly a random GUID, unguessable, with no
//       leak source. Neither a boundary nor an obtainable identifier was ever shown.
//   (3) A third was called testable because its login page LINKED to a "free trial" signup - but the
//       trial could only be REQUESTED (the vendor provisions it), so no account was obtainable without
//       the company acting. A sign-up LINK is not a self-serve account.
//
// Those misses are the whole lesson of real-world IDOR, and it generalises: an endpoint answering
// without auth is not a bug if the data is meant to be public, and "change the id" is not a bug if you
// can neither guess the id (random GUID) nor find it leaked. And for any class that needs a login, an
// account you cannot get WITHOUT THE COMPANY ACTING - a requested/provisioned "trial", invite-only, a
// sales-gated or admin-approved signup - is the same dead end as no account at all; what counts is
// self-serve INSTANT signup you can repeat for a second account. A bug class has a PREREQUISITE that
// decides testability, and some prerequisites INVERT the heuristics that are right for others: IDOR and
// SQLi want a plain origin with no WAF in the way, but cache poisoning REQUIRES a cache/CDN in front -
// the very thing you were avoiding. "Find me a good target for X" has a different answer for every X,
// and this is where those answers live. Served over /methodology to both the UI and the MCP so the
// operator, human or AI, can ask before investing.

// TargetFit is the selection-time profile for one bug class.
type TargetFit struct {
	Class string `json:"class"`
	// AlsoKnownAs carries the other names an operator might ask for this class by.
	AlsoKnownAs []string `json:"also_known_as,omitempty"`
	// GoodSignals are what make a target promising for this class - what to look for while selecting.
	GoodSignals []string `json:"good_signals"`
	// Prerequisite is the one thing that decides testability. If it does not hold, the target cannot
	// be tested for this class however good the surface looks. This is the gate that is skipped most.
	Prerequisite string `json:"testability_prerequisite"`
	// AntiSignals are the shapes that look promising but are not testable, or that kill this class.
	AntiSignals []string `json:"anti_signals"`
	// ReconChecks are the cheap selection-time probes that confirm the prerequisite BEFORE investing.
	ReconChecks []string `json:"recon_checks"`
	// Oracle is how you will know the bug fired - the observable signal this class is confirmed by.
	Oracle string `json:"oracle,omitempty"`
}

// targetFitByClass is the catalogue, ordered roughly by how often it is asked for. The class ids line
// up with the attack catalogue (client/src/data/attacks.js -> attackCatalog.go) so the selection view
// and the "what is this attack" view speak the same vocabulary.
var targetFitByClass = []TargetFit{
	{
		Class:       "idor-bola",
		AlsoKnownAs: []string{"idor", "bola", "broken object level authorization", "object-level access control"},
		GoodSignals: []string{
			"Requests name an object directly, and the user can change that name: the id or name of a " +
				"user, order, document, account, tenant or invoice. It can be in the path, the query, the " +
				"body or a token that you can read.",
			"The application holds data of many users or companies, so there are records of other people " +
				"to reach. An application for a single user has none.",
			"There is a list with a detail page, or an endpoint for lists, search, suggestions or " +
				"export. It shows that other objects exist, and it is the place where an id that nobody can " +
				"guess is often shown.",
			"The ids can be predicted: numbers that count up (/users/123, then 124), short numbers, " +
				"times, base64 or hex of a number, or new ids that the application returns in Location or " +
				"ETag. You can try these one after the other, so the impact can grow to the data of every " +
				"user.",
		},
		Prerequisite: "You need two things, and a missing one is the usual reason for a false IDOR. (1) You must " +
			"reach an object that you are not allowed to see. An endpoint that returns data without a " +
			"sign-in is not an IDOR if everyone may see that data, for example a shared business card, a " +
			"public profile or a directory. The object must belong to another customer, be private, or " +
			"have fields that the owner never shows. (2) You must be able to get the id of that object. " +
			"Either you can guess it, which only works if it is predictable, or it is shown in a " +
			"response that you can already reach. A random GUID (UUID version 4, 122 random bits) that " +
			"you can neither see nor guess is not an IDOR that anyone can use, because nobody can try " +
			"all of them. Two accounts give you both things at once: the real id of B, and the session " +
			"of A to test it with. That is why a target with two free accounts is ideal. You must be " +
			"able to create them yourself with an instant signup, and do it twice. A trial that you have " +
			"to request, an invitation and a signup through the sales team do not count.",
		AntiSignals: []string{
			"The only id is a random GUID (UUID version 4) that no response shows and nobody can guess. " +
				"You cannot try ids one after the other, so there is no IDOR to prove until you find a place " +
				"that shows the id.",
			"Everyone is meant to see the data, for example a directory, a business card or a public " +
				"listing. A 200 without a sign-in is no finding then.",
			"Only the company can create accounts (SSO of an enterprise, or an appName and appToken for " +
				"machines), you cannot register, and no private object can be reached without a sign-in. " +
				"Then you have nothing to test with.",
			"The application has only one customer or one user, so there are no objects of anyone else.",
		},
		ReconChecks: []string{
			"Read the body and not only the status. A 200 can still be a refusal, for example " +
				"{\"error\":\"need authorization header\"}. A 404 with \"Cannot GET /x\" is the answer of " +
				"Express for a route that does not exist, often a page of the frontend that was taken for an " +
				"API. A 500 can be a general error of the lookup. Make sure that the endpoint really returns " +
				"an object before you say that everyone can read it.",
			"Find out what kind of id it is. If it counts up or can be predicted, you can try many of " +
				"them, and the impact is high. If it is a random GUID, you need a place that shows it. Your " +
				"real work is then to find where the id of another user appears: a list or search endpoint, " +
				"a profile, a share link, an error message or a claim in a JWT.",
			"Find out how you get an account, and go through the signup until you are signed in. A link " +
				"to a sign-up page proves nothing. It must be an instant signup with email and password, or " +
				"with Google or another SSO, without any action of the company, and it must work for a " +
				"second account. \"Request a trial\", \"Request access\", \"Contact sales\", \"Book a demo\", " +
				"invitations and approval by the vendor do not count. Without that you need accounts that " +
				"someone gave you, or a private object that can be read without a sign-in. If you have none " +
				"of these, you cannot test this target for IDOR, however good the objects look.",
			"Plan the proof like this: account A, with its session, requests the object of account B " +
				"with the real id of B. That shows both that the check is missing and that you can get the " +
				"id. With only one account you still need the id of another user from somewhere.",
		},
		Oracle: "With the session of user A, or without any, the id of user B returns private data of B, and " +
			"not data that everyone may see. Two accounts make this clear: the session of A, the id of " +
			"B, the data of B.",
	},
	{
		Class:       "access-control",
		AlsoKnownAs: []string{"broken access control", "bfla", "broken function level authorization", "privilege escalation", "vertical privilege escalation", "forced browsing"},
		GoodSignals: []string{
			"There are levels of rights, for example visitor, member, manager and admin, or free, paid " +
				"and enterprise, or user and administrator of a customer. The more levels, the more limits " +
				"to test.",
			"Functions for administrators have paths that you can guess (/admin, /api/admin/*, " +
				"/internal/*), or only the frontend hides them: the button is missing, but the endpoint " +
				"works.",
			"The same endpoint has different rights for different actions. GET is allowed and DELETE or " +
				"PUT may not be, or a low role can call a change that is meant for a high role.",
			"A flow has several steps, and the application checks your rights in one step but not in a " +
				"later one that you can request directly.",
		},
		Prerequisite: "You can use an account with few rights, and there is a function for more rights that you " +
			"can try to reach. IDOR is about objects, and you need the id of one. This is about " +
			"functions: can a low role run an operation of a high role, or reach a hidden endpoint at " +
			"all? You need an account with few rights that you can get, or a test without signing in. " +
			"You also need to know the endpoints for more rights, from the JavaScript files, the " +
			"documentation or an account with more rights to compare with. If you cannot reach the limit " +
			"without signing in, you must be able to create the accounts yourself: an instant signup " +
			"without any action of the company, more than once. Go through the signup to be sure. A " +
			"sign-up link proves nothing.",
		AntiSignals: []string{
			"Everyone has the same role, so there is no higher level to reach. An IDOR between users is " +
				"still possible.",
			"The server checks the rights in every request to the functions for administrators and never " +
				"trusts the browser, so no hidden button has an open endpoint.",
			"You cannot even get an account with the fewest rights, and nothing can be reached without " +
				"signing in.",
		},
		ReconChecks: []string{
			"List the routes for more rights from the JavaScript of the frontend (parts for " +
				"administrators, feature flags, checks of the role) and from content discovery. The bug is " +
				"where the browser hides something that the server does not check.",
			"Call a function that the low role should not have, with the low role. Call a function for " +
				"members without signing in. Compare with an account that has more rights, if you have one.",
			"Change the method where GET is allowed, to DELETE or PUT. Skip steps, for example go " +
				"directly to step 3 of a flow that checks your rights in step 1.",
		},
		Oracle: "A user with fewer rights, or without signing in, can use a function for more rights. The " +
			"server does the action or returns the data instead of a 401 or 403.",
	},
	{
		Class:       "reflected-xss",
		AlsoKnownAs: []string{"xss", "reflected cross-site scripting", "type-1 xss"},
		GoodSignals: []string{
			"The application repeats your input in an HTML page: search words, error messages, " +
				"breadcrumbs, \"you searched for X\", or 404 pages that show the path.",
			"The server builds the pages as HTML (Content-Type text/html), and is not only a JSON API.",
			"You can often test it without signing in, because search pages and error pages usually need " +
				"no account.",
		},
		Prerequisite: "Your input must come back in the response, in a place that the browser reads as HTML or " +
			"JavaScript, and without enough encoding. A JSON API that never returns HTML cannot have " +
			"reflected XSS. Look at DOM XSS there. Send a unique marker and make sure that it comes back " +
			"in an HTML response.",
		AntiSignals: []string{
			"The application only has JSON APIs. Input that is repeated in JSON and never shown as HTML " +
				"is not XSS.",
			"The server only returns data, and the browser builds the page (a single-page application). " +
				"That is DOM XSS, which is another class and needs another tool.",
			"There is a strict CSP with a nonce and without unsafe-inline. That makes it much harder, so " +
				"write it down when you choose the target.",
		},
		ReconChecks: []string{
			"Send a unique marker (for example rs0nXSS1337) in every parameter, and search the HTML " +
				"response for it without encoding.",
			"Check that the Content-Type is text/html, and read the Content-Security-Policy header. A " +
				"strict CSP changes the work a lot.",
		},
		Oracle: "The marker appears in HTML or JavaScript that can run, without encoding. It is confirmed " +
			"when a harmless payload becomes part of the page.",
	},
	{
		Class:       "stored-xss",
		AlsoKnownAs: []string{"persistent xss", "stored cross-site scripting", "type-2 xss", "second-order xss"},
		GoodSignals: []string{
			"Other users see content that a user wrote: profiles, display names, comments, support " +
				"tickets, chat, reviews, names of uploaded files, or content that a supplier or " +
				"administrator looks at.",
			"Pages for administrators or the support team show input from users.",
			"Someone with more rights sees the input of a user with few rights.",
		},
		Prerequisite: "You need a place where you can save a value, which usually takes an account, and a page " +
			"where someone sees that value as part of the HTML, ideally another user or one with more " +
			"rights. A value that only you ever see, and encoded, is no finding. Confirm both: that it " +
			"is saved, and that it comes back without encoding.",
		AntiSignals: []string{
			"Only the person who sent the input ever sees it, and it is encoded.",
			"Nobody else sees the content: no second user and no administrator.",
		},
		ReconChecks: []string{
			"Find out which input is saved and shown again, and most of all who sees it later.",
			"Check whether there is a second viewer, for example a victim or an administrator, and " +
				"whether you can make them open the page with your value.",
		},
		Oracle: "A value that one user saved becomes part of the HTML when another user looks at it.",
	},
	{
		Class:       "dom-xss",
		AlsoKnownAs: []string{"dom-based xss", "client-side xss", "type-0 xss"},
		GoodSignals: []string{
			"The application builds its pages in the browser (React, Angular, Vue). Its JavaScript reads " +
				"location.hash, location.search, postMessage or document.referrer and writes to innerHTML, " +
				"document.write, eval or dangerouslySetInnerHTML.",
			"The pages of the application use the fragment (the part of the URL after #). A fragment " +
				"never leaves the browser, so neither a WAF nor the server sees it.",
		},
		Prerequisite: "The JavaScript of the page must take a value that an attacker controls (the source) and use " +
			"it in a dangerous place (the sink). You need a real browser to test and confirm it, for " +
			"example with domdig. Tools that only send requests cannot see it. Make sure that the " +
			"JavaScript really does this.",
		AntiSignals: []string{
			"The server builds all pages, and there is little JavaScript.",
			"The JavaScript does not use location, the fragment or postMessage.",
		},
		ReconChecks: []string{
			"Read the JavaScript files. Look for sources (location.*, postMessage, referrer) whose value " +
				"ends in a sink (innerHTML, eval, setAttribute).",
			"Test it in a real browser or with domdig. Domdig can only test a fragment if the list has " +
				"an attack vector for one.",
		},
		Oracle: "A value that an attacker controls reaches a sink in the page and runs in the browser. The " +
			"server does not have to be involved.",
	},
	{
		Class:       "sqli",
		AlsoKnownAs: []string{"sql injection", "sqli"},
		GoodSignals: []string{
			"A parameter ends up in an SQL query: search, filter, sort or orderBy, ids that are numbers, " +
				"old endpoints, report builders.",
			"The backend writes SQL itself or uses only a thin ORM, or error messages show SQL.",
			"You can see a difference: a database error, other content for a true and a false condition, " +
				"or a delay.",
		},
		Prerequisite: "A parameter must reach an SQL database, and you must be able to see an effect: an error, " +
			"another response for true and false, or a delay. A WAF does get in the way here, because it " +
			"looks for payloads, so a target without one or a test system helps. Make sure that you can " +
			"see an effect before you decide.",
		AntiSignals: []string{
			"The backend is NoSQL, GraphQL or a document database (see nosqli).",
			"The application uses an ORM with parameters everywhere, and there is no error, no " +
				"difference and no delay.",
			"A strict WAF or bot protection blocks the payloads before they reach the application.",
		},
		ReconChecks: []string{
			"Look at the normal response of a parameter first. Then send a single quote, and a pair of a " +
				"true and a false condition (' OR '1'='1 and ' AND '1'='2). Compare the status, the content " +
				"and the length. If you see nothing, try a payload with a delay.",
			"Find out from the errors which database it is. Check whether a WAF already blocks a " +
				"harmless quote.",
		},
		Oracle: "An SQL error, content that changes with the condition that you injected, or a delay that " +
			"you control.",
	},
	{
		Class:       "nosqli",
		AlsoKnownAs: []string{"nosql injection", "mongodb injection", "operator injection"},
		GoodSignals: []string{
			"A JSON API uses MongoDB, Elasticsearch or CouchDB, and the fields of the request become " +
				"part of the query.",
			"Endpoints for sign-in, filter or search accept JSON objects, so you can send an object " +
				"where a simple value is expected.",
		},
		Prerequisite: "A field in the JSON or a parameter must reach a NoSQL query, and the application must " +
			"accept an object where it expects a simple value. Then you can inject operators like " +
			"{\"$ne\":null}, {\"$gt\":\"\"} and {\"$regex\":...}. You also need to see an effect: " +
			"you get in without the right password, or the number of results changes. If the application " +
			"checks the types strictly and refuses objects, this does not work.",
		AntiSignals: []string{
			"The backend uses SQL (see sqli).",
			"The application checks the input strictly and refuses everything that is not a simple value.",
		},
		ReconChecks: []string{
			"Send {\"$ne\":null} or {\"$gt\":\"\"} in a field of a sign-in or filter request. See " +
				"whether you get in, or whether there are more results.",
			"Find out from errors and headers which database it is. Make sure that the endpoint accepts " +
				"a JSON object in that field.",
		},
		Oracle: "The operator changes what the query does: you get in without the right password, or the " +
			"number of results grows or shrinks with the operator.",
	},
	{
		Class:       "path-traversal-lfi",
		AlsoKnownAs: []string{"path traversal", "directory traversal", "lfi", "local file inclusion", "rfi", "arbitrary file read"},
		GoodSignals: []string{
			"A parameter names a file or a path: download?file=, ?template=, ?lang=, ?page=, ?doc=, or " +
				"endpoints for images, reports, exports and logs.",
			"The application reads a file whose name comes from the user, or includes templates or pages " +
				"by name (PHP include, or a page that the server builds from a path).",
		},
		Prerequisite: "The value of a parameter must be used to find a file on the server, and you must be able to " +
			"change the path: ../, an absolute path, a null byte on old systems, or encoded separators. " +
			"You see the effect in the contents of the file, or in a different answer for a file that " +
			"exists and one that does not. PHP can also include remote files (RFI) and has wrappers, so " +
			"find out what the application runs on.",
		AntiSignals: []string{
			"The application uses ids for files, and the server knows the path for each id. No part of " +
				"the path comes from the user.",
			"The server only accepts names or extensions from a fixed list before it reads the file.",
		},
		ReconChecks: []string{
			"Look for parameters with a file, path, template or page. Send ../ sequences and an absolute " +
				"path (/etc/passwd, C:\\windows\\win.ini). Look for the contents of the file, or for an " +
				"error that depends on the path.",
			"Try encodings (%2e%2e%2f and double encoding). On PHP, also try the wrappers php://filter " +
				"and data://.",
		},
		Oracle: "The server returns the contents of a file outside the intended directory, or its answer " +
			"shows that it reads the path that you chose.",
	},
	{
		Class:       "cmdi",
		AlsoKnownAs: []string{"os command injection", "command injection", "rce", "shell injection"},
		GoodSignals: []string{
			"The application has features that run system commands: ping, traceroute and other network " +
				"tools, converting files, unpacking archives, backup and restore, processing media or " +
				"images, diagnostics for administrators.",
		},
		Prerequisite: "Your input must become part of a system command, and you must see an effect: the output in " +
			"the response, a delay, or a request to a host of yours. This is rare and has a high impact. " +
			"Make sure that the feature probably runs a command before you spend time on it.",
		AntiSignals: []string{"No feature runs system commands, and the application handles the input itself."},
		ReconChecks: []string{
			"Look for features that could run a command. Test with a delay (; sleep 5) or a request to a " +
				"host of yours (nslookup with your host), and with these separators: ; | & $() `` and a new " +
				"line.",
		},
		Oracle: "The injected command runs. You see its output, a delay that you control, or a DNS or HTTP " +
			"request at your host.",
	},
	{
		Class:       "ssti",
		AlsoKnownAs: []string{"server-side template injection", "template injection"},
		GoodSignals: []string{
			"A template engine on the server shows input from users: invoices, PDFs, emails, names of " +
				"reports, profile fields on a page with a theme, or B2B portals (Thymeleaf, Jinja, Twig, " +
				"Freemarker, Velocity).",
		},
		Prerequisite: "Your input must become part of a template on the server and not only part of the HTML. Test " +
			"it with a calculation: ${7*7}, {{7*7}}, #{7*7} and *{7*7} must become " +
			"49. You need a field that you can fill and that the server puts into a template.",
		AntiSignals: []string{"The application only inserts text and uses no template engine, or only uses templates in " +
			"the browser."},
		ReconChecks: []string{
			"Put the calculation into a field that you control and open the page, PDF or email with it. " +
				"Look for 49.",
			"If you find it, use a harmless test to learn which engine it is before you try anything " +
				"else.",
		},
		Oracle: "The server calculates the expression that you injected, for example 7*7 becomes 49.",
	},
	{
		Class:       "xxe",
		AlsoKnownAs: []string{"xml external entity", "xxe injection"},
		GoodSignals: []string{
			"Endpoints accept and read XML: SOAP and OTA feeds, SAML, uploads of SVG, DOCX or XLSX, an " +
				"XML import, or a JSON endpoint that also accepts application/xml.",
		},
		Prerequisite: "An endpoint must really read the XML that you send, with a parser that still allows DTDs " +
			"and entities. Check first that it reads the body: broken XML gives an XML error, and a 415 " +
			"means that it refuses XML. Only then test entities. You usually see the result as a request " +
			"at your own host.",
		AntiSignals: []string{"The endpoint ignores the body, or it only reads JSON and answers XML with a 415."},
		ReconChecks: []string{
			"Set the Content-Type to application/xml, or use the upload for XML, and send broken XML. An " +
				"XML error means that it is read, and a 415 means that it is not.",
			"Then test a harmless external entity or parameter entity that points to a host of yours.",
		},
		Oracle: "The server loads an external entity. You see a request at your host, the contents of a file " +
			"in the response, or an XML error that proves that entities are used.",
	},
	{
		Class:       "ssrf",
		AlsoKnownAs: []string{"server-side request forgery"},
		GoodSignals: []string{
			"The server loads a URL for the user: webhooks, url= parameters, images or imports from a " +
				"URL, PDF and screenshot tools, link previews, documents or avatars, and jwks_uri or " +
				"metadata for SSO.",
			"The application runs in a cloud (AWS, GCP, Azure), where a request from the server can " +
				"reach the metadata service.",
		},
		Prerequisite: "Your input must make the server send a request that you can notice: it arrives at a host of " +
			"yours, or the time, the response or the error differ. Without a feature that makes the " +
			"server load something there is no SSRF.",
		AntiSignals: []string{"No feature makes the server load a URL."},
		ReconChecks: []string{
			"Look for parameters with a url, callback, webhook, import or render. Put a host of yours " +
				"into one and wait for the request.",
			"If you see nothing, compare the time for internal and external addresses. Only try the " +
				"metadata service of the cloud if you have explicit permission.",
		},
		Oracle: "The server sends a request to a host that you chose, which you see at your host, or it " +
			"answers differently for internal and external addresses.",
	},
	{
		Class:       "open-redirect",
		AlsoKnownAs: []string{"open redirect", "unvalidated redirect", "url redirection"},
		GoodSignals: []string{
			"There are parameters for redirects: returnUrl, next, redirect, url, continue, dest, most of " +
				"all in flows for sign-in, sign-out and SSO.",
		},
		Prerequisite: "The value of a parameter must decide where a redirect goes, also to another host. Make sure " +
			"that the server really answers with a 3xx to your value, or that JavaScript in the page " +
			"follows it. Alone it has a low severity. It is worth more in a chain, for example to steal " +
			"OAuth tokens or for SSRF.",
		AntiSignals: []string{"The application only redirects to addresses from a fixed list, or only to paths on the same " +
			"site."},
		ReconChecks: []string{
			"Set the parameter to another host, and look at the Location header or at where the browser " +
				"goes.",
			"Try ways around a filter (//evil, https:evil, relative paths, tricks with @) only on a " +
				"parameter that already redirects.",
		},
		Oracle: "The application sends the user to a host of the attacker, because the parameter says so.",
	},
	{
		Class:       "cache-poisoning",
		AlsoKnownAs: []string{"web cache poisoning", "web cache deception", "cache deception"},
		GoodSignals: []string{
			"There is a cache or a CDN in front of the application: Cloudflare, Akamai, Fastly, Varnish, " +
				"CloudFront. For this class a CDN is what you want. For IDOR and SQL injection it is the " +
				"other way round.",
			"Responses can be cached: a 200 with Age, X-Cache or CF-Cache-Status: HIT, Cache-Control " +
				"with public or max-age, or pages that look static.",
			"For poisoning: some input changes the response but is not part of the cache key. Examples " +
				"are X-Forwarded-Host, X-Forwarded-Scheme, X-Forwarded-Port, X-Host, own headers, or a query " +
				"parameter that the cache ignores and the application repeats.",
			"For deception: pages that need a sign-in are also served at addresses that look static to " +
				"the cache (.../account.css, .../profile?x=1.js), so the private page of a victim is saved " +
				"for everyone.",
		},
		Prerequisite: "For poisoning, confirm three things: (a) responses are really cached (Age, X-Cache or " +
			"CF-Cache-Status: HIT when you repeat the request), (b) some input changes the response but " +
			"is not part of the cache key, and (c) that input is repeated in the response or has another " +
			"effect. For deception, confirm that the cache saves a response for an address that needs a " +
			"sign-in and that the browser of the victim would open. In both cases there must be a cache " +
			"or a CDN. A plain origin that sends Cache-Control: no-store is no target here. That is the " +
			"opposite of IDOR and SQL injection.",
		AntiSignals: []string{
			"There is no cache or CDN in front, and everything is private or no-store. That is good for " +
				"IDOR and useless here.",
			"All input is part of the cache key, so you cannot change a response that other people get.",
		},
		ReconChecks: []string{
			"Send a request twice. See whether Age grows, or whether X-Cache or CF-Cache-Status changes " +
				"from MISS to HIT.",
			"Add a header that is not part of the cache key (X-Forwarded-Host with a marker) and a query " +
				"parameter that is new each time, so that you do not affect other users. See whether the " +
				"marker is repeated, and whether it stays in later requests without the header.",
			"For deception, open a page that needs a sign-in with an ending that looks static, and check " +
				"whether it is cached.",
			"Run WCVS (the cache section) for a URL that you know is cached.",
		},
		Oracle: "The cache gives other users a value that the attacker chose, or private data of a victim. " +
			"It is proven when a cache HIT returns that content.",
	},
	{
		Class:       "request-smuggling",
		AlsoKnownAs: []string{"http request smuggling", "desync", "http desync"},
		GoodSignals: []string{
			"There are two servers in a row (a CDN or load balancer and the origin) that can read the " +
				"length of a request in different ways, with HTTP/1.1 to the second one.",
		},
		Prerequisite: "There must be more than one server in the chain, and they must disagree about " +
			"Content-Length, Transfer-Encoding or where a request ends. This is risky and can easily " +
			"affect other users. Many programs restrict it, so be careful here. Make sure that the rules " +
			"of the program allow it.",
		AntiSignals: []string{"There is only one server, or HTTP/2 is used all the way with strict rules for the length, " +
			"or the program forbids it."},
		ReconChecks: []string{
			"Find out which server is in front and which one is behind. Use tests for CL.TE and TE.CL " +
				"that only measure the time, send few of them, and never send them like a load test.",
		},
		Oracle: "A desync: your request changes the next request or response on the same connection. Watch " +
			"for it carefully and without affecting many users.",
	},
	{
		Class:       "host-header-injection",
		AlsoKnownAs: []string{"host header injection", "password reset poisoning", "host header attack"},
		GoodSignals: []string{
			"Emails for a password reset or with other links use the Host of the request to build the " +
				"address: reset links, verification links, invitations.",
			"The application repeats the Host in the body, in a redirect or in a cached response.",
		},
		Prerequisite: "The application must trust the Host header (or X-Forwarded-Host) for something that " +
			"matters: the link in a reset email, the target of a redirect or a cached response. Make " +
			"sure that the header changes the output before you spend time on it. The highest impact is " +
			"a poisoned reset link, and for that you need a password reset that you can start for the " +
			"address of a victim.",
		AntiSignals: []string{"The application only accepts a Host from a fixed list, or it builds full addresses from its " +
			"settings and not from the Host of the request."},
		ReconChecks: []string{
			"Send a wrong Host or X-Forwarded-Host. Look for it in the body, in the Location of a " +
				"redirect or in the link of the reset email.",
			"Check whether the CDN or the application refuses an unknown Host.",
		},
		Oracle: "The wrong Host appears in a place that matters: a reset link to a host of the attacker, a " +
			"redirect, or a value that is repeated or cached.",
	},
	{
		Class:       "csrf",
		AlsoKnownAs: []string{"cross-site request forgery", "csrf", "xsrf"},
		GoodSignals: []string{
			"Actions that change something (email address, password, a transfer, settings, a role) use a " +
				"cookie for the session and have no token against CSRF.",
			"Forms or endpoints accept simple content types (form-urlencoded), so a form on another site " +
				"can send them.",
		},
		Prerequisite: "The browser must send the session by itself, which it does with cookies. The action must " +
			"change something, without a token that changes and cannot be guessed, without protection by " +
			"SameSite and without a check of the origin. An API that takes a Bearer token in a header is " +
			"generally safe from CSRF, because the browser does not send the token by itself. Make sure " +
			"that the action works from another origin without a token.",
		AntiSignals: []string{
			"The session is in an Authorization: Bearer header and not in a cookie, so another site " +
				"cannot make the browser send it.",
			"The cookies are SameSite=Lax or Strict, the server checks a token against CSRF, or it " +
				"checks Origin or Referer strictly.",
			"The important action needs a JSON content type, which the browser does not send from " +
				"another site without CORS.",
		},
		ReconChecks: []string{
			"Find out how the session is sent (cookie or header) and whether the cookies are SameSite.",
			"Send a request that changes something again, without the CSRF token or with a wrong one, " +
				"and from another Origin. See whether it still works.",
		},
		Oracle: "An action that changes something works with nothing but the cookie of the victim, from a " +
			"site of the attacker and without a valid token.",
	},
	{
		Class:       "cors-misconfiguration",
		AlsoKnownAs: []string{"cors misconfiguration", "cors", "cross-origin resource sharing"},
		GoodSignals: []string{
			"An API returns private data and copies the Origin of the request into " +
				"Access-Control-Allow-Origin, most of all together with Access-Control-Allow-Credentials: " +
				"true.",
		},
		Prerequisite: "An endpoint must return data that is worth stealing. It must also put the origin of the " +
			"attacker into Access-Control-Allow-Origin, or trust null or every subdomain, and it must " +
			"allow credentials. Without both, the mistake can usually not be used.",
		AntiSignals: []string{"The allowed origins are a fixed list, Access-Control-Allow-Credentials is not true, or the " +
			"data is public anyway."},
		ReconChecks: []string{
			"Send Origin: https://evil.example. Check whether Access-Control-Allow-Origin repeats it and " +
				"whether Access-Control-Allow-Credentials is true.",
			"Also try Origin: null and another subdomain, to see what is trusted.",
		},
		Oracle: "A page on a site of the attacker can read a response that needs a sign-in, because " +
			"Access-Control-Allow-Origin has the origin of the attacker and " +
			"Access-Control-Allow-Credentials is true.",
	},
	{
		Class:       "jwt-session",
		AlsoKnownAs: []string{"jwt attacks", "jwt", "session fixation", "session management", "token flaws"},
		GoodSignals: []string{
			"The application uses JWTs for the session, and you can see them in the requests. You can " +
				"read the header and the payload and test the signature.",
			"The application uses session cookies. Check whether the cookie is set before the sign-in " +
				"and stays the same after it (session fixation), whether its value can be guessed, and " +
				"whether HttpOnly or Secure is missing.",
		},
		Prerequisite: "You must be able to get a token or session that you can read and change. One account is " +
			"usually enough. The bug is in how the application checks the token: it accepts alg:none, " +
			"uses a weak HMAC secret, confuses the keys (RS256 to HS256), does not check kid or jku, or " +
			"keeps the same session after the sign-in. Make sure that you can read the token and send it " +
			"again.",
		AntiSignals: []string{"The session is a random id without a structure, and only the server knows what it means, so " +
			"there is nothing to forge. Or the application uses a good library that only accepts one " +
			"algorithm."},
		ReconChecks: []string{
			"Decode the JWT. Test alg:none, a missing signature and, for HMAC, a weak secret. Try to " +
				"confuse RS256 with HS256 by using the public key.",
			"For sessions: does the id change after the sign-in? Is it random? Are HttpOnly, Secure and " +
				"SameSite set?",
		},
		Oracle: "The application accepts a token that you forged or changed, or a session that you set for " +
			"the victim, as a valid user.",
	},
	{
		Class:       "auth-oauth",
		AlsoKnownAs: []string{"authentication", "oauth", "oidc", "saml", "sso", "account takeover", "password reset", "mfa bypass", "account pre-hijacking"},
		GoodSignals: []string{
			"You can use the sign-in flows yourself: OAuth or OIDC, SAML, sign-in without a password or " +
				"with a code, password reset, setting up MFA, changing the email address, sign-in with a " +
				"social account.",
			"You can see callback URLs, state and nonce, redirect_uri and tokens in the flow.",
		},
		Prerequisite: "You must be able to reach and use the sign-in flow, which usually starts without an " +
			"account. The identity provider (Auth0, Okta or Ping) is often out of scope, because another " +
			"company runs it. Make sure that you can test what the application itself does with the " +
			"callback, the reset and the links.",
		AntiSignals: []string{
			"An identity provider that is out of scope does everything, and the application itself has " +
				"nothing to test.",
			"You cannot reach a flow for a reset, a change or a setup yourself.",
		},
		ReconChecks: []string{
			"Go through sign-in, reset and registration. Write down how state, nonce, redirect_uri and " +
				"tokens are used, and whether secrets are in the URL or in the body.",
			"Check how redirect_uri is checked, whether state belongs to the session and works only " +
				"once, and how strong the reset token is and for whom it works. Also check whether you can " +
				"create an account for an email address before its owner registers.",
		},
		Oracle: "A mistake in the flow gives you the session or the account of another user: a code or token " +
			"that is shown or works twice, a poisoned reset link, a way around the check of " +
			"redirect_uri, a skipped MFA, or an account that you created before its owner did.",
	},
	{
		Class:       "mass-assignment",
		AlsoKnownAs: []string{"mass assignment", "autobinding", "over-posting", "parameter binding"},
		GoodSignals: []string{
			"Endpoints that create or change something copy the JSON or form directly into an object " +
				"(Rails, Spring, Django, Express with Mongoose, Laravel).",
			"Objects have fields that a user should not set: role, isAdmin, verified, balance, ownerId, " +
				"tenantId, price, approved.",
		},
		Prerequisite: "An endpoint must accept an object and save fields that you should not be able to set. You " +
			"need something that you can change, which usually takes an account, and the names of these " +
			"fields from a GET of the same object, the JavaScript or the documentation. Make sure that " +
			"the extra field is really saved.",
		AntiSignals: []string{"The server only accepts fields from a fixed list and ignores the rest, and only its own " +
			"code sets the important fields."},
		ReconChecks: []string{
			"GET an object to see all its fields. Send it back with PUT or POST and one more field " +
				"(role:admin, isVerified:true), then read it again to see whether the field stayed.",
			"Compare the object before and after. That shows that the field was saved and not only " +
				"repeated in the response.",
		},
		Oracle: "A field that you added is saved in the object and changes your rights or its state, for " +
			"example your role becomes admin or your balance changes.",
	},
	{
		Class:       "business-logic",
		AlsoKnownAs: []string{"business logic", "logic flaw", "workflow bypass", "abuse of functionality"},
		GoodSignals: []string{
			"There are flows with several steps and with money, limits or a state: checkout, coupons, " +
				"refunds, transfers, subscriptions, points or credits, invitations, approvals.",
			"You can change the order, the number of times, the sign or the amount: negative amounts, " +
				"the same coupon again, a skipped step, or an action that should work only once.",
		},
		Prerequisite: "You must be able to go through the whole flow, and there must be a rule that protects " +
			"something of value (money, a limit, access) and that the application may not enforce. No " +
			"tool finds this class. You need a flow that you can reach, and you have to understand the " +
			"rule. It usually takes an account.",
		AntiSignals: []string{"There is no flow with a state or a value. An application that only shows data has little " +
			"logic to misuse."},
		ReconChecks: []string{
			"List every flow with a value and write down its rule. Then test the limits: negative, zero " +
				"and huge amounts, the same token or coupon twice, skipped steps, requests at the same time, " +
				"and tricks with currency or sign.",
		},
		Oracle: "The application gives you a value or a state against its own rules: for free, twice, for " +
			"less or for someone else. There is no technical error, because the logic allowed it.",
	},
	{
		Class:       "race-condition",
		AlsoKnownAs: []string{"race condition", "toctou", "time-of-check-time-of-use", "concurrency bug"},
		GoodSignals: []string{
			"An action with a value works only once or has a limit: a coupon or gift card, a withdrawal " +
				"or transfer, an invitation, a seat, a vote or a like, or a form that can be sent once.",
			"The application first checks and then acts, in two separate steps: check the balance and " +
				"then debit it, or check whether a code was used and then mark it.",
		},
		Prerequisite: "The limit of the action must matter, and you must be able to send several requests at the " +
			"same time (parallel requests or a single-packet attack), before the application saves the " +
			"first one. It usually takes an account. A short burst must not harm the target. Follow the " +
			"rules of the program about load, and send as few requests as possible.",
		AntiSignals: []string{"The action has no limit or no value, the application locks it correctly, or every burst is " +
			"out of scope."},
		ReconChecks: []string{
			"Find an action with a value that works once or has a limit. Send a few requests at the same " +
				"time and check whether the limit was broken, for example a coupon that counts twice or a " +
				"balance below zero.",
		},
		Oracle: "An action works more often than allowed, because several requests passed the check before " +
			"the first one was saved.",
	},
	{
		Class:       "file-upload",
		AlsoKnownAs: []string{"malicious file upload", "unrestricted file upload", "file upload"},
		GoodSignals: []string{
			"There are uploads: avatars, documents, attachments, images, files that the company asked " +
				"for, or uploads directly to object storage with a signed URL.",
			"The application shows the uploaded files again (SVG or HTML in the page) or processes them " +
				"(resizing images, virus scan, reading the contents).",
		},
		Prerequisite: "You must reach an upload, which often takes an account. You must also know how the file is " +
			"checked, saved, served and processed: the content type and extension, the address, whether " +
			"it opens in the page or as a download, and what the server reads from it. The impact " +
			"depends on how the file is handled, so find that out.",
		AntiSignals: []string{"There is no upload, or the files are converted and come from an origin without cookies and " +
			"only as a download."},
		ReconChecks: []string{
			"Find the endpoint for the upload. Look at what it checks (the first bytes, the content type " +
				"or the extension), and at the address and the Content-Disposition of the uploaded file.",
			"For uploads with a signed URL, check whether the policy fixes the Content-Type and the " +
				"start of the key.",
		},
		Oracle: "A file passes the checks and is then served or processed in a dangerous way: stored XSS " +
			"with an SVG or HTML file that opens in the page, path traversal in the key, or a document " +
			"that harms the server when it reads it.",
	},
	{
		Class:       "sensitive-data-exposure",
		AlsoKnownAs: []string{"sensitive data exposure", "information disclosure", "secrets leak", "exposed git", "exposed files", "info disclosure"},
		GoodSignals: []string{
			"There are signs of a careless setup: a real server and not only a CDN, systems for dev, qa, " +
				"uat or staging, detailed errors, directory listings.",
			"These files are often left open: /.git, /.env, backups (.bak, .zip, .sql), /config, source " +
				"maps (.js.map), /actuator, /debug, swagger or openapi, and files of the build or CI.",
		},
		Prerequisite: "The host must serve its own files, so that an open path returns something. A CDN that " +
			"answers everything with a 404 is no target. You usually need no account, only a real server " +
			"and good word lists. It is easy to test, so it is a good start on every simple server.",
		AntiSignals: []string{"There is only a CDN for static files that answers 404 or refuses everything it does not " +
			"know, or a WAF blocks files that start with a dot."},
		ReconChecks: []string{
			"Request /.git/HEAD, /.env, common backups, /actuator/env, swagger and the .js.map of every " +
				"JavaScript file. The section for sensitive leaks (snallygaster and git-dumper) does this " +
				"for you.",
			"Read the JavaScript files and the responses for keys, tokens and names of internal hosts.",
		},
		Oracle: "The server returns a secret or something that is not public: passwords or keys, source code " +
			"from .git or source maps, a copy of a database, a backup or an internal configuration.",
	},
	{
		Class:       "subdomain-takeover",
		AlsoKnownAs: []string{"subdomain takeover", "dangling dns", "dangling cname"},
		GoodSignals: []string{
			"The program has a wildcard or many subdomains, most of all ones that point to other " +
				"services with a CNAME (github.io, herokuapp, s3, azurewebsites, fastly, zendesk and others).",
			"There are old projects and small marketing sites. DNS records without an owner are left " +
				"over where nobody is responsible any more.",
		},
		Prerequisite: "The DNS record of a subdomain, usually a CNAME, must point to something at another service " +
			"that no longer exists and that you can register yourself. You need a good list of " +
			"subdomains and must recognize the error page of the service. Make sure that the service " +
			"really lets you register the name before you report it. A 404 alone is no takeover.",
		AntiSignals: []string{"The target is a single host without subdomains, or all records point to servers that the " +
			"company still uses."},
		ReconChecks: []string{
			"List the subdomains, look up their CNAMEs and compare them with the known signs of a " +
				"takeover. The Wildcard workflow and find_subdomain_takeover do this.",
			"Check that the service lets you register the name before you say that a takeover is " +
				"possible.",
		},
		Oracle: "You can register the missing resource at the other service and show your own content on the " +
			"subdomain of the company.",
	},
	{
		Class:       "graphql",
		AlsoKnownAs: []string{"graphql abuse", "graphql injection", "graphql"},
		GoodSignals: []string{
			"There is a GraphQL endpoint (/graphql), most of all with introspection, with several " +
				"queries in one request, or with fields that may skip the check of your rights.",
		},
		Prerequisite: "You must reach a GraphQL endpoint and learn its schema, from introspection or from the " +
			"queries of a known client. For IDOR in a field you still need an account that you can get, " +
			"or a field that works without one. For injection you still need a field whose value becomes " +
			"part of a query or command. Learn the schema first.",
		AntiSignals: []string{"Introspection is off, you have not seen any queries, and you cannot get an account. Then " +
			"you cannot see anything."},
		ReconChecks: []string{
			"Try introspection. If it is off, collect the queries from the JavaScript of the frontend " +
				"and from the captured traffic.",
			"Test the rights of every field, for example one that returns data of another customer, and " +
				"the limits for aliases and several queries in one request.",
		},
		Oracle: "A field or query returns data or does something that you are not allowed to, or an injected " +
			"value becomes part of a query or command in the backend.",
	},
	{
		Class:       "prototype-pollution",
		AlsoKnownAs: []string{"prototype pollution", "server-side prototype pollution", "client-side prototype pollution"},
		GoodSignals: []string{
			"The backend runs on Node, or the page uses a lot of JavaScript, and it merges JSON from the " +
				"user into its own objects (settings, parsers for the query string, copied objects).",
			"The application accepts and merges keys like __proto__ and constructor.prototype.",
		},
		Prerequisite: "The application must merge keys that an attacker controls into an object without removing " +
			"__proto__ or constructor. On the server this can lead to code execution, a crash or a " +
			"change of the logic, and in the browser to DOM XSS. Make sure that the property also " +
			"appears on other objects. It only works with JavaScript.",
		AntiSignals: []string{"The backend is not JavaScript, the input goes into fixed types that ignore these keys, or " +
			"data of the user is kept in a Map or in Object.create(null)."},
		ReconChecks: []string{
			"Send {\"__proto__\":{\"polluted\":\"x\"}}, and the same with constructor.prototype, to " +
				"endpoints that take JSON or merge it. Check whether an unrelated object now has .polluted.",
			"In the browser, look for code that uses such a property in a dangerous place.",
		},
		Oracle: "A property that you set with __proto__ or constructor appears on objects that never had it. " +
			"That proves the pollution. Ideally it also reaches code where it does harm.",
	},
	{
		Class:       "insecure-deserialization",
		AlsoKnownAs: []string{"insecure deserialization", "object injection", "deserialization"},
		GoodSignals: []string{
			"Requests carry serialized objects in cookies or parameters: Java (rO0 or ac ed), .NET " +
				"ViewState or BinaryFormatter, Python pickle, Ruby Marshal, PHP serialize().",
			"The framework is known for gadget chains, or a parameter or cookie is clearly a serialized " +
				"object.",
		},
		Prerequisite: "An endpoint must deserialize data that an attacker controls, with a format or library that " +
			"is vulnerable. For a real impact there must also be a gadget chain. Make sure that the " +
			"server really deserializes the value. The impact is high, but it only works with the right " +
			"technology and is often protected.",
		AntiSignals: []string{"The application only uses JSON with safe parsers that do not create types from the input, " +
			"and there are no serialized objects in the traffic."},
		ReconChecks: []string{
			"Recognize the format by its first bytes in cookies, parameters and bodies. Test the library " +
				"with something harmless first, then a known gadget if the technology fits.",
		},
		Oracle: "A serialized object that you made does something that you control when the server reads it: " +
			"a request to your host, an error that proves that the gadget ran, or code execution.",
	},
	{
		Class:       "websocket-hijacking",
		AlsoKnownAs: []string{"cross-site websocket hijacking", "cswsh", "websocket"},
		GoodSignals: []string{
			"There is a WebSocket (ws://, wss://) with private data, and its only protection is the " +
				"session cookie, without another token.",
		},
		Prerequisite: "The WebSocket must open with nothing but the cookie that the browser sends by itself, " +
			"without a check of the Origin and without a token for each connection. Then a page of the " +
			"attacker can open it as the victim. Make sure that the Origin is not checked.",
		AntiSignals: []string{"The server checks the Origin when the WebSocket opens, the application sends a Bearer token " +
			"in a message (the browser does not do that by itself), or SameSite cookies stop requests " +
			"from other sites."},
		ReconChecks: []string{
			"Look at the request that opens the WebSocket: is the Origin checked, and how does the " +
				"server know the user? Then try to open it from another Origin with the cookies of the " +
				"victim.",
		},
		Oracle: "A page on another origin opens the WebSocket as the victim and can read and send messages.",
	},
	{
		Class:       "other-injection",
		AlsoKnownAs: []string{"ldap injection", "xpath injection", "xquery injection", "crlf injection", "log injection", "header injection", "response splitting"},
		GoodSignals: []string{
			"LDAP: a sign-in or a search in a directory uses LDAP, and the input becomes part of the " +
				"filter.",
			"XPath and XQuery: a search works on data in XML.",
			"CRLF and response splitting: the input appears in a header of the response, in the Location " +
				"of a redirect or in a log, and a new line is not removed.",
		},
		Prerequisite: "Your input must reach an LDAP filter, an XPath query, a header of the response or a line in " +
			"a log, and the special characters must stay as they are (LDAP *()|& ; XPath '[]/ ; CRLF " +
			"%0d%0a). Make sure that the input gets there before you test. These classes are rare. " +
			"Choose them only if the target clearly fits.",
		AntiSignals: []string{"The backend uses neither LDAP nor XML, headers and logs have no input from users, or the " +
			"framework removes line breaks."},
		ReconChecks: []string{
			"LDAP: send * and )(| in a field for the sign-in or the search. See whether you get in " +
				"without the right password, or whether the results change.",
			"XPath: send ' and ]/../ and look for errors of the query or other content.",
			"CRLF: send %0d%0a in a value that appears in a header or a redirect, and look for a new " +
				"header.",
		},
		Oracle: "The special characters change what the application does: another LDAP filter, another XPath " +
			"query, or a line break that adds a header or splits the response.",
	},
}
