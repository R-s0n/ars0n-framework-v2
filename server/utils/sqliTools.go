package utils

import "strings"

// The SQL and NoSQL injection scanners.
//
// Everything below was read off the tools themselves and then MEASURED against a deliberately
// injectable target that wires all five insertion points to the same unsanitised query, so a tool
// that found one and not another was telling us about itself rather than about the app:
//
//   - sqlmap 1.10.8.45#dev, 271 options in 16 groups, taken from its own lib/parse/cmdline.py rather
//     than from -hh, whose output truncates long option names to "--hea..". The image now pins
//     1.10.10#stable (65b6e7b); every option this file emits still exists there.
//   - ghauri 1.4.3, 57 options in 8 groups, from its --help.
//   - SQLiDetector 1.0.0, 7 options, from the argparse block in core/cli.py.
//
// THE RULE THAT IS NOT GUESSABLE, and which is the same for sqlmap and ghauri: a cookie or a header
// is only tested when its value carries the * marker, or (for cookies) when --level is raised to 2.
// At the default level 1, passing --cookie "sid=1" tests NOTHING and the tool exits 0. A custom
// header is worse: it is not tested even at --level 3, because level 3 covers User-Agent, Referer
// and Host, which are the headers sqlmap knows the names of. So the composer marks the target and
// never relies on the level.

// ---------------------------------------------------------------------------------------------
// sqlmap
// ---------------------------------------------------------------------------------------------

var sqlmapGroups = []string{"Detection", "Techniques", "Injection", "Request", "Optimization",
	"Enumeration", "General"}

var sqlmapOwned = map[string]string{
	"-u":                 "Taken from the attack vector.",
	"--url":              "Taken from the attack vector.",
	"--data":             "Taken from the attack vector.",
	"-r":                 "Taken from the attack vector.",
	"-m":                 "Each run tests one attack vector.",
	"-g":                 "The workflow finds the targets.",
	"-c":                 "The settings in this window replace a configuration file.",
	"--batch":            "Always on, because a scan cannot answer questions.",
	"--disable-coloring": "Always on, so the stored output stays readable.",
	// The same defect commix has and ghauri has, fixed in both and not here. sqlmap keeps a session
	// per target under --output-dir/<host>/session.sqlite and RESTORES the stored verdict rather than
	// retesting. Measured: /tmp/sqlmap-out inside the container held four host directories, some days
	// old; six of one run's seven findings were resumed from a scan twenty hours earlier, and the
	// oracle canary "passed" in 871ms without sending a test request.
	"--flush-session": "Always on, so each scan sends real requests instead of repeating an earlier answer.",
	"--report-json":   "Each vector gets its own report file.",
	"--output-dir":    "The framework reads the report from here.",
	"--sql-shell":     "Needs a terminal. Use SQL query instead.",
	"--os-shell":      "Opens a shell on the target and needs a terminal.",
	"--os-pwn":        "Opens a shell on the target and needs a terminal.",
	"--wizard":        "Needs a terminal.",
	"--forms":         "The attack vector says what is tested.",
	"--crawl":         "The workflow already finds the pages to test.",
}

var sqlmapOptions = map[string]VectorOptionMeta{
	// Detection
	"level":     {Kind: "int", Group: "Detection", Label: "Level", Flag: "--level", Placeholder: "1. Raising it widens which inputs are tested, but the framework marks its target explicitly so this is not needed for cookies or headers", Help: "1 to 5. A higher level tries more payloads and takes much longer. Cookies and headers are tested at every level."},
	"risk":      {Kind: "int", Group: "Detection", Label: "Risk", Flag: "--risk", Placeholder: "1", Help: "1 to 3. Risk 3 adds OR payloads, which can change every row if the input is used in an UPDATE."},
	"str":       {Kind: "string", Group: "Detection", Label: "Text on the page when the answer is true", Flag: "--string", Placeholder: "matched when the query evaluates to true", Help: "Use it when the scan cannot tell a true answer from a false one by itself."},
	"notString": {Kind: "string", Group: "Detection", Label: "Text on the page when the answer is false", Flag: "--not-string", Help: "Use it when the scan cannot tell a true answer from a false one by itself."},
	"regexp":    {Kind: "string", Group: "Detection", Label: "Pattern on the page when the answer is true", Flag: "--regexp", Help: "Use it when the scan cannot tell a true answer from a false one by itself."},
	"code":      {Kind: "int", Group: "Detection", Label: "Status code when the answer is true", Flag: "--code", Help: "Use it when the scan cannot tell a true answer from a false one by itself."},
	"textOnly":  {Kind: "bool", Group: "Detection", Label: "Compare only the text of the page", Flag: "--text-only", Help: "Use it when the scan cannot tell a true answer from a false one by itself."},
	"titles":    {Kind: "bool", Group: "Detection", Label: "Compare only the page title", Flag: "--titles", Help: "Use it when the scan cannot tell a true answer from a false one by itself."},
	"smart":     {Kind: "bool", Group: "Detection", Label: "Only test on heuristic positives", Flag: "--smart", Help: "Tests an input only if a quick check looks promising. Much faster, but can miss injections."},
	"lengths":   {Kind: "bool", Group: "Detection", Label: "Compare only the length of the response", Flag: "--lengths", Help: "Use it when the scan cannot tell a true answer from a false one by itself."},

	// Techniques
	"technique":    {Kind: "string", Group: "Techniques", Label: "Techniques", Flag: "--technique", Placeholder: "BEUSTQ", Help: "B is boolean, E error, U union, S stacked queries, T time and Q inline queries. Leave letters out for a shorter scan."},
	"timeSec":      {Kind: "int", Group: "Techniques", Label: "Delay in time-based tests", Flag: "--time-sec", Placeholder: "5 seconds", Help: "Raise it for a slow target."},
	"unionCols":    {Kind: "string", Group: "Techniques", Label: "Number of columns for UNION", Flag: "--union-cols", Placeholder: "1-10"},
	"unionChar":    {Kind: "string", Group: "Techniques", Label: "Filler value for UNION", Flag: "--union-char", Placeholder: "NULL"},
	"unionFrom":    {Kind: "string", Group: "Techniques", Label: "Table for UNION", Flag: "--union-from"},
	"unionValues":  {Kind: "string", Group: "Techniques", Label: "Column values for UNION", Flag: "--union-values"},
	"dnsDomain":    {Kind: "string", Group: "Techniques", Label: "Domain for data over DNS", Flag: "--dns-domain", Placeholder: "a domain you control, for exfiltration over DNS", Help: "A domain whose DNS you control. Data is then read through DNS requests."},
	"secondUrl":    {Kind: "string", Group: "Techniques", Label: "Page that shows the result", Flag: "--second-url", Placeholder: "where the result of the injection shows up", Help: "Use it if the injected value has its effect on another page."},
	"disableStats": {Kind: "bool", Group: "Techniques", Label: "Do not use statistics to judge the timing", Flag: "--disable-stats"},
	"timeless":     {Kind: "bool", Group: "Techniques", Label: "Compare the order of answers instead of time", Flag: "--timeless", Help: "Needs HTTP/2. Faster than time-based tests."},
	"multiBit":     {Kind: "bool", Group: "Techniques", Label: "Read several bits with each request", Flag: "--multi-bit", Help: "Fewer requests when data is read."},

	// Injection
	"dbms":           {Kind: "string", Group: "Injection", Label: "Database type", Flag: "--dbms", Placeholder: "found automatically", Help: "Set it if you know the database, such as MySQL. The scan is then much shorter."},
	"os":             {Kind: "string", Group: "Injection", Label: "Operating system of the database", Flag: "--os", Placeholder: "found automatically"},
	"prefix":         {Kind: "string", Group: "Injection", Label: "Payload prefix", Flag: "--prefix", Help: "Text before each payload. Use it if you know how the query is built."},
	"suffix":         {Kind: "string", Group: "Injection", Label: "Payload suffix", Flag: "--suffix", Help: "Text after each payload. Use it if you know how the query is built."},
	"tamper":         {Kind: "string", Group: "Injection", Label: "Tamper scripts", Flag: "--tamper", Placeholder: "space2comment,between", Help: "Scripts that change payloads to get past a filter."},
	"skip":           {Kind: "string", Group: "Injection", Label: "Skip parameters", Flag: "--skip", Help: "Names with commas between them."},
	"skipStatic":     {Kind: "bool", Group: "Injection", Label: "Skip parameters that change nothing", Flag: "--skip-static"},
	"paramExclude":   {Kind: "string", Group: "Injection", Label: "Skip parameters that match", Flag: "--param-exclude", Placeholder: "regex"},
	"paramFilter":    {Kind: "string", Group: "Injection", Label: "Test only these places", Flag: "--param-filter", Help: "For example POST or COOKIE."},
	"invalidBignum":  {Kind: "bool", Group: "Injection", Label: "Use large numbers for invalid values", Flag: "--invalid-bignum"},
	"invalidLogical": {Kind: "bool", Group: "Injection", Label: "Use logical conditions for invalid values", Flag: "--invalid-logical"},
	"invalidString":  {Kind: "bool", Group: "Injection", Label: "Use random text for invalid values", Flag: "--invalid-string"},
	"noCast":         {Kind: "bool", Group: "Injection", Label: "Do not cast values", Flag: "--no-cast", Help: "Try it if data comes back empty."},
	"noEscape":       {Kind: "bool", Group: "Injection", Label: "Do not escape text in payloads", Flag: "--no-escape"},
	"proof":          {Kind: "bool", Group: "Injection", Label: "Show proof for each finding", Flag: "--proof"},

	// Request
	"cookie":          {Kind: "string", Group: "Request", Label: "Cookies", Flag: "--cookie", Placeholder: "name=value; name2=value2", Help: "Sent with every request."},
	"header":          {Kind: "string", Group: "Request", Label: "Headers", Flag: "-H", Repeatable: true, Placeholder: "Name: value", Help: "Sent with every request."},
	"userAgent":       {Kind: "string", Group: "Request", Label: "User agent", Flag: "--user-agent"},
	"randomAgent":     {Kind: "bool", Group: "Request", Label: "Random user agent", Flag: "--random-agent", Help: "Uses the name of a random browser."},
	"mobile":          {Kind: "bool", Group: "Request", Label: "Act as a smartphone", Flag: "--mobile"},
	"host":            {Kind: "string", Group: "Request", Label: "Host header", Flag: "--host"},
	"referer":         {Kind: "string", Group: "Request", Label: "Referer", Flag: "--referer"},
	"authType":        {Kind: "enum", Group: "Request", Label: "HTTP login type", Flag: "--auth-type", Choices: []string{"Basic", "Digest", "Bearer", "NTLM"}},
	"authCred":        {Kind: "string", Group: "Request", Label: "HTTP login", Flag: "--auth-cred", Placeholder: "name:password"},
	"proxy":           {Kind: "string", Group: "Request", Label: "Proxy", Flag: "--proxy", Placeholder: "http://127.0.0.1:8080", Help: "Use an address the sqlmap container can reach."},
	"proxyCred":       {Kind: "string", Group: "Request", Label: "Proxy login", Flag: "--proxy-cred", Placeholder: "name:password"},
	"delay":           {Kind: "float", Group: "Request", Label: "Pause between requests", Flag: "--delay", Placeholder: "0 seconds"},
	"timeout":         {Kind: "int", Group: "Request", Label: "Request timeout", Flag: "--timeout", Placeholder: "30 seconds"},
	"retries":         {Kind: "int", Group: "Request", Label: "Retries", Flag: "--retries", Placeholder: "3", Help: "How often a request is repeated after a connection problem."},
	"ignoreCode":      {Kind: "string", Group: "Request", Label: "Ignore these status codes", Flag: "--ignore-code", Placeholder: "401"},
	"abortCode":       {Kind: "string", Group: "Request", Label: "Stop at these status codes", Flag: "--abort-code", Placeholder: "401,403"},
	"ignoreRedirects": {Kind: "bool", Group: "Request", Label: "Do not follow redirects", Flag: "--ignore-redirects", Placeholder: "always on", Help: "A redirect can lead out of scope."},
	"ignoreProxy":     {Kind: "bool", Group: "Request", Label: "Do not use the system proxy", Flag: "--ignore-proxy"},
	"forceSSL":        {Kind: "bool", Group: "Request", Label: "Always use HTTPS", Flag: "--force-ssl"},
	"http2":           {Kind: "bool", Group: "Request", Label: "Use HTTP/2", Flag: "--http2"},
	"chunked":         {Kind: "bool", Group: "Request", Label: "Send the body in chunks", Flag: "--chunked", Placeholder: "off", Help: "Gets past some web application firewalls."},
	"hpp":             {Kind: "bool", Group: "Request", Label: "Parameter pollution", Flag: "--hpp", Help: "Splits the payload over several parameters with the same name, which gets past some filters."},
	"skipUrlEncode":   {Kind: "bool", Group: "Request", Label: "Do not URL encode payloads", Flag: "--skip-urlencode"},
	"csrfToken":       {Kind: "string", Group: "Request", Label: "Name of the CSRF token parameter", Flag: "--csrf-token", Help: "The scan fetches a new token for each request."},
	"csrfUrl":         {Kind: "string", Group: "Request", Label: "Page with the CSRF token", Flag: "--csrf-url"},
	"csrfMethod":      {Kind: "string", Group: "Request", Label: "Method for the CSRF token page", Flag: "--csrf-method"},
	"safeUrl":         {Kind: "string", Group: "Request", Label: "Page to visit between tests", Flag: "--safe-url", Placeholder: "visited periodically to keep a session alive", Help: "Keeps a session alive that ends after too many errors."},
	"safeFreq":        {Kind: "int", Group: "Request", Label: "Tests between two visits", Flag: "--safe-freq"},
	"randomize":       {Kind: "string", Group: "Request", Label: "Give these parameters random values", Flag: "--randomize", Help: "Use it for values that must be new in each request."},
	"paramDel":        {Kind: "string", Group: "Request", Label: "Character between parameters", Flag: "--param-del", Placeholder: "&"},
	"cookieDel":       {Kind: "string", Group: "Request", Label: "Character between cookies", Flag: "--cookie-del", Placeholder: ";"},
	"dropSetCookie":   {Kind: "bool", Group: "Request", Label: "Ignore new cookies from the target", Flag: "--drop-set-cookie"},

	// Optimization
	"threads":        {Kind: "int", Group: "Optimization", Label: "Requests at the same time", Flag: "--threads", Placeholder: "1", Help: "1 to 10. More is faster, but makes time-based tests less reliable."},
	"optimize":       {Kind: "bool", Group: "Optimization", Label: "Turn on all speed options", Flag: "-o"},
	"noKeepAlive":    {Kind: "bool", Group: "Optimization", Label: "Open a new connection for each request", Flag: "--no-keep-alive"},
	"nullConnection": {Kind: "bool", Group: "Optimization", Label: "Read only the size of responses", Flag: "--null-connection", Help: "Saves bandwidth. Not every server supports it."},

	// Enumeration. Read-only actions only: these are how impact is PROVEN in a report. Anything that
	// writes to the target or executes code on it is deliberately absent, see the note in the runner.
	"banner":        {Kind: "bool", Group: "Enumeration", Label: "Read the database version", Flag: "--banner"},
	"currentUser":   {Kind: "bool", Group: "Enumeration", Label: "Read the current database user", Flag: "--current-user"},
	"currentDb":     {Kind: "bool", Group: "Enumeration", Label: "Read the current database name", Flag: "--current-db"},
	"hostname":      {Kind: "bool", Group: "Enumeration", Label: "Read the server name", Flag: "--hostname"},
	"isDba":         {Kind: "bool", Group: "Enumeration", Label: "Check for database administrator rights", Flag: "--is-dba"},
	"getUsers":      {Kind: "bool", Group: "Enumeration", Label: "List database users", Flag: "--users"},
	"getPrivileges": {Kind: "bool", Group: "Enumeration", Label: "List user rights", Flag: "--privileges"},
	"getDbs":        {Kind: "bool", Group: "Enumeration", Label: "List databases", Flag: "--dbs"},
	"getTables":     {Kind: "bool", Group: "Enumeration", Label: "List tables", Flag: "--tables"},
	"getColumns":    {Kind: "bool", Group: "Enumeration", Label: "List columns", Flag: "--columns"},
	"getSchema":     {Kind: "bool", Group: "Enumeration", Label: "List all databases, tables and columns", Flag: "--schema", Help: "Can take very long."},
	"getCount":      {Kind: "bool", Group: "Enumeration", Label: "Count the rows of tables", Flag: "--count"},
	"getComments":   {Kind: "bool", Group: "Enumeration", Label: "Read database comments", Flag: "--comments"},
	"dumpTable":     {Kind: "bool", Group: "Enumeration", Label: "Read table rows", Flag: "--dump", Placeholder: "off", Help: "Copies real data, possibly personal data. Set the database, table, columns and rows first, and read only what proves the finding."},
	"db":            {Kind: "string", Group: "Enumeration", Label: "Database to read", Flag: "-D"},
	"tbl":           {Kind: "string", Group: "Enumeration", Label: "Table to read", Flag: "-T"},
	"col":           {Kind: "string", Group: "Enumeration", Label: "Columns to read", Flag: "-C"},
	"dumpWhere":     {Kind: "string", Group: "Enumeration", Label: "Condition for the rows", Flag: "--where", Placeholder: "id=1"},
	"limitStart":    {Kind: "int", Group: "Enumeration", Label: "First row to read", Flag: "--start"},
	"limitStop":     {Kind: "int", Group: "Enumeration", Label: "Last row to read", Flag: "--stop", Placeholder: "all rows", Help: "A few rows are enough to prove access."},
	"excludeSysDbs": {Kind: "bool", Group: "Enumeration", Label: "Leave out system databases", Flag: "--exclude-sysdbs"},
	"sqlQuery":      {Kind: "string", Group: "Enumeration", Label: "SQL query to run", Flag: "--sql-query", Placeholder: "the non-interactive form of the SQL shell", Help: "Runs on the target's database, so use a query that only reads."},

	// General
	"charset": {Kind: "string", Group: "General", Label: "Characters for reading data", Flag: "--charset", Placeholder: "0123456789abcdef",
		Help: "Fewer characters mean fewer requests."},
	"encoding":        {Kind: "string", Group: "General", Label: "Encoding of the page", Flag: "--encoding"},
	"timeLimit":       {Kind: "float", Group: "General", Label: "Time limit for the whole run", Flag: "--time-limit", Placeholder: "no limit", Help: "In seconds."},
	"skipHeuristics":  {Kind: "bool", Group: "General", Label: "Skip the quick check", Flag: "--skip-heuristics"},
	"skipWaf":         {Kind: "bool", Group: "General", Label: "Skip the firewall check", Flag: "--skip-waf"},
	"parseErrors":     {Kind: "bool", Group: "General", Label: "Show database errors", Flag: "--parse-errors"},
	"testFilter":      {Kind: "string", Group: "General", Label: "Only these tests", Flag: "--test-filter", Help: "A word from the payload or the test name, such as ROW."},
	"testSkip":        {Kind: "string", Group: "General", Label: "Skip these tests", Flag: "--test-skip", Help: "A word from the payload or the test name, such as BENCHMARK."},
	"checkInternet":   {Kind: "bool", Group: "General", Label: "Check the internet connection first", Flag: "--check-internet"},
	"abortOnEmpty":    {Kind: "bool", Group: "General", Label: "Stop when results are empty", Flag: "--abort-on-empty"},
	"base64Parameter": {Kind: "string", Group: "General", Label: "Parameters with Base64 values", Flag: "--base64", Help: "Names with commas between them."},
	"hexConvert":      {Kind: "bool", Group: "General", Label: "Read data as hex", Flag: "--hex", Help: "Try it if data comes back damaged."},
	"eta":             {Kind: "bool", Group: "General", Label: "Show the remaining time", Flag: "--eta"},
}

// ---------------------------------------------------------------------------------------------
// ghauri
// ---------------------------------------------------------------------------------------------

var ghauriGroups = []string{"Detection", "Techniques", "Injection", "Request", "Optimization",
	"Enumeration"}

var ghauriOwned = map[string]string{
	"-u":          "Taken from the attack vector.",
	"--url":       "Taken from the attack vector.",
	"--data":      "Taken from the attack vector.",
	"-r":          "Taken from the attack vector.",
	"-m":          "Each run tests one attack vector.",
	"--batch":     "Always on, because a scan cannot answer questions.",
	"--sql-shell": "Needs a terminal.",
	"--update":    "Ghauri is updated together with the app.",
	// The same defect commix has, and it was fixed there and not here. ghauri keys its session by
	// HOST, in /root/.ghauri/<host>/session.sqlite, so the verdict from the FIRST vector is replayed
	// for every later vector on that host. Measured: a target ghauri had already seen answered
	// "all tested parameters do not appear to be injectable" in one second, having sent nothing;
	// the same command with --flush-session found a boolean-based blind injection.
	"--flush-session": "Always on, so each vector is really tested instead of repeating an earlier answer.",
}

var ghauriOptions = map[string]VectorOptionMeta{
	// Detection
	"level":     {Kind: "int", Group: "Detection", Label: "Level", Flag: "--level", Placeholder: "1", Help: "1 to 3. A higher level tries more payloads and takes longer. Cookies and headers are tested at every level."},
	"code":      {Kind: "int", Group: "Detection", Label: "Status code when the answer is true", Flag: "--code", Help: "Use it when the scan cannot tell a true answer from a false one by itself."},
	"str":       {Kind: "string", Group: "Detection", Label: "Text on the page when the answer is true", Flag: "--string", Help: "Use it when the scan cannot tell a true answer from a false one by itself."},
	"notString": {Kind: "string", Group: "Detection", Label: "Text on the page when the answer is false", Flag: "--not-string", Help: "Use it when the scan cannot tell a true answer from a false one by itself."},
	"textOnly":  {Kind: "bool", Group: "Detection", Label: "Compare only the text of the page", Flag: "--text-only", Help: "Use it when the scan cannot tell a true answer from a false one by itself."},

	// Techniques
	"technique": {Kind: "string", Group: "Techniques", Label: "Techniques", Flag: "--technique", Placeholder: "BEST", Help: "B is boolean, E error, S stacked queries and T time. Leave letters out for a shorter scan."},
	"timeSec":   {Kind: "int", Group: "Techniques", Label: "Delay in time-based tests", Flag: "--time-sec", Placeholder: "5 seconds", Help: "Raise it for a slow target."},

	// Injection
	"dbms": {Kind: "string", Group: "Injection", Label: "Database type", Flag: "--dbms", Placeholder: "found automatically",
		Help: "Set it if you know the database. The scan is then shorter."},
	"prefix":     {Kind: "string", Group: "Injection", Label: "Payload prefix", Flag: "--prefix", Help: "Text before each payload. Use it if you know how the query is built."},
	"suffix":     {Kind: "string", Group: "Injection", Label: "Payload suffix", Flag: "--suffix", Help: "Text after each payload. Use it if you know how the query is built."},
	"safeChars":  {Kind: "string", Group: "Injection", Label: "Characters that are not URL encoded", Flag: "--safe-chars", Placeholder: "[]"},
	"fetchUsing": {Kind: "string", Group: "Injection", Label: "Operator for reading data", Flag: "--fetch-using", Placeholder: "between", Help: "Between or in. Try the other one if a filter blocks the scan."},

	// Request
	"cookie":      {Kind: "string", Group: "Request", Label: "Cookies", Flag: "--cookie", Placeholder: "name=value; name2=value2", Help: "Sent with every request."},
	"header":      {Kind: "string", Group: "Request", Label: "Headers", Flag: "-H", Repeatable: true, Placeholder: "Name: value", Help: "Sent with every request."},
	"userAgent":   {Kind: "string", Group: "Request", Label: "User agent", Flag: "-A"},
	"randomAgent": {Kind: "bool", Group: "Request", Label: "Random user agent", Flag: "--random-agent", Help: "Uses the name of a random browser."},
	"mobile":      {Kind: "bool", Group: "Request", Label: "Act as a smartphone", Flag: "--mobile"},
	"host":        {Kind: "string", Group: "Request", Label: "Host header", Flag: "--host"},
	"referer":     {Kind: "string", Group: "Request", Label: "Referer", Flag: "--referer"},
	"proxy": {Kind: "string", Group: "Request", Label: "Proxy", Flag: "--proxy", Placeholder: "http://127.0.0.1:8080",
		Help: "Use an address the Ghauri container can reach."},
	// int, NOT float like sqlmap's. ghauri 1.4.3 parses this with type=int and dies with
	// "argument --delay: invalid int value: '0.5'" and exit 2 before it sends a single request. It
	// was declared float here, copied from the sqlmap table, and a whole 53 vector run came back
	// clean in forty seconds because of it.
	"delay":         {Kind: "int", Group: "Request", Label: "Pause between requests", Flag: "--delay", Placeholder: "0 seconds", Help: "Whole seconds only."},
	"timeout":       {Kind: "int", Group: "Request", Label: "Request timeout", Flag: "--timeout", Placeholder: "30 seconds"},
	"retries":       {Kind: "int", Group: "Request", Label: "Retries", Flag: "--retries", Placeholder: "3", Help: "How often a request is repeated after a connection problem."},
	"confirm":       {Kind: "bool", Group: "Request", Label: "Check each finding again", Flag: "--confirm"},
	"ignoreCode":    {Kind: "string", Group: "Request", Label: "Ignore these status codes", Flag: "--ignore-code", Placeholder: "401"},
	"skipUrlEncode": {Kind: "bool", Group: "Request", Label: "Do not URL encode payloads", Flag: "--skip-urlencode"},
	"forceSSL":      {Kind: "bool", Group: "Request", Label: "Always use HTTPS", Flag: "--force-ssl"},

	// Optimization
	"threads": {Kind: "int", Group: "Optimization", Label: "Requests at the same time", Flag: "--threads", Placeholder: "1"},

	// Enumeration
	"banner":      {Kind: "bool", Group: "Enumeration", Label: "Read the database version", Flag: "--banner"},
	"currentUser": {Kind: "bool", Group: "Enumeration", Label: "Read the current database user", Flag: "--current-user"},
	"currentDb":   {Kind: "bool", Group: "Enumeration", Label: "Read the current database name", Flag: "--current-db"},
	"hostname":    {Kind: "bool", Group: "Enumeration", Label: "Read the server name", Flag: "--hostname"},
	"getDbs":      {Kind: "bool", Group: "Enumeration", Label: "List databases", Flag: "--dbs"},
	"getTables":   {Kind: "bool", Group: "Enumeration", Label: "List tables", Flag: "--tables"},
	"getColumns":  {Kind: "bool", Group: "Enumeration", Label: "List columns", Flag: "--columns"},
	"getCount":    {Kind: "bool", Group: "Enumeration", Label: "Count the rows of tables", Flag: "--count"},
	"dumpTable": {Kind: "bool", Group: "Enumeration", Label: "Read table rows", Flag: "--dump", Placeholder: "off",
		Help: "Copies real data, possibly personal data. Set the database, table, columns and rows first, and read only what proves the finding."},
	"db":         {Kind: "string", Group: "Enumeration", Label: "Database to read", Flag: "-D"},
	"tbl":        {Kind: "string", Group: "Enumeration", Label: "Table to read", Flag: "-T"},
	"col":        {Kind: "string", Group: "Enumeration", Label: "Columns to read", Flag: "-C"},
	"limitStart": {Kind: "int", Group: "Enumeration", Label: "First row to read", Flag: "--start"},
	"limitStop":  {Kind: "int", Group: "Enumeration", Label: "Last row to read", Flag: "--stop", Placeholder: "all rows"},
}

// ---------------------------------------------------------------------------------------------
// SQLiDetector
// ---------------------------------------------------------------------------------------------

var sqliDetectorGroups = []string{"Scan", "Request"}

var sqliDetectorOwned = map[string]string{
	"-f":      "The framework writes the list of addresses.",
	"--file":  "The framework writes the list of addresses.",
	"-o":      "Each scan gets its own report file.",
	"--stdin": "The framework passes the addresses as a file.",
}

var sqliDetectorOptions = map[string]VectorOptionMeta{
	"workers": {Kind: "int", Group: "Scan", Label: "Requests at the same time", Flag: "-w", Placeholder: "10"},
	"timeout": {Kind: "int", Group: "Scan", Label: "Request timeout", Flag: "-t", Placeholder: "10 seconds"},
	"proxy":   {Kind: "string", Group: "Request", Label: "Proxy", Flag: "-p", Placeholder: "http://127.0.0.1:8080", Help: "Use an address the SQLiDetector container can reach."},
	"header":  {Kind: "string", Group: "Request", Label: "Headers", Flag: "-H", Placeholder: "Name: value", Help: "Sent with every request. The values are not tested."},
}

// ---------------------------------------------------------------------------------------------

func init() {
	registerVectorTools(
		VectorTool{
			Key: "sqlmap", Name: "sqlmap", Category: "sqli",
			Binary: "python", Container: "ars0n-framework-v2-sqlmap-1",
			Groups: sqlmapGroups, Options: sqlmapOptions, OwnedFlags: sqlmapOwned,
			InsertionPoints: VectorHTTPInsertionPoints,
			UsesReportFile:  true,
			Compose:         ComposeSqlmap,
			Parse:           parseSqlmapReport,
			Inconclusive:    sqlmapInconclusive,
			// No blinding map. sqlmap has no setting that silently removes an insertion point the way
			// dalfox's skipReflectionPath does, because the composer marks its target explicitly and
			// never depends on --level to reach a cookie or a header. --skip-heuristics was considered
			// and left out: it skips a fast pre-check, it does not stop the tests running.
		},
		VectorTool{
			Key: "ghauri", Name: "Ghauri", Category: "sqli",
			Binary: "ghauri", Container: "ars0n-framework-v2-ghauri-1",
			Groups: ghauriGroups, Options: ghauriOptions, OwnedFlags: ghauriOwned,
			InsertionPoints: VectorHTTPInsertionPoints,
			VectorEligible:  vectorMethodEligible("Ghauri", true),
			Compose:         ComposeGhauri,
			Parse:           parseGhauriOutput,
		},
		VectorTool{
			Key: "sqlidetector", Name: "SQLiDetector", Category: "sqli",
			Binary: "python", Container: "ars0n-framework-v2-sqlidetector-1",
			Groups: sqliDetectorGroups, Options: sqliDetectorOptions, OwnedFlags: sqliDetectorOwned,
			InsertionPoints: []string{"query"},
			VectorEligible:  vectorMethodEligible("SQLiDetector", false),
			UsesReportFile:  true,
			Compose:         ComposeSQLiDetector,
			Parse:           parseSQLiDetectorReport,
			Limitation:      "SQLiDetector is a quick first check. It adds 14 payloads to each query parameter and looks for database errors in the answer. Confirm what it finds with sqlmap or Ghauri.",
			SkipReason:      sqliDetectorSkipReason,
		},
	)
}

func sqliDetectorSkipReason(insertionPoint string) string {
	switch insertionPoint {
	case "body":
		return "SQLiDetector cannot test the request body."
	case "header":
		return "SQLiDetector cannot test headers."
	case "cookie":
		return "SQLiDetector cannot test cookies."
	case "path":
		return "SQLiDetector cannot test the path."
	}
	return "SQLiDetector tests only query parameters."
}

// sqliMarkedValue returns the value with sqlmap and ghauri's custom injection marker appended.
//
// This is the whole mechanism for cookie, header and path. Measured on both tools: a cookie passed
// as --cookie "sid=1" is NOT tested at the default level and the run exits 0 having tested nothing;
// passed as --cookie "sid=1*" it is tested and reported. A custom header is not tested even at
// --level 3, because level 3 means User-Agent, Referer and Host, whose names the tool knows.
func sqliMarkedValue(value string) string {
	if value == "" {
		return VectorCanary + "*"
	}
	return value + "*"
}

// mergeCookieHeader builds one Cookie string from the operator's auth cookies plus the target
// cookie, with only the target marked.
//
// sqlmap and ghauri both take --cookie as ONE string rather than a repeatable flag, so the two have
// to be combined here. Verified against both tools: --cookie "session=abc; sid=1*" tests sid alone
// and leaves session as sent, which is what keeps an authenticated scan authenticated.
func mergeCookieHeader(authCookies, targetName, targetValue string) string {
	var kept []string
	for _, pair := range strings.Split(authCookies, ";") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		name, _, _ := strings.Cut(pair, "=")
		// The operator's copy of the target cookie is dropped, or the request would carry the name
		// twice and which one the application reads is not something to leave to chance.
		if strings.EqualFold(strings.TrimSpace(name), targetName) {
			continue
		}
		kept = append(kept, pair)
	}
	if targetName != "" {
		kept = append(kept, targetName+"="+sqliMarkedValue(targetValue))
	}
	return strings.Join(kept, "; ")
}
