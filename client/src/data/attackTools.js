// The tools that TEST attack vectors, as data rather than as markup.
//
// Each of these sections is the same card repeated with different words in it, so the words live here
// and the card lives in one component. Ten tools written out as JSX would be roughly a thousand lines
// in App.js, and the eleventh would be copied from the tenth along with whatever was wrong with it.
//
// Only what the card SHOWS is here. The install and run commands, the language and whether a tool
// takes a URL list or one URL at a time all matter when the tool is actually wired up, and none of
// them belongs in a bundle the browser downloads to draw a name and a sentence.

export const ATTACK_TOOL_SECTIONS = [
  {
    key: 'xss',
    title: 'Cross-Site Scripting (XSS)',
    tools: [
      {
        key: 'dalfox',
        name: 'Dalfox',
        url: 'https://github.com/hahwul/dalfox',
        oneLine: 'Parameter analysis and XSS scanning.',
        description: 'Parameter-analysis-driven XSS scanner built for mass automation, with headless DOM verification.',
      },
      {
        key: 'domdig',
        name: 'domdig',
        url: 'https://github.com/fcavallarin/domdig',
        oneLine: 'DOM XSS in a headless Chromium.',
        description: 'Headless-browser DOM XSS scanner that crawls single-page apps and fires events to reach sinks.',
      },
      {
        key: 'xssfuzz',
        name: 'xssFuzz',
        url: 'https://github.com/Asperis-Security/xssFuzz',
        oneLine: 'Context-aware XSS payload fuzzing.',
        description: 'Context-aware XSS fuzzer that ranks reflection contexts before firing payloads.',
      },
    ],
  },
  {
    key: 'sqli',
    title: 'SQL & NoSQL Injection',
    tools: [
      {
        key: 'sqlmap',
        name: 'sqlmap',
        url: 'https://github.com/sqlmapproject/sqlmap',
        oneLine: 'SQL injection detection and database takeover.',
        description: 'The reference automated SQL injection detection and database takeover tool, covering boolean, error, time-based, UNION, stacked and out-of-band techniques.',
      },
      {
        key: 'ghauri',
        name: 'Ghauri',
        url: 'https://github.com/r0oth3x49/ghauri',
        oneLine: 'SQL injection detection with fewer requests.',
        description: 'Faster sqlmap alternative focused on reliable detection with fewer requests and better WAF handling.',
      },
      {
        key: 'sqlidetector',
        name: 'SQLiDetector',
        url: 'https://github.com/eslam3kl/SQLiDetector',
        oneLine: 'Error-based SQL injection, flagged from database errors.',
        description: 'Sends 14 payloads and matches 152 database-error regexes to flag error-based injection at scale. A triage pass: confirm what it flags with sqlmap or Ghauri.',
      },
    ],
  },
  {
    key: 'cmdi',
    title: 'Command Injection & Server-Side Template Injection',
    tools: [
      {
        key: 'commix',
        name: 'Commix',
        url: 'https://github.com/commixproject/commix',
        oneLine: 'OS command injection detection and exploitation.',
        description: 'All-in-one OS command injection detection and exploitation, covering results-based, blind, time-based and file-based techniques.',
      },
      {
        key: 'sstimap',
        name: 'SSTImap',
        url: 'https://github.com/vladko312/SSTImap',
        oneLine: 'Server-side template injection across 30+ engines.',
        description: 'Interactive template injection detection and exploitation across 30+ engines, with shell, file read and write, and code evaluation. The active successor to tplmap.',
      },
      {
        key: 'tinja',
        name: 'TInjA',
        url: 'https://github.com/Hackmanit/TInjA',
        oneLine: 'Template injection on the server and in the browser.',
        description: 'Fingerprints 44 server-side and client-side template engines using polyglots, so it covers client-side template injection as well as server-side.',
      },
    ],
  },
  {
    key: 'lfi',
    title: 'Local File Inclusion (LFI)',
    tools: [
      {
        key: 'lfimap',
        name: 'LFImap',
        url: 'https://github.com/hansmach1ne/LFImap',
        oneLine: 'File inclusion discovery and exploitation.',
        description: 'File inclusion discovery and exploitation covering PHP filter chains, wrappers, log poisoning, remote file inclusion and escalation to code execution.',
      },
      {
        key: 'lfihunt',
        name: 'LFIHunt',
        url: 'https://github.com/Chocapikk/LFIHunt',
        oneLine: 'Five file inclusion checks over a URL list.',
        description: 'Runs five file-inclusion checks over a URL list: PHP filter chains, php://input, data://, /proc/self/environ and traversal. Its menu is interactive, but it ships a batch scanner and that is what runs here.',
      },
    ],
  },
  {
    // The KEY stays redirect-ssrf: it is the API route prefix and the category column on every
    // stored scan and finding. Only the name changed.
    key: 'redirect-ssrf',
    title: 'Server-Side Request Forgery',
    tools: [
      {
        key: 'recollapse',
        name: 'REcollapse',
        url: 'https://github.com/0xacb/recollapse',
        oneLine: 'SSRF from webhook URL payloads on every parameter.',
        description: 'The framework\'s own SSRF scan. Mutates your webhook URL into a payload list, then sends every payload at every probeable parameter with a canary that says which one called back. Set the webhook on its Config.',
      },
      {
        key: 'nuclei-dast',
        name: 'Nuclei DAST',
        url: 'https://github.com/projectdiscovery/fuzzing-templates',
        oneLine: 'SSRF, open redirect, RFI and XXE with fuzzing templates.',
        description: 'ProjectDiscovery\'s own fuzzing templates at their default settings: SSRF, open redirect, remote file inclusion, XXE and XInclude. Needs no webhook and knows nothing about yours.',
      },
      {
        key: 'ssrfmap',
        name: 'SSRFmap',
        url: 'https://github.com/swisskyrepo/SSRFmap',
        oneLine: 'Port scans and file reads through a confirmed SSRF.',
        description: 'Pivots a confirmed SSRF into internal port scanning, file read or worse, through 20+ modules. Becomes available on a vector once either scan above has found something there.',
      },
    ],
  },
  {
    key: 'cache',
    title: 'Web Cache Poisoning & Deception',
    tools: [
      {
        key: 'wcvs',
        name: 'WCVS',
        url: 'https://github.com/Hackmanit/Web-Cache-Vulnerability-Scanner',
        oneLine: 'Web cache poisoning through unkeyed headers and parameters.',
        description: 'Covers unkeyed header and parameter poisoning, fat GET, HTTP method override and web cache deception.',
      },
      {
        key: 'cacheboom',
        name: 'CacheBoom',
        url: 'https://github.com/omranisecurity/CacheBoom',
        oneLine: 'Web cache deception and cache poisoning.',
        description: 'Identifies both web cache deception and web cache poisoning. An early project with low adoption, so trust its findings but not its silence.',
      },
    ],
  },
  {
    key: 'smuggling',
    title: 'Request Smuggling & Desync',
    tools: [
      {
        key: 'smugglex',
        name: 'smugglex',
        url: 'https://github.com/hahwul/smugglex',
        oneLine: 'HTTP request smuggling: CL.TE, TE.CL and CL.0.',
        description: 'Rust HTTP request smuggling scanner covering CL.TE, TE.CL and CL.0 desync.',
      },
      {
        key: 'http2smugl',
        name: 'http2smugl',
        url: 'https://github.com/neex/http2smugl',
        oneLine: 'HTTP/2 to HTTP/1.1 downgrade smuggling.',
        description: "Wallarm's HTTP/2 smuggling detector, probing HTTP/2 to HTTP/1.1 downgrade parsing differences.",
      },
    ],
  },
  {
    key: 'access-bypass',
    title: '403 & Access Control Bypass',
    tools: [
      {
        key: 'nomore403',
        name: 'nomore403',
        url: 'https://github.com/devploit/nomore403',
        oneLine: '401 and 403 bypasses through headers, verbs and paths.',
        description: 'Bypasses 401 and 403 through header injection, verb tampering, absolute URI, path mutation and raw desync. The successor to dontgo403.',
      },
      {
        key: 'forbidden',
        name: 'Forbidden',
        url: 'https://github.com/ivan-sincek/forbidden',
        oneLine: '4xx bypasses through protocols, methods and malformed requests.',
        description: 'Bypasses 4xx through protocols, methods, overrides, headers, path mutations, encodings and authentication tests. Built on PycURL, so it can send genuinely malformed requests.',
      },
    ],
  },
  {
    key: 'graphql',
    title: 'GraphQL',
    tools: [
      {
        key: 'graphql-cop',
        name: 'graphql-cop',
        url: 'https://github.com/dolevf/graphql-cop',
        oneLine: 'GraphQL misconfigurations such as introspection and batching.',
        description: 'Runs a battery of GraphQL misconfiguration checks: introspection, field suggestions, batching, denial of service and CSRF over GET.',
      },
      {
        key: 'clairvoyance',
        name: 'clairvoyance',
        url: 'https://github.com/nikitastupin/clairvoyance',
        oneLine: 'GraphQL schema, even when introspection is off.',
        description: 'Reconstructs a GraphQL schema even when introspection is disabled, by abusing the field suggestions in error messages.',
      },
      {
        key: 'graphw00f',
        name: 'graphw00f',
        url: 'https://github.com/dolevf/graphw00f',
        oneLine: 'Which GraphQL engine runs behind an endpoint.',
        description: 'Fingerprints the GraphQL engine behind an endpoint and links it to its GraphQL Threat Matrix entry, which is where that implementation\'s known weaknesses are documented.',
      },
    ],
  },
  {
    key: 'sensitive-leak',
    title: 'Sensitive Data Leaks & Exposed Secrets',
    tools: [
      {
        key: 'snallygaster',
        name: 'snallygaster',
        url: 'https://github.com/hannob/snallygaster',
        oneLine: 'Leftover files such as .git, .env and backups.',
        description: 'Checks an endpoint for the files people leave behind: .git, .svn, .env, .DS_Store, core dumps, backups, private keys, phpinfo and server-status. It scans the site root by default, which is the usual mistake, so point it at the directories the application actually lives in.',
      },
      {
        key: 'mantra',
        name: 'Mantra',
        url: 'https://github.com/brosck/mantra',
        oneLine: 'API keys and credentials hardcoded in JavaScript and HTML.',
        description: 'Reads the JavaScript and HTML an endpoint serves and hunts hardcoded API keys and credentials in it. Pattern matching, so treat a hit as a lead and let TruffleHog decide whether the key is live.',
      },
      {
        key: 'trufflehog',
        name: 'TruffleHog',
        url: 'https://github.com/trufflesecurity/trufflehog',
        oneLine: 'Leaked credentials, verified as live.',
        description: 'Finds and LIVE-VERIFIES leaked credentials across hundreds of detectors. Its detectors parse what they match before reporting, so a verified result is a key that still works rather than a string that looks like one.',
      },
    ],
  },
  {
    key: 'exposed-git',
    title: 'Exposed Git Directories',
    tools: [
      {
        key: 'git-dumper',
        name: 'git-dumper',
        url: 'https://github.com/arthaud/git-dumper',
        oneLine: 'A git repository rebuilt from an exposed .git.',
        description: 'Reconstructs a git repository from an exposed .git, even when directory listing is disabled. It downloads the whole object store, so a secret committed and later deleted is still recoverable.',
      },
      {
        key: 'gittools',
        name: 'GitTools',
        url: 'https://github.com/internetwache/GitTools',
        oneLine: 'Every commit of an exposed .git, rebuilt for searching.',
        description: 'Downloads an exposed .git and rebuilds every commit into its own directory, which is the convenient shape when the job is grepping every historical state at once.',
      },
    ],
  },
  {
    key: 'misc',
    title: 'Miscellaneous',
    tools: [
      {
        key: 'upload-bypass',
        name: 'Upload_Bypass',
        url: 'https://github.com/sAjibuu/upload_bypass',
        oneLine: 'File upload restriction bypasses from a saved request.',
        description: 'Automates around 40 upload restriction bypass techniques from a saved raw HTTP request.',
      },
      {
        key: 'jwt-tool',
        name: 'jwt_tool',
        url: 'https://github.com/ticarpi/jwt_tool',
        oneLine: 'JWT attacks: alg none, key confusion and secret cracking.',
        description: 'JWT attack toolkit: alg none, key confusion, jku, x5u and kid injection, HMAC secret cracking and claim tampering.',
      },
      {
        key: 'pphack',
        name: 'pphack',
        url: 'https://github.com/edoardottt/pphack',
        oneLine: 'Client-side prototype pollution.',
        description: 'Headless Chrome driven scanner for client-side prototype pollution.',
      },
    ],
  },
];

export default ATTACK_TOOL_SECTIONS;
