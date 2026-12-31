import { TOOL_NAMES } from './toolNames';
import { ATTACK_TOOL_SECTIONS } from './attackTools';
import { formatCount } from '../utils/formatters';

export const NOTHING_FOUND_TEXT = "Nothing found this time. That's a result too.";

function countWon(singular, plural, suffix = '') {
  return (n) => {
    const num = Number(n) || 0;
    if (num <= 0) return NOTHING_FOUND_TEXT;
    const noun = num === 1 ? singular : plural;
    return `You found ${formatCount(num)} ${noun}${suffix}.`;
  };
}

function checkedWon(text) {
  return (n) => {
    const num = Number(n) || 0;
    if (num <= 0) return NOTHING_FOUND_TEXT;
    return text(num);
  };
}

/**
 * Per-lesson and per-step learning copy (BUILD.md section 5).
 * Company texts come directly from the approved mock-up; Wildcard and URL texts follow
 * the same plain, beginner-friendly voice checked against server/docs/workflows/.
 */
export const LESSON_TEXT = {
  // ---- Company workflow (11 lessons) ----
  'company/network-ranges': {
    why: 'Big companies run their own networks. Find those networks first and you see servers most hunters never look at.',
    won: (n) =>
      Number(n) > 0
        ? `You turned one company name into ${formatCount(n)} ${Number(n) === 1 ? 'network range' : 'network ranges'}.`
        : NOTHING_FOUND_TEXT,
    steps: {
      'company/network-ranges/amass-intel': {
        line: 'Asks public registries which networks belong to the company.',
        look: 'the owner column. A range that names another company is not yours to test.',
      },
      'company/network-ranges/metabigor-company': {
        line: 'Checks the same question against other open sources.',
      },
      'company/network-ranges/consolidate': {
        line: 'Merges both lists and removes duplicates.',
      },
    },
  },
  'company/live-web-servers': {
    why: 'Most addresses are empty. This lesson finds the few that answer, and looks at each one.',
    won: (n) =>
      Number(n) > 0
        ? `You found ${formatCount(n)} live ${Number(n) === 1 ? 'web server' : 'web servers'} in the company ranges.`
        : NOTHING_FOUND_TEXT,
    steps: {
      'company/live-web-servers/ip-port': {
        line: 'Knocks on every address and keeps the ones that answer.',
        look: 'hosts with open ports but no web page. They can be other services.',
      },
      'company/live-web-servers/company-metadata': {
        line: 'Opens each server and notes the page, certificate and technology.',
        look: 'the login pages. They show which product runs there.',
      },
    },
  },
  'company/url-workflow': {
    why: '24 lessons, done once for each web server.',
    won: (n) =>
      Number(n) > 0
        ? `You worked through ${formatCount(n)} ${Number(n) === 1 ? 'web server' : 'web servers'}.`
        : NOTHING_FOUND_TEXT,
    steps: {},
  },
  'company/root-domains-no-key': {
    why: 'A company owns many more domains than its homepage. Old brands and side projects are where the easy mistakes live.',
    won: (n) =>
      Number(n) > 0
        ? `You found ${formatCount(n)} ${Number(n) === 1 ? 'domain' : 'domains'} without a single API key.`
        : NOTHING_FOUND_TEXT,
    steps: {
      'company/root-domains-no-key/google-dorking': {
        line: 'Search by hand with ready-made queries and save the domains you find.',
      },
      'company/root-domains-no-key/ctl-company': {
        line: 'Reads the public log of every certificate issued for the company.',
        look: 'names with dev, test, vpn or old in them.',
      },
      'company/root-domains-no-key/reverse-whois': {
        line: 'Look up by hand what else the same owner registered.',
      },
    },
  },
  'company/root-domains-api-key': {
    why: "These sources know domains the free ones miss. Skip the ones you have no key for: skipped steps don't count against you.",
    won: (n) =>
      Number(n) > 0
        ? `You used every source you have a key for and found ${formatCount(n)} ${Number(n) === 1 ? 'domain' : 'domains'}.`
        : 'You used every source you have a key for. ' + NOTHING_FOUND_TEXT,
    steps: {
      'company/root-domains-api-key/securitytrails-company': {
        line: 'Domain history. Needs a key.',
      },
      'company/root-domains-api-key/github-recon': {
        line: "Domains in the company's public code. Needs a free token.",
      },
      'company/root-domains-api-key/shodan-company': {
        line: 'Domains seen on scanned servers. Needs a key.',
      },
      'company/root-domains-api-key/censys-company': {
        line: 'Domains in scanned certificates. Needs a key.',
      },
    },
  },
  'company/consolidate-root-domains': {
    why: 'One clean list of domains is the base for everything that follows.',
    won: (n) =>
      Number(n) > 0
        ? `You have ${formatCount(n)} ${Number(n) === 1 ? 'root domain' : 'root domains'} worth working on.`
        : NOTHING_FOUND_TEXT,
    steps: {
      'company/consolidate-root-domains/consolidate': {
        line: 'Merges every list and removes duplicates.',
      },
      'company/consolidate-root-domains/investigate': {
        line: 'Finds out whose each domain is, with proof, and puts the best ones on top.',
        look: 'proven domains with many names below them, forgotten certificates, or sign-in pages.',
      },
    },
  },
  'company/wildcard-workflow': {
    why: '10 lessons, done once for each root domain.',
    won: (n) =>
      Number(n) > 0
        ? `You worked through ${formatCount(n)} ${Number(n) === 1 ? 'root domain' : 'root domains'}.`
        : NOTHING_FOUND_TEXT,
    steps: {},
  },
  'company/cloud-assets-dns': {
    why: 'DNS records show which cloud services a company uses.',
    won: (n) =>
      Number(n) > 0
        ? `You mapped ${formatCount(n)} cloud ${Number(n) === 1 ? 'asset' : 'assets'} from DNS.`
        : NOTHING_FOUND_TEXT,
    steps: {
      'company/cloud-assets-dns/amass-enum-company': {
        line: 'Lists subdomains and where they point.',
        look: 'CNAME records pointing to cloud storage or hosting services.',
      },
      'company/cloud-assets-dns/dnsx-company': {
        line: 'Reads every DNS record of the root domains.',
      },
    },
  },
  'company/cloud-assets-brute-force': {
    why: 'Company names make predictable bucket names. This lesson checks common names and crawls for cloud links.',
    won: (n) =>
      Number(n) > 0
        ? `You checked the three big clouds and found ${formatCount(n)} ${Number(n) === 1 ? 'cloud asset' : 'cloud assets'}.`
        : NOTHING_FOUND_TEXT,
    steps: {
      'company/cloud-assets-brute-force/cloud-enum': {
        line: 'Tries likely names on AWS, Azure and Google Cloud.',
        look: 'public buckets or apps that answer without a sign-in.',
      },
      'company/cloud-assets-brute-force/katana-company': {
        line: "Crawls the company's sites for links to cloud services.",
      },
    },
  },
  'company/attack-surface': {
    why: 'Everything you found, on one map.',
    won: (n) =>
      Number(n) > 0
        ? `You built the complete map with ${formatCount(n)} ${Number(n) === 1 ? 'asset' : 'assets'}.`
        : NOTHING_FOUND_TEXT,
    steps: {
      'company/attack-surface/consolidate': {
        line: 'Joins ranges, servers, domains and cloud assets.',
      },
      'company/attack-surface/investigate-fqdns': {
        line: 'Checks every name on the map.',
        look: 'names that look different from the main site.',
      },
    },
  },
  'company/nuclei': {
    why: 'Known problems, checked on everything you found.',
    won: (n) =>
      Number(n) > 0
        ? `You checked the whole map and found ${formatCount(n)} ${Number(n) === 1 ? 'finding' : 'findings'} to review by hand.`
        : NOTHING_FOUND_TEXT,
    steps: {
      'company/nuclei/nuclei': {
        line: 'Runs templates for known problems against your targets.',
        look: 'each finding by hand before you trust or report it.',
      },
    },
  },

  // ---- Wildcard workflow (10 lessons) ----
  'wildcard/active-enumeration': {
    why: 'Start by mapping the DNS layout of the wildcard domain. Active enumeration pulls subdomains, DNS records and cloud pointers together.',
    won: countWon('subdomain', 'subdomains', ' from active enumeration'),
    steps: {
      'wildcard/active-enumeration/amass': {
        line: 'Maps subdomains, DNS records and cloud names for the wildcard.',
        look: 'subdomains that reveal staging, admin or internal tools.',
      },
    },
  },
  'wildcard/subdomain-scraping': {
    why: 'Public datasets, web archives and certificate logs already know many subdomains. Collect them without sending traffic to the target.',
    won: countWon('subdomain', 'subdomains', ' from public sources'),
    steps: {
      'wildcard/subdomain-scraping/sublist3r': {
        line: 'Searches public engines and datasets for subdomains.',
      },
      'wildcard/subdomain-scraping/assetfinder': {
        line: 'Pulls subdomains from certificate logs and passive DNS.',
      },
      'wildcard/subdomain-scraping/gau': {
        line: 'Reads historical URLs from four public web archives.',
        look: 'older hostnames that still resolve.',
      },
      'wildcard/subdomain-scraping/ctl': {
        line: 'Lists every hostname written to public certificate transparency logs.',
        look: 'names with dev, test, staging or vpn in them.',
      },
      'wildcard/subdomain-scraping/subfinder': {
        line: 'Queries passive subdomain sources in one pass.',
      },
    },
  },
  'wildcard/consolidate-round-1': {
    why: 'Merge everything you collected into one clean subdomain list, then check which hosts actually serve web pages.',
    won: countWon('live web server', 'live web servers', ' in round 1'),
    steps: {
      'wildcard/consolidate-round-1/consolidate': {
        line: 'Merges every subdomain found so far and removes duplicates.',
      },
      'wildcard/consolidate-round-1/httpx': {
        line: 'Probes each subdomain for HTTP and HTTPS and records status and title.',
        look: 'servers with custom titles, login screens or unusual status codes.',
      },
    },
  },
  'wildcard/brute-force': {
    why: 'Some subdomains never appear in public logs. Wordlists and words from the target itself uncover names that passive sources miss.',
    won: countWon('subdomain', 'subdomains', ' from wordlists'),
    steps: {
      'wildcard/brute-force/shuffledns': {
        line: 'Resolves common subdomain names from a DNS wordlist.',
        look: 'newly resolved hostnames that were absent in round 1.',
      },
      'wildcard/brute-force/cewl': {
        line: 'Builds a custom wordlist from the target pages and resolves new names.',
      },
    },
  },
  'wildcard/consolidate-round-2': {
    why: 'Merge the names discovered by wordlists into your master list and probe only the new ones.',
    won: countWon('live web server', 'live web servers', ' after round 2'),
    steps: {
      'wildcard/consolidate-round-2/consolidate': {
        line: 'Adds round 2 subdomains into the single unique list.',
      },
      'wildcard/consolidate-round-2/httpx': {
        line: 'Probes newly discovered subdomains to see which ones answer.',
        look: 'new live hosts that did not show up in round 1.',
      },
    },
  },
  'wildcard/javascript-discovery': {
    why: 'Live web pages and their JavaScript files often link to internal APIs and sibling subdomains that no wordlist guesses.',
    won: countWon('subdomain', 'subdomains', ' from links and scripts'),
    steps: {
      'wildcard/javascript-discovery/gospider': {
        line: 'Crawls live web servers to pull hostnames out of links and scripts.',
      },
      'wildcard/javascript-discovery/subdomainizer': {
        line: 'Reads JavaScript files for hidden subdomains and cloud URLs.',
        look: 'API hosts and storage URLs referenced inside front-end bundles.',
      },
    },
  },
  'wildcard/consolidate-round-3': {
    why: 'Run one last merge and live check so your server list is complete before you decide where to spend your time.',
    won: countWon('live web server', 'live web servers', ' ready to review'),
    steps: {
      'wildcard/consolidate-round-3/consolidate': {
        line: 'Merges subdomains found during JavaScript discovery.',
      },
      'wildcard/consolidate-round-3/httpx': {
        line: 'Probes any remaining new hosts so the live server list is up to date.',
      },
    },
  },
  'wildcard/decision-point': {
    why: 'Not every live server is worth deep work. Gather metadata and scores first so you pick the most interesting applications.',
    won: checkedWon((n) => `You profiled ${formatCount(n)} live ${n === 1 ? 'web server' : 'web servers'} to guide your next step.`),
    steps: {
      'wildcard/decision-point/metadata': {
        line: 'Captures screenshots, technologies and response details for each live server.',
        look: 'hosts with login forms, API documentation or older frameworks.',
      },
    },
  },
  'wildcard/url-workflow': {
    why: '24 lessons, done once for each live web server you choose to investigate.',
    won: (n) =>
      Number(n) > 0
        ? `You worked through ${formatCount(n)} live ${Number(n) === 1 ? 'web server' : 'web servers'}.`
        : NOTHING_FOUND_TEXT,
    steps: {},
  },
  'wildcard/nuclei': {
    why: 'Run known checks across all live servers on this wildcard to catch low-hanging issues early.',
    won: countWon('finding', 'findings', ' to verify by hand'),
    steps: {
      'wildcard/nuclei/nuclei': {
        line: 'Runs templates for known issues across the live web servers.',
        look: 'every match carefully to confirm it is real and in scope.',
      },
    },
  },

  // ---- URL workflow (24 lessons) ----
  'url/starting-point': {
    why: 'Walk through the application yourself and change a few of its requests by hand, so you understand how it behaves. Then check how routing and rate limits react.',
    won: (n) =>
      Number(n) > 0
        ? `You captured ${formatCount(n)} ${Number(n) === 1 ? 'endpoint' : 'endpoints'} and checked how the target responds.`
        : 'You finished the starting checks for this application.',
    steps: {
      'url/starting-point/manual-crawl': {
        line: 'Browse the app by hand with the extension to record real pages and API calls.',
        look: 'adjacent hosts and auth endpoints that appeared while clicking through.',
      },
      'url/starting-point/replay-requests': {
        line: 'Pick a recorded request, change one thing, send it and compare the answers.',
        look: 'answers that change with an ID, a header or a parameter.',
      },
      'url/starting-point/waf-probe': {
        line: 'Checks host routing, firewall behavior and safe request rates.',
        look: 'any rate limit or blocker note before running automated tools.',
      },
    },
  },
  'url/request-flows': {
    why: 'Multi-step actions like checkout or account updates carry state between requests. Grouping them lets you replay and inspect each step.',
    won: countWon('request flow', 'request flows'),
    steps: {
      'url/request-flows/flow-detection': {
        line: 'Groups your captured requests into ordered flows you can replay and edit.',
        look: 'flows that change account state, roles or ownership.',
      },
      'url/request-flows/flow-builder': {
        line: 'Copy a detected flow or start a new one, change its steps and send them in your order.',
        look: 'steps that still work when you skip, repeat or reorder them.',
      },
    },
  },
  'url/authentication': {
    why: 'Recording how sign-in works and keeping a live session lets later tools inspect pages behind the login screen.',
    won: (n) =>
      Number(n) > 0
        ? `You recorded ${formatCount(n)} session ${Number(n) === 1 ? 'token' : 'tokens'} for authenticated testing.`
        : 'You finished reviewing authentication for this target.',
    steps: {
      'url/authentication/authentication': {
        line: 'Capture a working session and note how login and session refresh behave.',
        look: 'how long tokens stay valid and whether refresh flows work cleanly.',
      },
    },
  },
  'url/authorization': {
    why: 'Access control mistakes happen when the server forgets to check who owns a record or which role may call an endpoint.',
    won: (n) =>
      Number(n) > 0
        ? `You documented ${formatCount(n)} access ${Number(n) === 1 ? 'rule' : 'rules'} to check across accounts.`
        : 'You finished mapping the access rules for this target.',
    steps: {
      'url/authorization/client-identity-patterns': {
        line: 'Note which IDs, headers or tokens identify the user on each request.',
      },
      'url/authorization/policy-access': {
        line: 'Record policy and attribute rules that decide who may view or change data.',
      },
      'url/authorization/role-access': {
        line: 'Map which roles can reach which endpoints and actions.',
      },
      'url/authorization/discretionary-access': {
        line: 'Check how records are shared between users and what belongs to one owner.',
      },
    },
  },
  'url/archive-js-mining': {
    why: 'Web archives and client-side JavaScript bundles remember endpoints that are no longer linked from the navigation bar.',
    won: countWon('endpoint', 'endpoints', ' from archives and scripts'),
    steps: {
      'url/archive-js-mining/waybackurls': {
        line: 'Fetches historical URLs saved by the Wayback Machine.',
        look: 'old API versions and parameters that still answer.',
      },
      'url/archive-js-mining/linkfinder-url': {
        line: 'Extracts endpoint paths from the JavaScript files the site serves.',
        look: 'undocumented routes and admin paths inside front-end bundles.',
      },
      'url/archive-js-mining/gau-url': {
        line: 'Pulls archived URLs from four public index sources.',
      },
    },
  },
  'url/live-crawling': {
    why: 'Automated crawlers follow links, forms and scripts across the live site to fill in paths you did not click by hand.',
    won: countWon('endpoint', 'endpoints', ' by crawling the live site'),
    steps: {
      'url/live-crawling/katana-url': {
        line: 'Crawls live pages and parses JavaScript for more endpoints.',
        look: 'forms and API paths carrying query parameters.',
      },
      'url/live-crawling/gospider-url': {
        line: 'Spiders the live application for additional links and scripts.',
      },
    },
  },
  'url/endpoints': {
    why: 'Merge endpoints from every source into one list, then verify which ones truly exist rather than answering with a catch-all page.',
    won: countWon('valid endpoint', 'valid endpoints'),
    steps: {
      'url/endpoints/consolidate': {
        line: 'Combines manual, archive and crawled endpoints into one clean list.',
      },
      'url/endpoints/endpoint-scan': {
        line: 'Checks which endpoints are real and gathers their status, headers and content types.',
        look: 'valid endpoints that return JSON, forms or 401 and 403 responses.',
      },
    },
  },
  'url/hidden-vectors-chunking': {
    why: 'Endpoints often accept parameters that never appear in the user interface. Chunking tools check common parameter names efficiently.',
    won: countWon('hidden parameter', 'hidden parameters'),
    steps: {
      'url/hidden-vectors-chunking/arjun': {
        line: 'Checks batches of common parameter names against valid endpoints.',
        look: 'parameters that change response length, headers or JSON fields.',
      },
      'url/hidden-vectors-chunking/x8': {
        line: 'Checks query, body and header parameter names in parallel chunks.',
      },
    },
  },
  'url/hidden-vectors-brute-force': {
    why: 'Wordlist checks uncover unlinked directories, files and parameters while staying within the target rate limit.',
    won: countWon('hidden path or parameter', 'hidden paths or parameters'),
    steps: {
      'url/hidden-vectors-brute-force/ffuf': {
        line: 'Runs paced wordlist discovery against the target using a baseline filter.',
        look: 'unexpected 200, 302, 401 or 403 responses that differ from the baseline.',
      },
    },
  },
  'url/access-bypass': {
    why: 'Endpoints that answer 401 or 403 sometimes enforce rules only on one path form or HTTP method.',
    won: countWon('finding', 'findings', ' on restricted endpoints'),
    steps: {},
  },
  'url/graphql': {
    why: 'GraphQL endpoints expose a full schema through one route. Check how the server is configured and what operations it accepts.',
    won: countWon('GraphQL finding', 'GraphQL findings'),
    steps: {},
  },
  'url/sensitive-leak': {
    why: 'Backup files, configuration files and client-side scripts sometimes leave keys or internal data exposed.',
    won: countWon('exposure finding', 'exposure findings'),
    steps: {},
  },
  'url/exposed-git': {
    why: 'When a .git folder is reachable over HTTP, commit history and source files can be inspected directly.',
    won: countWon('exposed repository finding', 'exposed repository findings'),
    steps: {},
  },
  'url/attack-vectors': {
    why: 'Turn every discovered URL, form and parameter into one organized list of inputs, then measure how each input behaves before scanning.',
    won: countWon('attack vector', 'attack vectors', ' ready for focused checks'),
    steps: {
      'url/attack-vectors/consolidate': {
        line: 'Merges parameters, paths, headers, cookies and fragments into one vector list.',
      },
      'url/attack-vectors/reflection-probe': {
        line: 'Checks which inputs echo back in responses and what context they land in.',
        look: 'inputs that reflect unencoded in HTML, scripts or attributes.',
      },
      'url/attack-vectors/triage': {
        line: 'Runs lightweight safety checks to prioritize which vectors warrant deeper tools.',
        look: 'flagged vectors ranked at the top of the coverage summary.',
      },
    },
  },
  'url/xss': {
    why: 'Check whether user-controlled input is rendered in a browser context without proper output encoding.',
    won: countWon('XSS finding', 'XSS findings'),
    steps: {},
  },
  'url/sqli': {
    why: 'Check whether user input alters database queries or triggers backend query errors.',
    won: countWon('database query finding', 'database query findings'),
    steps: {},
  },
  'url/cmdi': {
    why: 'Check whether user input reaches operating system commands or server-side template evaluation.',
    won: countWon('command or template finding', 'command or template findings'),
    steps: {},
  },
  'url/lfi': {
    why: 'Check whether file path parameters allow reading unintended files on the server.',
    won: countWon('file inclusion finding', 'file inclusion findings'),
    steps: {},
  },
  'url/redirect-ssrf': {
    why: 'Check whether URL parameters cause the server to send outbound requests or redirect users unexpectedly.',
    won: countWon('SSRF or redirect finding', 'SSRF or redirect findings'),
    steps: {},
  },
  'url/cache': {
    why: 'Check whether shared caches store responses influenced by unkeyed headers or path handling.',
    won: countWon('cache finding', 'cache findings'),
    steps: {},
  },
  'url/smuggling': {
    why: 'Check whether proxies and backend servers disagree on where one HTTP request ends and the next begins.',
    won: countWon('desync finding', 'desync findings'),
    steps: {},
  },
  'url/misc': {
    why: 'Check specialized areas including file uploads, JSON Web Tokens and client-side object handling.',
    won: countWon('finding', 'findings'),
    steps: {},
  },
  'url/threat-modeling': {
    why: 'Automated tools only catch known patterns. Walk through the app with STRIDE to spot design and business logic weaknesses.',
    won: (n) =>
      Number(n) > 0
        ? `You documented ${formatCount(n)} ${Number(n) === 1 ? 'threat' : 'threats'} to test.`
        : 'You finished the threat modeling pass for this target.',
    steps: {
      'url/threat-modeling/stride': {
        line: 'Map components, trust boundaries and STRIDE scenarios for this application.',
        look: 'high-value flows where business logic differs from what automated checks test.',
      },
    },
  },
  'url/threat-model-results': {
    why: 'Review each modeled threat, attach evidence from your testing and record whether it held up or was ruled out.',
    won: (n) =>
      Number(n) > 0
        ? `You reviewed ${formatCount(n)} documented ${Number(n) === 1 ? 'threat' : 'threats'}.`
        : 'You finished reviewing your threat model.',
    steps: {
      'url/threat-model-results/review': {
        line: 'Go through your threats, link supporting flows and mark each status.',
        look: 'validated threats with reproducible evidence ready for a report.',
      },
    },
  },
};

// Populate all 31 URL attack tool steps from ATTACK_TOOL_SECTIONS + TOOL_NAMES so every step
// has a clear, consistent line and review hint without duplicating tool registry descriptions.
for (const section of ATTACK_TOOL_SECTIONS) {
  const lessonKey = `url/${section.key}`;
  const entry = LESSON_TEXT[lessonKey];
  if (!entry) continue;
  for (const tool of section.tools || []) {
    const stepKey = `${lessonKey}/${tool.key}`;
    const line = TOOL_NAMES[tool.key]?.oneLine || tool.oneLine || tool.description || `Run ${tool.name}.`;
    entry.steps[stepKey] = {
      line,
      look: 'the verified evidence in Results and confirm each finding by hand.',
    };
  }
}

export function getLessonText(workflowKey, sectionId) {
  if (!workflowKey || !sectionId) return null;
  return LESSON_TEXT[`${String(workflowKey).toLowerCase()}/${sectionId}`] || null;
}

export function getStepText(stepKey) {
  if (!stepKey) return null;
  const parts = String(stepKey).split('/');
  if (parts.length < 3) return null;
  const lessonKey = `${parts[0]}/${parts[1]}`;
  return LESSON_TEXT[lessonKey]?.steps?.[stepKey] || null;
}
