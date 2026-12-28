/**
 * Single source of truth for URL crawler / archive configuration fields.
 * Shared by CrawlerConfigModal and the documentation generator.
 * Dead flags (cache_bust, reuse_session) were removed because neither Katana nor GoSpider reads them.
 */

export const CRAWLER_SETTINGS = Object.freeze({
  katana: [
    { group: 'Pacing', key: 'timeoutMinutes', label: 'Timeout per host (minutes)', type: 'number', defaultValue: 20, min: 1, max: 240, help: 'Applies to each host separately.' },
    { group: 'Pacing', key: 'rateLimit', label: 'Rate limit (req/s)', type: 'number', defaultValue: 0, min: 0, max: 500, help: 'Zero uses the rate of the target, then the one from Settings.' },
    { group: 'Pacing', key: 'concurrency', label: 'Concurrency (-c)', type: 'number', defaultValue: 10, min: 1, max: 100, help: 'Requests at the same time.' },
    { group: 'Pacing', key: 'parallelism', label: 'Parallelism (-p)', type: 'number', defaultValue: 15, min: 1, max: 100, help: 'Concurrent target URLs processed.' },
    { group: 'Crawl', key: 'depth', label: 'Depth', type: 'number', defaultValue: 5, min: 1, max: 20, help: 'How many links deep the crawl goes.' },
    { group: 'Crawl', key: 'timeout', label: 'Timeout (s)', type: 'number', defaultValue: 10, min: 1, max: 120, help: 'Per-request timeout in seconds.' },
    { group: 'Crawl', key: 'retry', label: 'Retries', type: 'number', defaultValue: 1, min: 0, max: 10, help: 'Retry attempts for failed requests.' },
    { group: 'Crawl', key: 'crawlDurationSeconds', label: 'Max duration (s)', type: 'number', defaultValue: 0, min: 0, max: 7200, help: 'Stops the whole crawl. Zero means no limit.' },
    { group: 'Crawl', key: 'maxResponseSize', label: 'Max response size', type: 'number', defaultValue: 4194304, min: 0, max: 50000000, help: 'Maximum response body size in bytes.' },
    { group: 'Crawl', key: 'knownFiles', label: 'Known files', type: 'text', defaultValue: 'all', help: 'all, robotstxt, or sitemapxml.' },
    { group: 'Crawl', key: 'fieldScope', label: 'Field scope', type: 'text', defaultValue: 'rdn', help: 'dn, rdn, fqdn, or a regex.' },
    { group: 'Crawl', key: 'extensionFilter', label: 'Extension filter', type: 'text', defaultValue: '', help: 'Comma separated, e.g. png,css,woff.' },
    { group: 'Behaviour', key: 'jsCrawl', label: 'Parse JavaScript (-jc)', type: 'bool', defaultValue: true, help: 'Reads scripts for more endpoints.' },
    { group: 'Behaviour', key: 'jsluice', label: 'jsluice parsing (memory intensive)', type: 'bool', defaultValue: false, help: 'Finds more in scripts, but uses more memory.' },
    { group: 'Behaviour', key: 'ignoreQueryParams', label: 'Ignore duplicate query params', type: 'bool', defaultValue: false, help: 'Skips duplicate URLs differing only by query values.' },
    { group: 'Behaviour', key: 'automaticFormFill', label: 'Automatic form fill', type: 'bool', defaultValue: false, help: 'Automatically fills and submits forms while crawling.' },
    { group: 'Behaviour', key: 'headless', label: 'Headless crawling', type: 'bool', defaultValue: false, help: 'Uses headless browser rendering for JavaScript apps.' },
    { group: 'Behaviour', key: 'xhrExtraction', label: 'Extract XHR requests', type: 'bool', defaultValue: false, help: 'Captures XHR/fetch URLs in headless mode.' },
  ],
  gospider: [
    { group: 'Pacing', key: 'timeoutMinutes', label: 'Timeout per host (minutes)', type: 'number', defaultValue: 20, min: 1, max: 240, help: 'Applies to each host separately.' },
    { group: 'Pacing', key: 'concurrent', label: 'Concurrent (-c)', type: 'number', defaultValue: 10, min: 1, max: 100, help: 'Concurrent requests per site.' },
    { group: 'Pacing', key: 'threads', label: 'Threads (-t)', type: 'number', defaultValue: 2, min: 1, max: 50, help: 'Number of worker threads.' },
    { group: 'Pacing', key: 'delay', label: 'Delay (s)', type: 'number', defaultValue: 0, min: 0, max: 60, help: 'Fixed delay in seconds between requests.' },
    { group: 'Pacing', key: 'randomDelay', label: 'Random extra delay (s)', type: 'number', defaultValue: 0, min: 0, max: 60, help: 'Random additional delay in seconds.' },
    { group: 'Pacing', key: 'depth', label: 'Depth', type: 'number', defaultValue: 5, min: 0, max: 20, help: 'Zero means infinite recursion.' },
    { group: 'Pacing', key: 'timeout', label: 'Timeout (s)', type: 'number', defaultValue: 10, min: 1, max: 120, help: 'Per-request timeout in seconds.' },
    { group: 'Sources', key: 'sitemap', label: 'Crawl sitemap.xml', type: 'bool', defaultValue: true, help: 'Reads sitemap.xml for seed URLs.' },
    { group: 'Sources', key: 'robots', label: 'Crawl robots.txt', type: 'bool', defaultValue: true, help: 'Reads robots.txt for disallowed or listed paths.' },
    { group: 'Sources', key: 'js', label: 'Parse JavaScript', type: 'bool', defaultValue: true, help: 'Extracts links and subdomains from JS files.' },
    { group: 'Sources', key: 'otherSource', label: 'Third-party sources (-a)', type: 'bool', defaultValue: true, help: 'Includes URLs from third-party archives.' },
    { group: 'Sources', key: 'includeSubs', label: 'Include subdomains from third parties', type: 'bool', defaultValue: false, help: 'Keeps subdomains returned by third-party sources. Hosts that are not in scope yet are listed for you to allow, not crawled.' },
    { group: 'Sources', key: 'includeOtherSource', label: 'Crawl third-party URLs too (-r)', type: 'bool', defaultValue: false, help: 'Actively crawls URLs returned from archives.' },
    { group: 'Scope', key: 'blacklist', label: 'Blacklist regex', type: 'text', defaultValue: '', help: 'Regex of URLs to skip.' },
    { group: 'Scope', key: 'whitelist', label: 'Whitelist regex', type: 'text', defaultValue: '', help: 'Regex of URLs to keep.' },
    { group: 'Scope', key: 'whitelistDomain', label: 'Whitelist domain', type: 'text', defaultValue: '', help: 'Restrict crawling to one domain.' },
    { group: 'Scope', key: 'userAgent', label: 'User-Agent', type: 'text', defaultValue: '', help: 'Override HTTP User-Agent string.' },
  ],
  linkfinder: [
    { group: 'Input', key: 'inputSource', label: 'Input source', type: 'select', defaultValue: 'both', options: ['both', 'discovered_js', 'target'], help: 'Read target page, discovered JavaScript, or both.' },
    { group: 'Input', key: 'maxJsFiles', label: 'Max JS files (0 = no limit)', type: 'number', defaultValue: 0, min: 0, max: 5000, help: 'Cap number of JS files scanned. Zero scans all.' },
    { group: 'Input', key: 'requestDelayMs', label: 'Delay between files (ms)', type: 'number', defaultValue: 0, min: 0, max: 10000, help: 'Pause between fetching JS files.' },
    { group: 'Input', key: 'timeout', label: 'Timeout (s)', type: 'number', defaultValue: 10, min: 1, max: 120, help: 'HTTP timeout per JS file.' },
    { group: 'Input', key: 'regexFilter', label: 'Endpoint regex filter', type: 'text', defaultValue: '', help: 'Passed to -r, e.g. ^/api/.' },
    { group: 'Behaviour', key: 'domainMode', label: 'Follow script tags on target page (-d)', type: 'bool', defaultValue: true, help: 'Scans inline and linked scripts on the target page.' },
    { group: 'Behaviour', key: 'includeRelative', label: 'Keep relative endpoints', type: 'bool', defaultValue: true, help: 'Retains relative paths found inside scripts.' },
  ],
  waybackurls: [
    { group: 'Query', key: 'includeSubdomains', label: 'Include subdomains of each host', type: 'bool', defaultValue: false, help: 'Queries Wayback Machine across all subdomains. Hosts that are not in scope yet are listed for you to allow, and no tool requests them.' },
    { group: 'Query', key: 'timeoutMinutes', label: 'Timeout per host (minutes)', type: 'number', defaultValue: 10, min: 1, max: 60, help: 'Maximum runtime per host.' },
  ],
  gau: [
    { group: 'Providers', key: 'providers', label: 'Providers', type: 'list', defaultValue: ['wayback', 'commoncrawl', 'otx', 'urlscan'], help: 'Archive providers to query; empty uses all four.' },
    { group: 'Query', key: 'includeSubdomains', label: 'Include subdomains of each host (--subs)', type: 'bool', defaultValue: false, help: 'Queries archives across subdomains. Hosts that are not in scope yet are listed for you to allow, and no tool requests them.' },
    { group: 'Query', key: 'threads', label: 'Threads', type: 'number', defaultValue: 5, min: 1, max: 50, help: 'Concurrent provider queries.' },
    { group: 'Query', key: 'timeoutSeconds', label: 'HTTP timeout (seconds)', type: 'number', defaultValue: 45, min: 1, max: 600, help: 'Per-request timeout to archive APIs.' },
    { group: 'Query', key: 'retries', label: 'Retries', type: 'number', defaultValue: 2, min: 0, max: 10, help: 'Retry attempts on transient errors.' },
    { group: 'Query', key: 'timeoutMinutes', label: 'Timeout per host (minutes)', type: 'number', defaultValue: 10, min: 1, max: 60, help: 'Maximum runtime per host.' },
    { group: 'Query', key: 'blacklist', label: 'Skip extensions', type: 'list', defaultValue: [], help: 'Comma-separated extensions to skip, e.g. png, jpg, woff2.' },
  ],
});
