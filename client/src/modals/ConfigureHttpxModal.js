import React, { useMemo, useState } from 'react';
import { Form } from 'react-bootstrap';
import {
  Button,
  ConfigureToolSheet,
  FormField,
  SettingsPane,
  useConfigDraft,
} from '../components/ui';

const DEFAULT_PORTS = [443];

const DEFAULT_MATCH_CODES =
  '100,101,200,201,202,203,204,205,206,207,208,226,300,301,302,303,304,305,307,308,400,401,402,403,404,405,406,407,408,409,410,411,412,413,414,415,416,417,418,421,422,423,424,426,428,429,431,451,500,501,502,503,504,505,506,507,508,510,511';

const COMMON_PORTS = [
  { port: 80, label: 'HTTP' },
  { port: 443, label: 'HTTPS' },
  { port: 8080, label: 'HTTP Alt' },
  { port: 8443, label: 'HTTPS Alt' },
  { port: 8000, label: 'HTTP Dev' },
  { port: 8888, label: 'HTTP Alt' },
  { port: 3000, label: 'Node/React' },
  { port: 5000, label: 'Flask/Dev' },
  { port: 8081, label: 'HTTP Alt' },
  { port: 9080, label: 'HTTP Alt' },
  { port: 81, label: 'HTTP Alt' },
  { port: 21, label: 'FTP' },
  { port: 2083, label: 'cPanel SSL' },
  { port: 2082, label: 'cPanel' },
  { port: 2087, label: 'WHM SSL' },
  { port: 2086, label: 'WHM' },
  { port: 2095, label: 'Webmail' },
  { port: 2096, label: 'Webmail SSL' },
  { port: 8880, label: 'HTTP Alt' },
  { port: 8008, label: 'HTTP Alt' },
  { port: 8085, label: 'HTTP Alt' },
  { port: 8089, label: 'Splunk' },
  { port: 7547, label: 'CWMP' },
  { port: 4567, label: 'Sinatra' },
  { port: 7170, label: 'HTTP Alt' },
  { port: 5985, label: 'WinRM' },
  { port: 9100, label: 'Print' },
  { port: 1024, label: 'Reserved' },
  { port: 30005, label: 'HTTP Alt' },
  { port: 40000, label: 'HTTP Alt' },
  { port: 60000, label: 'HTTP Alt' },
  { port: 9443, label: 'HTTPS Alt' },
  { port: 4443, label: 'HTTPS Alt' },
  { port: 8444, label: 'HTTPS Alt' },
  { port: 9090, label: 'Web Console' },
  { port: 8181, label: 'HTTP Alt' },
  { port: 8282, label: 'HTTP Alt' },
  { port: 3443, label: 'HTTPS Alt' },
  { port: 10443, label: 'HTTPS Alt' },
  { port: 4444, label: 'HTTP Alt' },
  { port: 5443, label: 'HTTPS Alt' },
  { port: 7443, label: 'HTTPS Alt' },
  { port: 10000, label: 'Webmin' },
  { port: 8834, label: 'Nessus' },
  { port: 9200, label: 'Elasticsearch' },
  { port: 5601, label: 'Kibana' },
  { port: 3001, label: 'Dev Server' },
  { port: 4200, label: 'Angular' },
  { port: 8088, label: 'HTTP Alt' },
];

const PROBE_FIELDS = [
  { key: 'statusCode', label: 'Status code (-sc)', desc: 'Display response status code' },
  { key: 'title', label: 'Page title (-title)', desc: 'Display page title' },
  { key: 'techDetect', label: 'Tech detect (-td)', desc: 'Detect technologies via Wappalyzer' },
  { key: 'server', label: 'Web server (-server)', desc: 'Display server name' },
  { key: 'contentLength', label: 'Content length (-cl)', desc: 'Display response content length' },
  { key: 'location', label: 'Location (-location)', desc: 'Display redirect location' },
  { key: 'favicon', label: 'Favicon (-favicon)', desc: 'Display favicon hash' },
  { key: 'jarm', label: 'JARM (-jarm)', desc: 'Display JARM fingerprint' },
  { key: 'responseTime', label: 'Response time (-rt)', desc: 'Display response time' },
  { key: 'lineCount', label: 'Line count (-lc)', desc: 'Display body line count' },
  { key: 'wordCount', label: 'Word count (-wc)', desc: 'Display body word count' },
  { key: 'method', label: 'Method (-method)', desc: 'Display HTTP method' },
  { key: 'websocket', label: 'WebSocket (-ws)', desc: 'Display WebSocket support' },
  { key: 'ip', label: 'IP (-ip)', desc: 'Display host IP address' },
  { key: 'cname', label: 'CNAME (-cname)', desc: 'Display host CNAME' },
  { key: 'asn', label: 'ASN (-asn)', desc: 'Display ASN information' },
  { key: 'cdn', label: 'CDN (-cdn)', desc: 'Display CDN or WAF in use' },
  { key: 'probe', label: 'Probe (-probe)', desc: 'Display probe status' },
];

const MISC_FIELDS = [
  { key: 'followRedirects', label: 'Follow redirects (-fr)', desc: 'Follow HTTP redirects' },
  { key: 'probeAllIps', label: 'Probe all IPs (-pa)', desc: 'Probe all IPs for same host' },
  { key: 'tlsProbe', label: 'TLS probe (-tls-probe)', desc: 'Probe extracted TLS domains' },
  { key: 'cspProbe', label: 'CSP probe (-csp-probe)', desc: 'Probe extracted CSP domains' },
  { key: 'tlsGrab', label: 'TLS grab (-tls-grab)', desc: 'Perform TLS data grabbing' },
  { key: 'pipeline', label: 'Pipeline (-pipeline)', desc: 'Check HTTP/1.1 pipeline support' },
  { key: 'http2', label: 'HTTP/2 (-http2)', desc: 'Check HTTP/2 support' },
  { key: 'vhost', label: 'VHost (-vhost)', desc: 'Check virtual host support' },
  { key: 'noFallback', label: 'No fallback (-nf)', desc: 'Display both HTTPS and HTTP' },
  { key: 'noFallbackScheme', label: 'No fallback scheme (-nfs)', desc: 'Probe with input scheme only' },
];

const EXTRA_MATCH_FILTER_FIELDS = [
  { section: 'matchers', key: 'matchLineCount', label: 'Match line count (-mlc)', placeholder: 'e.g. 423,532' },
  { section: 'filters', key: 'filterLineCount', label: 'Filter line count (-flc)', placeholder: 'e.g. 423,532' },
  { section: 'matchers', key: 'matchWordCount', label: 'Match word count (-mwc)', placeholder: 'e.g. 43,55' },
  { section: 'filters', key: 'filterWordCount', label: 'Filter word count (-fwc)', placeholder: 'e.g. 43,55' },
  { section: 'matchers', key: 'matchCdn', label: 'Match CDN (-mcdn)', placeholder: 'e.g. cloudfront, fastly' },
  { section: 'filters', key: 'filterCdn', label: 'Filter CDN (-fcdn)', placeholder: 'e.g. cloudfront, fastly' },
  { section: 'matchers', key: 'matchResponseTime', label: 'Match response time (-mrt)', placeholder: 'e.g. < 1' },
  { section: 'filters', key: 'filterResponseTime', label: 'Filter response time (-frt)', placeholder: 'e.g. > 1' },
  { section: 'matchers', key: 'matchFavicon', label: 'Match favicon hash (-mfc)', placeholder: 'e.g. 1494302000' },
];

const getDefaultConfig = () => ({
  ports: [...DEFAULT_PORTS],
  threads: 50,
  rateLimit: null,
  timeout: 10,
  retries: 2,
  matchCodes: DEFAULT_MATCH_CODES,
  probes: {
    statusCode: true,
    title: true,
    techDetect: true,
    server: true,
    contentLength: true,
    location: false,
    favicon: false,
    jarm: false,
    responseTime: false,
    lineCount: false,
    wordCount: false,
    method: false,
    websocket: false,
    ip: false,
    cname: false,
    asn: false,
    cdn: true,
    probe: false,
  },
  filters: {
    filterCode: '',
    filterLength: '',
    filterLineCount: '',
    filterWordCount: '',
    filterString: '',
    filterRegex: '',
    filterCdn: '',
    filterResponseTime: '',
    filterCondition: '',
    filterDuplicates: false,
  },
  matchers: {
    matchLength: '',
    matchLineCount: '',
    matchWordCount: '',
    matchString: '',
    matchRegex: '',
    matchCdn: '',
    matchResponseTime: '',
    matchCondition: '',
    matchFavicon: '',
  },
  misc: {
    followRedirects: false,
    maxRedirects: 10,
    probeAllIps: false,
    tlsProbe: false,
    cspProbe: false,
    tlsGrab: false,
    pipeline: false,
    http2: false,
    vhost: false,
    noFallback: false,
    noFallbackScheme: false,
    maxHostError: 30,
  },
  headless: {
    screenshot: false,
    screenshotTimeout: 10,
  },
  extractors: {
    extractRegex: '',
    extractPreset: '',
    extractFqdn: false,
  },
  customHeaders: '',
  httpProxy: '',
  resolvers: '',
  path: '',
  requestMethods: '',
  body: '',
});

const HttpxConfigSheet = ({
  show,
  handleClose,
  onSaveConfig,
  activeTarget,
}) => {
  const [newPort, setNewPort] = useState('');
  const [portRange, setPortRange] = useState({ start: '', end: '' });

  const draft = useConfigDraft({
    show,
    load: async () => {
      const response = await fetch(`/api/httpx-config/${activeTarget?.id}`);
      if (!response.ok) throw new Error('Could not load the httpx settings for this target.');
      // An empty object means nothing is stored yet.
      const stored = (await response.json()) || {};
      const defaults = getDefaultConfig();
      const merged = {
        ...defaults,
        ...stored,
        ports: Array.isArray(stored.ports) ? [...stored.ports] : defaults.ports,
        probes: { ...defaults.probes, ...(stored.probes || {}) },
        filters: { ...defaults.filters, ...(stored.filters || {}) },
        matchers: { ...defaults.matchers, ...(stored.matchers || {}) },
        misc: { ...defaults.misc, ...(stored.misc || {}) },
        headless: { ...defaults.headless, ...(stored.headless || {}) },
        extractors: { ...defaults.extractors, ...(stored.extractors || {}) },
      };
      return { values: merged, defaults };
    },
    save: async ({ values }) => {
      const ok = await onSaveConfig?.(values);
      return ok === false ? { ok: false, error: 'Could not save the httpx settings.' } : { ok: true };
    },
  });

  const config = draft.values?.ports ? draft.values : getDefaultConfig();
  const ports = Array.isArray(config.ports) ? config.ports : [];

  const updateNested = (section, key, value) => {
    draft.setValue(section, { ...(config[section] || {}), [key]: value });
  };

  const addPort = () => {
    const port = parseInt(newPort, 10);
    if (port && port > 0 && port <= 65535 && !ports.includes(port)) {
      draft.setValue('ports', [...ports, port].sort((a, b) => a - b));
      setNewPort('');
    }
  };

  const addPortRange = () => {
    const start = parseInt(portRange.start, 10);
    const end = parseInt(portRange.end, 10);
    if (start && end && start > 0 && end <= 65535 && start <= end) {
      const next = new Set(ports);
      for (let i = start; i <= end; i += 1) next.add(i);
      draft.setValue('ports', [...next].sort((a, b) => a - b));
      setPortRange({ start: '', end: '' });
    }
  };

  const togglePort = (port) => {
    if (ports.includes(port)) {
      draft.setValue('ports', ports.filter((p) => p !== port));
    } else {
      draft.setValue('ports', [...ports, port].sort((a, b) => a - b));
    }
  };

  const enabledProbeCount = useMemo(
    () => Object.values(config.probes || {}).filter(Boolean).length,
    [config.probes]
  );

  const groups = [
    {
      key: 'ports',
      title: 'Ports',
      meta: `${ports.length} selected`,
      fullWidth: true,
      content: (
        <div className="d-flex flex-column gap-3">
          <div className="d-flex flex-wrap gap-2">
            <Button tier="secondary" size="sm" onClick={() => draft.setValue('ports', [...DEFAULT_PORTS])}>
              Default ports ({DEFAULT_PORTS.length})
            </Button>
            <Button tier="secondary" size="sm" onClick={() => draft.setValue('ports', [80, 443])}>
              Minimal (80, 443)
            </Button>
            <Button
              tier="secondary"
              size="sm"
              onClick={() => draft.setValue('ports', [80, 443, 8080, 8443, 8000, 8888, 3000, 5000, 8081, 9090])}
            >
              Common web (10)
            </Button>
            <Button tier="link" size="sm" onClick={() => draft.setValue('ports', [])} disabled={ports.length === 0}>
              Clear all
            </Button>
          </div>

          <div className="af-a2-card">
            <div className="af-a2-strip-label">Active ports ({ports.length})</div>
            <div className="d-flex flex-wrap gap-1" style={{ maxHeight: '9rem', overflowY: 'auto' }}>
              {ports.length === 0 ? (
                <span className="af-option-note">No ports selected.</span>
              ) : (
                ports.map((port) => (
                  <span key={port} className="af-option-chip af-mono">
                    {port}
                    <button
                      type="button"
                      className="af-option-chip-remove"
                      aria-label={`Remove port ${port}`}
                      onClick={() => togglePort(port)}
                    >
                      <i className="bi bi-x" aria-hidden="true" />
                    </button>
                  </span>
                ))
              )}
            </div>
          </div>

          <div className="af-settings-grid">
            <FormField label="Add single port" htmlFor="httpx-add-port">
              <div className="d-flex gap-2">
                <Form.Control
                  id="httpx-add-port"
                  type="number"
                  min={1}
                  max={65535}
                  placeholder="e.g. 8080"
                  value={newPort}
                  onChange={(e) => setNewPort(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      e.preventDefault();
                      addPort();
                    }
                  }}
                />
                <Button tier="secondary" size="sm" onClick={addPort}>Add</Button>
              </div>
            </FormField>

            <FormField label="Add port range" htmlFor="httpx-port-start">
              <div className="d-flex align-items-center gap-2">
                <Form.Control
                  id="httpx-port-start"
                  type="number"
                  min={1}
                  max={65535}
                  placeholder="Start"
                  value={portRange.start}
                  onChange={(e) => setPortRange((p) => ({ ...p, start: e.target.value }))}
                />
                <span className="af-option-note">to</span>
                <Form.Control
                  aria-label="Port range end"
                  type="number"
                  min={1}
                  max={65535}
                  placeholder="End"
                  value={portRange.end}
                  onChange={(e) => setPortRange((p) => ({ ...p, end: e.target.value }))}
                />
                <Button tier="secondary" size="sm" onClick={addPortRange}>Add range</Button>
              </div>
            </FormField>
          </div>

          <div>
            <div className="af-a2-strip-label mb-2">Quick toggle common ports</div>
            <div className="d-flex flex-wrap gap-1">
              {COMMON_PORTS.map(({ port, label }) => {
                const active = ports.includes(port);
                return (
                  <button
                    key={port}
                    type="button"
                    className="af-chip"
                    aria-pressed={active}
                    onClick={() => togglePort(port)}
                  >
                    <span className="af-mono">{port}</span>
                    <span className="af-chip-n">{label}</span>
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      ),
    },
    {
      key: 'probes',
      title: 'Probes',
      meta: `${enabledProbeCount} enabled`,
      fullWidth: true,
      content: (
        <div className="af-settings-grid">
          {PROBE_FIELDS.map(({ key, label, desc }) => (
            <div key={key}>
              <Form.Check
                type="switch"
                id={`probe-${key}`}
                label={label}
                checked={Boolean(config.probes?.[key])}
                onChange={(e) => updateNested('probes', key, e.target.checked)}
              />
              <div className="af-option-note">{desc}</div>
            </div>
          ))}
        </div>
      ),
    },
    {
      key: 'performance',
      title: 'Rate and timing',
      content: (
        <>
          <FormField label="Threads (-t)" htmlFor="httpx-threads" hint="Concurrent workers (default 50).">
            <Form.Control
              id="httpx-threads"
              type="number"
              min={1}
              max={500}
              className="af-tabular"
              value={config.threads}
              onChange={(e) => draft.setValue('threads', parseInt(e.target.value, 10) || 50)}
            />
          </FormField>
          <FormField label="Rate limit (-rl)" htmlFor="httpx-rl" hint="Requests per second. Empty uses the rate of the target, then the one from Settings.">
            <Form.Control
              id="httpx-rl"
              type="number"
              min={1}
              max={10000}
              className="af-tabular"
              value={config.rateLimit || ''}
              placeholder="From Settings"
              onChange={(e) => draft.setValue('rateLimit', parseInt(e.target.value, 10) || null)}
            />
          </FormField>
          <FormField label="Timeout (-timeout)" htmlFor="httpx-timeout" hint="Seconds per request (default 10).">
            <Form.Control
              id="httpx-timeout"
              type="number"
              min={1}
              max={300}
              className="af-tabular"
              value={config.timeout}
              onChange={(e) => draft.setValue('timeout', parseInt(e.target.value, 10) || 10)}
            />
          </FormField>
          <FormField label="Retries (-retries)" htmlFor="httpx-retries" hint="Retry count (default 2).">
            <Form.Control
              id="httpx-retries"
              type="number"
              min={0}
              max={10}
              className="af-tabular"
              value={config.retries}
              onChange={(e) => draft.setValue('retries', parseInt(e.target.value, 10) || 0)}
            />
          </FormField>
          <FormField label="Max host errors (-maxhr)" htmlFor="httpx-maxhr" hint="Skip host after this many errors (default 30).">
            <Form.Control
              id="httpx-maxhr"
              type="number"
              min={1}
              max={1000}
              className="af-tabular"
              value={config.misc?.maxHostError ?? 30}
              onChange={(e) => updateNested('misc', 'maxHostError', parseInt(e.target.value, 10) || 30)}
            />
          </FormField>
          <FormField label="Max redirects (-maxr)" htmlFor="httpx-maxr" hint="Redirect hops per host (default 10).">
            <Form.Control
              id="httpx-maxr"
              type="number"
              min={0}
              max={100}
              className="af-tabular"
              value={config.misc?.maxRedirects ?? 10}
              onChange={(e) => updateNested('misc', 'maxRedirects', parseInt(e.target.value, 10) || 10)}
            />
          </FormField>
        </>
      ),
    },
    {
      key: 'output',
      title: 'Output, matchers and filters',
      content: (
        <>
          <FormField label="Match status codes (-mc)" htmlFor="httpx-mc" hint="Comma-separated status codes. Leave empty to match all.">
            <Form.Control
              id="httpx-mc"
              as="textarea"
              rows={2}
              className="af-mono"
              value={config.matchCodes || ''}
              onChange={(e) => draft.setValue('matchCodes', e.target.value)}
            />
          </FormField>
          <FormField label="Filter status codes (-fc)" htmlFor="httpx-fc" hint="e.g. 403,401">
            <Form.Control
              id="httpx-fc"
              type="text"
              value={config.filters?.filterCode || ''}
              onChange={(e) => updateNested('filters', 'filterCode', e.target.value)}
            />
          </FormField>
          <FormField label="Match content length (-ml)" htmlFor="httpx-ml">
            <Form.Control
              id="httpx-ml"
              type="text"
              placeholder="e.g. 100,102"
              value={config.matchers?.matchLength || ''}
              onChange={(e) => updateNested('matchers', 'matchLength', e.target.value)}
            />
          </FormField>
          <FormField label="Filter content length (-fl)" htmlFor="httpx-fl">
            <Form.Control
              id="httpx-fl"
              type="text"
              placeholder="e.g. 23,33"
              value={config.filters?.filterLength || ''}
              onChange={(e) => updateNested('filters', 'filterLength', e.target.value)}
            />
          </FormField>
          <FormField label="Match string (-ms)" htmlFor="httpx-ms">
            <Form.Control
              id="httpx-ms"
              type="text"
              value={config.matchers?.matchString || ''}
              onChange={(e) => updateNested('matchers', 'matchString', e.target.value)}
            />
          </FormField>
          <FormField label="Filter string (-fs)" htmlFor="httpx-fs">
            <Form.Control
              id="httpx-fs"
              type="text"
              value={config.filters?.filterString || ''}
              onChange={(e) => updateNested('filters', 'filterString', e.target.value)}
            />
          </FormField>
          <FormField label="Match regex (-mr)" htmlFor="httpx-mr">
            <Form.Control
              id="httpx-mr"
              type="text"
              value={config.matchers?.matchRegex || ''}
              onChange={(e) => updateNested('matchers', 'matchRegex', e.target.value)}
            />
          </FormField>
          <FormField label="Filter regex (-fe)" htmlFor="httpx-fe">
            <Form.Control
              id="httpx-fe"
              type="text"
              value={config.filters?.filterRegex || ''}
              onChange={(e) => updateNested('filters', 'filterRegex', e.target.value)}
            />
          </FormField>
          {EXTRA_MATCH_FILTER_FIELDS.map(({ section, key, label, placeholder }) => (
            <FormField key={key} label={label} htmlFor={`httpx-${key}`}>
              <Form.Control
                id={`httpx-${key}`}
                type="text"
                placeholder={placeholder}
                value={config[section]?.[key] || ''}
                onChange={(e) => updateNested(section, key, e.target.value)}
              />
            </FormField>
          ))}
          <FormField label="Custom headers (-H)" htmlFor="httpx-headers" hint="One per line: Header-Name: Header-Value">
            <Form.Control
              id="httpx-headers"
              as="textarea"
              rows={2}
              className="af-mono"
              value={config.customHeaders || ''}
              onChange={(e) => draft.setValue('customHeaders', e.target.value)}
            />
          </FormField>
          <FormField label="HTTP proxy (-proxy)" htmlFor="httpx-proxy">
            <Form.Control
              id="httpx-proxy"
              type="text"
              placeholder="http://127.0.0.1:8080"
              value={config.httpProxy || ''}
              onChange={(e) => draft.setValue('httpProxy', e.target.value)}
            />
          </FormField>
          <FormField label="Filter duplicates (-fd)">
            <Form.Check
              type="switch"
              id="filter-duplicates"
              label="Filter duplicate responses"
              checked={Boolean(config.filters?.filterDuplicates)}
              onChange={(e) => updateNested('filters', 'filterDuplicates', e.target.checked)}
            />
          </FormField>
          <FormField label="Headless screenshot (-ss)">
            <div className="d-flex flex-column gap-2">
              <Form.Check
                type="switch"
                id="headless-screenshot"
                label="Capture screenshot"
                checked={Boolean(config.headless?.screenshot)}
                onChange={(e) => updateNested('headless', 'screenshot', e.target.checked)}
              />
              {config.headless?.screenshot && (
                <Form.Control
                  aria-label="Screenshot timeout"
                  type="number"
                  min={1}
                  max={300}
                  value={config.headless?.screenshotTimeout ?? 10}
                  onChange={(e) => updateNested('headless', 'screenshotTimeout', parseInt(e.target.value, 10) || 10)}
                />
              )}
            </div>
          </FormField>
        </>
      ),
    },
    {
      key: 'advanced',
      title: 'Advanced',
      advanced: true,
      fullWidth: true,
      content: (
        <div className="d-flex flex-column gap-4">
          <div className="af-settings-grid">
            {MISC_FIELDS.map(({ key, label, desc }) => (
              <div key={key}>
                <Form.Check
                  type="switch"
                  id={`misc-${key}`}
                  label={label}
                  checked={Boolean(config.misc?.[key])}
                  onChange={(e) => updateNested('misc', key, e.target.checked)}
                />
                <div className="af-option-note">{desc}</div>
              </div>
            ))}
          </div>
          <div className="af-settings-grid">
            <FormField label="Resolvers (-r)" htmlFor="httpx-resolvers">
              <Form.Control
                id="httpx-resolvers"
                type="text"
                placeholder="Comma-separated resolvers"
                value={config.resolvers || ''}
                onChange={(e) => draft.setValue('resolvers', e.target.value)}
              />
            </FormField>
            <FormField label="Path (-path)" htmlFor="httpx-path">
              <Form.Control
                id="httpx-path"
                type="text"
                value={config.path || ''}
                onChange={(e) => draft.setValue('path', e.target.value)}
              />
            </FormField>
            <FormField label="Request methods (-x)" htmlFor="httpx-methods">
              <Form.Control
                id="httpx-methods"
                type="text"
                placeholder="GET,POST or all"
                value={config.requestMethods || ''}
                onChange={(e) => draft.setValue('requestMethods', e.target.value)}
              />
            </FormField>
            <FormField label="Request body (-body)" htmlFor="httpx-body">
              <Form.Control
                id="httpx-body"
                type="text"
                value={config.body || ''}
                onChange={(e) => draft.setValue('body', e.target.value)}
              />
            </FormField>
            <FormField label="Extract regex (-er)" htmlFor="httpx-er">
              <Form.Control
                id="httpx-er"
                type="text"
                value={config.extractors?.extractRegex || ''}
                onChange={(e) => updateNested('extractors', 'extractRegex', e.target.value)}
              />
            </FormField>
            <FormField label="Extract preset (-ep)" htmlFor="httpx-ep">
              <Form.Control
                id="httpx-ep"
                type="text"
                placeholder="url, ipv4, mail"
                value={config.extractors?.extractPreset || ''}
                onChange={(e) => updateNested('extractors', 'extractPreset', e.target.value)}
              />
            </FormField>
            <FormField label="Extract FQDNs (-efqdn)">
              <Form.Check
                type="switch"
                id="extract-fqdn"
                label="Extract domains and subdomains from responses"
                checked={Boolean(config.extractors?.extractFqdn)}
                onChange={(e) => updateNested('extractors', 'extractFqdn', e.target.checked)}
              />
            </FormField>
            <FormField label="Match condition (-mdc)" htmlFor="httpx-mdc">
              <Form.Control
                id="httpx-mdc"
                type="text"
                placeholder="DSL expression"
                value={config.matchers?.matchCondition || ''}
                onChange={(e) => updateNested('matchers', 'matchCondition', e.target.value)}
              />
            </FormField>
            <FormField label="Filter condition (-fdc)" htmlFor="httpx-fdc">
              <Form.Control
                id="httpx-fdc"
                type="text"
                placeholder="DSL expression"
                value={config.filters?.filterCondition || ''}
                onChange={(e) => updateNested('filters', 'filterCondition', e.target.value)}
              />
            </FormField>
          </div>
        </div>
      ),
    },
  ];

  const leadParts = [activeTarget?.scope_target, 'Live web server probing'].filter(Boolean);

  return (
    <ConfigureToolSheet
      show={show}
      onHide={handleClose}
      size="lg"
      title="Configure httpx"
      lead={leadParts.join(' \u00b7 ')}
      tabs={[
        {
          key: 'options',
          kind: 'options',
          label: 'Options',
          render: () => <SettingsPane groups={groups} />,
        },
      ]}
      draft={draft}
      metaText={`${ports.length} ${ports.length === 1 ? 'port' : 'ports'} \u00b7 ${enabledProbeCount} probes`}
    />
  );
};

// A new target gets a new sheet, so a draft can never be saved to another target.
const ConfigureHttpxModal = (props) => <HttpxConfigSheet key={props.activeTarget?.id} {...props} />;

export default ConfigureHttpxModal;
