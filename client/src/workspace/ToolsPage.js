import React, { useEffect, useMemo, useState } from 'react';
import { Form } from 'react-bootstrap';
import {
  AppModal,
  Button,
  Callout,
  DataTable,
  LoadingState,
  PanelHead,
  SegmentedControl,
} from '../components/ui';
import { countOf, formatCount } from '../utils/formatters';
import { parseUrlList, sendRequestToBurp, sendUrlsToBurp } from '../utils/burpProxy';
import { buildApiRequest, cleanBaseUrl, endpointBase, readApiFile } from '../utils/openApiRequests';

// These can change or delete data, so a person has to select them.
const NOT_PRESELECTED = ['PUT', 'PATCH', 'DELETE'];

const ENDPOINT_COLUMNS = [
  { key: 'method', label: 'Method', type: 'text', mono: true },
  { key: 'url', label: 'Request URL', type: 'url' },
  { key: 'body', label: 'Body', type: 'text' },
  { key: 'summary', label: 'Summary', type: 'text' },
  { key: 'note', label: 'Note', type: 'text' },
];

// The request as text, for the row that a person opens.
function requestText({ method, url, headers, body }) {
  const lines = Object.entries(headers).map(([name, value]) => `${name}: ${value}`);
  return [`${method} ${url}`, ...lines, ...(body ? ['', body] : [])].join('\n');
}

// What a finished run says, and in which colour: a run with failures is not a success.
function outcomeOf(results, noun) {
  const sent = results.reduce((sum, r) => sum + r.sent, 0);
  const failed = results.reduce((sum, r) => sum + r.failed, 0);
  const errors = [...new Set(results.flatMap((r) => r.errors))];
  if (failed === 0) return { tone: 'success', text: `Sent ${countOf(sent, noun)} through Burp Suite.`, errors: [] };
  return {
    tone: sent > 0 ? 'warning' : 'danger',
    text: sent > 0
      ? `Sent ${formatCount(sent)} of ${countOf(sent + failed, noun)} through Burp Suite, ${formatCount(failed)} failed.`
      : `Nothing got through Burp Suite, ${countOf(failed, noun)} failed.`,
    errors,
  };
}

/** Tools page (`#/tools`). `initialUrls` is what a results window sent to the URL populator. */
export default function ToolsPage({ initialUrls = '', onInitialUrlsUsed }) {
  const [activeTab, setActiveTab] = useState('url-populator');
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(null);
  const [outcome, setOutcome] = useState(null);

  const [allSettings, setAllSettings] = useState(null);
  const [proxyIP, setProxyIP] = useState('127.0.0.1');
  const [proxyPort, setProxyPort] = useState(8080);
  // How far a running send is. Only one runs at a time.
  const [progress, setProgress] = useState(null);

  const [rawInput, setRawInput] = useState(initialUrls);
  const [protocol, setProtocol] = useState('https');
  const [verified, setVerified] = useState(false);

  const [apiFile, setApiFile] = useState(null);
  const [baseUrl, setBaseUrl] = useState('');
  const [apiKey, setApiKey] = useState('');
  const [selected, setSelected] = useState(() => new Set());
  // What was typed for values that the file does not give: { [endpoint id]: { [input key]: text } }.
  const [inputs, setInputs] = useState({});
  const [asking, setAsking] = useState(null);

  useEffect(() => {
    fetch('/api/user/settings')
      .then((res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.json();
      })
      .then((data) => {
        setAllSettings(data);
        if (data.burp_proxy_ip) setProxyIP(data.burp_proxy_ip);
        if (data.burp_proxy_port) setProxyPort(data.burp_proxy_port);
      })
      .catch(() => {
        setError('Could not load Burp Suite settings. Reload the page to try again.');
      })
      .finally(() => setLoading(false));
  }, []);

  // Taken once, so opening Tools from the top bar later starts empty.
  useEffect(() => {
    if (initialUrls) onInitialUrlsUsed?.();
  }, [initialUrls, onInitialUrlsUsed]);

  const list = useMemo(() => parseUrlList(rawInput, protocol), [rawInput, protocol]);

  const endpointRows = useMemo(
    () => (apiFile?.endpoints || []).map((endpoint) => {
      const request = buildApiRequest(endpoint, { baseUrl, inputs: inputs[endpoint.id] });
      const open = endpoint.inputs.filter((input) => !inputs[endpoint.id]?.[input.key]).length;
      return {
        id: endpoint.id,
        method: endpoint.method,
        url: request.url,
        body: endpoint.body ? endpoint.body.contentType.split(';')[0] : '',
        summary: endpoint.summary,
        note: [
          open > 0 && `${countOf(open, 'values')} to fill in`,
          endpoint.incomplete && 'Uses a part from another file, which is missing here',
        ].filter(Boolean).join('. '),
        request,
      };
    }),
    [apiFile, baseUrl, inputs]
  );

  const clearMessages = () => {
    setError(null);
    setOutcome(null);
  };

  const saveProxySettings = async () => {
    clearMessages();
    const port = Number(proxyPort);
    if (!proxyIP.trim() || !Number.isInteger(port) || port < 1 || port > 65535) {
      setError('Type the IP address of the proxy and a port from 1 to 65535.');
      return false;
    }
    setSaving(true);
    try {
      const next = { ...allSettings, burp_proxy_ip: proxyIP.trim(), burp_proxy_port: port };
      const res = await fetch('/api/user/settings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(next),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      setAllSettings(next);
      setOutcome({ tone: 'success', text: 'Burp Suite proxy settings saved.', errors: [] });
      return true;
    } catch (err) {
      setError(`Could not save proxy settings: ${err.message}`);
      return false;
    } finally {
      setSaving(false);
    }
  };

  // The server sends through the saved proxy, so what the fields show is saved first.
  const proxyIsSaved = async () => {
    if (!allSettings) {
      setError('Could not load Burp Suite settings. Reload the page to try again.');
      return false;
    }
    const same = (allSettings.burp_proxy_ip || '127.0.0.1') === proxyIP.trim()
      && Number(allSettings.burp_proxy_port || 8080) === Number(proxyPort);
    return same || saveProxySettings();
  };

  const sendAll = async (items, send, noun) => {
    clearMessages();
    setProgress({ current: 0, total: items.length });
    try {
      if (!(await proxyIsSaved())) return;
      const results = [];
      for (let i = 0; i < items.length; i += 1) {
        // eslint-disable-next-line no-await-in-loop
        results.push(await send(items[i]));
        setProgress({ current: i + 1, total: items.length });
      }
      setOutcome(outcomeOf(results, noun));
    } finally {
      setProgress(null);
    }
  };

  const handleApiFile = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    clearMessages();
    setInputs({});
    try {
      const read = readApiFile(await file.text());
      setApiFile(read);
      setBaseUrl(read.baseUrl);
      setSelected(new Set(read.endpoints.filter((ep) => !NOT_PRESELECTED.includes(ep.method)).map((ep) => ep.id)));
      if (read.endpoints.length === 0) setError('This file lists no endpoints.');
    } catch (err) {
      setError(`Could not read the API file: ${err.message}`);
      setApiFile(null);
    }
  };

  const sendEndpoints = (endpoints) => {
    setAsking(null);
    return sendAll(
      endpoints.map((ep) => ({ ...buildApiRequest(ep, { baseUrl, inputs: inputs[ep.id], apiKey: apiKey.trim() }), id: ep.id })),
      async ({ id, ...request }) => {
        const result = await sendRequestToBurp(request);
        return { ...result, errors: result.errors.map((text) => `${id}: ${text}`) };
      },
      'requests'
    );
  };

  const handlePopulateApi = () => {
    clearMessages();
    const endpoints = (apiFile?.endpoints || []).filter((ep) => selected.has(ep.id));
    if (endpoints.some((ep) => !endpointBase(ep, baseUrl))) {
      setError('Type the address of the API first, for example https://api.example.com.');
      return;
    }
    const open = endpoints.filter((ep) => ep.inputs.some((input) => !inputs[ep.id]?.[input.key]));
    if (open.length > 0) setAsking({ endpoints, open });
    else sendEndpoints(endpoints);
  };

  const railItems = [
    { id: 'url-populator', label: 'URL populator' },
    { id: 'api-populator', label: 'API populator' },
  ];

  const proxyCard = (
    <div className="af-a5-card">
      <strong className="af-a5-card-title">Burp Suite proxy settings</strong>
      <div className="af-a5-form-grid">
        <div>
          <Form.Label htmlFor="af-tools-proxy-ip" className="af-a5-hint mb-1">Proxy IP address</Form.Label>
          <Form.Control
            id="af-tools-proxy-ip"
            size="sm"
            value={proxyIP}
            onChange={(e) => setProxyIP(e.target.value)}
            placeholder="127.0.0.1"
          />
        </div>
        <div>
          <Form.Label htmlFor="af-tools-proxy-port" className="af-a5-hint mb-1">Proxy port</Form.Label>
          <Form.Control
            id="af-tools-proxy-port"
            size="sm"
            type="number"
            value={proxyPort}
            onChange={(e) => setProxyPort(e.target.value)}
            placeholder="8080"
          />
        </div>
      </div>
      <div>
        <Button tier="secondary" size="sm" busy={saving} disabled={saving || !allSettings} onClick={saveProxySettings}>
          Save proxy settings
        </Button>
      </div>
    </div>
  );

  const percent = progress ? Math.round((progress.current / progress.total) * 100) : 0;
  const progressBar = progress && (
    <div className="af-a5-stack">
      <div className="af-a5-split-head af-a5-hint">
        <span>
          Sending {progress.current} of {progress.total}
        </span>
        <span className="af-tabular">{percent}%</span>
      </div>
      <div className="af-progress-track">
        <div className="af-progress-fill" style={{ width: `${percent}%` }} />
      </div>
    </div>
  );

  return (
    <div className="af-global-page af-tools-page">
      <header className="af-global-head">
        <div>
          <h1 className="af-global-title">Tools</h1>
          <p className="af-global-lead">Fill Burp Suite with URLs or API requests through its proxy.</p>
        </div>
      </header>

      {loading ? (
        <div className="af-md-empty-wrap">
          <LoadingState label="Loading utilities…" />
        </div>
      ) : (
        <div className="af-a9-layout">
          <nav className="af-a9-rail" aria-label="Utilities">
            {railItems.map((item) => {
              const selected = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  className={`af-a9-rail-item${selected ? ' is-selected' : ''}`}
                  aria-current={selected ? 'page' : undefined}
                  onClick={() => {
                    setActiveTab(item.id);
                    clearMessages();
                  }}
                >
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>

          <section className="af-a9-panel">
            {error && <Callout tone="danger" compact>{error}</Callout>}
            {outcome && (
              <Callout
                tone={outcome.tone}
                compact
                details={outcome.errors.length > 1 ? outcome.errors.slice(1, 11).join('\n') : null}
                detailsLabel="Show more reasons"
                hideDetailsLabel="Hide reasons"
              >
                {[outcome.text, outcome.errors[0]].filter(Boolean).join(' ')}
              </Callout>
            )}

            {activeTab === 'url-populator' && (
              <>
                <PanelHead
                  title="URL populator"
                  lead="Sends a list of URLs through your Burp Suite proxy so it maps every one."
                  actions={
                    <Button
                      tier="primary"
                      size="sm"
                      busy={Boolean(progress)}
                      busyLabel="Populating…"
                      disabled={Boolean(progress) || !verified || list.urls.length === 0}
                      onClick={() => sendAll(list.urls, (url) => sendUrlsToBurp([url]), 'URLs')}
                    >
                      Populate Burp
                    </Button>
                  }
                />

                {proxyCard}

                <div className="af-a5-stack">
                  <Form.Label htmlFor="af-tools-urls" className="af-a5-muted mb-0">
                    URL list (one per line, or separated by commas)
                  </Form.Label>
                  <Form.Control
                    id="af-tools-urls"
                    as="textarea"
                    rows={8}
                    className="af-mono"
                    value={rawInput}
                    onChange={(e) => {
                      setRawInput(e.target.value);
                      setVerified(false);
                    }}
                    placeholder={'example.com/path?param=value\nhttps://another-example.com/endpoint'}
                  />
                  <div className="af-a5-inline">
                    <Button tier="secondary" size="sm" onClick={() => { clearMessages(); setVerified(true); }}>
                      Verify list
                    </Button>
                    <Button
                      tier="link"
                      size="sm"
                      onClick={() => {
                        setRawInput('');
                        setVerified(false);
                      }}
                    >
                      Clear
                    </Button>
                  </div>
                  {verified && (
                    <Callout tone={list.urls.length > 0 && list.invalid.length === 0 ? 'success' : 'warning'} compact>
                      {list.urls.length > 0
                        ? `Found ${countOf(list.urls.length, 'URLs')}.`
                        : 'No valid URLs found. Check your input.'}
                      {list.invalid.length > 0
                        && ` Left out, because they are no web address: ${list.invalid.slice(0, 5).join(', ')}${
                          list.invalid.length > 5 ? ` and ${formatCount(list.invalid.length - 5)} more` : ''}.`}
                    </Callout>
                  )}
                </div>

                {verified && list.urls.length > 0 && (
                  <div className="af-a5-stack">
                    <strong className="af-a5-muted">
                      URLs to send ({formatCount(list.urls.length)})
                    </strong>
                    <pre className="af-a5-well" style={{ maxHeight: '12rem' }}>
                      {list.urls.join('\n')}
                    </pre>
                  </div>
                )}

                <div className="af-a5-muted">Protocol for entries without http:// or https://</div>
                <SegmentedControl
                  label="Protocol for entries without http:// or https://"
                  value={protocol}
                  onChange={setProtocol}
                  options={[
                    { value: 'https', label: 'HTTPS' },
                    { value: 'http', label: 'HTTP' },
                    { value: 'Both', label: 'Both' },
                  ]}
                />

                {progressBar}
              </>
            )}

            {activeTab === 'api-populator' && (
              <>
                <PanelHead
                  title="API populator"
                  lead="Builds a request for each endpoint of an OpenAPI or Swagger file and sends the ones you select through your Burp Suite proxy."
                  actions={
                    <Button
                      tier="primary"
                      size="sm"
                      busy={Boolean(progress)}
                      busyLabel="Populating…"
                      disabled={Boolean(progress) || selected.size === 0 || !apiFile}
                      onClick={handlePopulateApi}
                    >
                      Populate Burp
                    </Button>
                  }
                />

                <Callout tone="warning" compact>
                  The requests go to the real API. PUT, PATCH and DELETE are not selected at first, because they can change or delete data. Open a row to see its request.
                </Callout>

                {proxyCard}

                <div>
                  <Form.Label htmlFor="af-tools-spec" className="af-a5-muted mb-1">
                    OpenAPI or Swagger file (JSON or YAML)
                  </Form.Label>
                  <Form.Control
                    id="af-tools-spec"
                    size="sm"
                    type="file"
                    accept=".json,.yaml,.yml"
                    disabled={Boolean(progress)}
                    onChange={handleApiFile}
                  />
                </div>

                {apiFile && (
                  <>
                    <div className="af-a5-form-grid">
                      <div>
                        <Form.Label htmlFor="af-tools-base-url" className="af-a5-hint mb-1">Address of the API</Form.Label>
                        <Form.Control
                          id="af-tools-base-url"
                          size="sm"
                          className="af-mono"
                          value={baseUrl}
                          isInvalid={!cleanBaseUrl(baseUrl)}
                          onChange={(e) => setBaseUrl(e.target.value)}
                          placeholder="https://api.example.com"
                        />
                        <div className="af-a5-hint mt-1">
                          {!apiFile.baseUrl && 'The file does not say on which host the API is, so type it here.'}
                          {apiFile.servers.length > 1 && `The file also lists: ${apiFile.servers.slice(1).join(', ')}`}
                        </div>
                      </div>
                      <div>
                        <Form.Label htmlFor="af-tools-api-key" className="af-a5-hint mb-1">API key or token (optional)</Form.Label>
                        <Form.Control
                          id="af-tools-api-key"
                          size="sm"
                          type="password"
                          autoComplete="off"
                          value={apiKey}
                          onChange={(e) => setApiKey(e.target.value)}
                        />
                        <div className="af-a5-hint mt-1">
                          Sent where the file says. For a user name and password, type name:password.
                        </div>
                      </div>
                    </div>

                    <DataTable
                      noun={{ one: 'endpoint', many: 'endpoints' }}
                      columns={ENDPOINT_COLUMNS}
                      rows={endpointRows}
                      searchable
                      searchPlaceholder="Filter endpoints…"
                      selectable
                      selectedKeys={selected}
                      onSelectionChange={setSelected}
                      rowCheckboxLabel={(row) => `Select ${row.id}`}
                      expandable={{
                        label: (row) => `Show the request of ${row.id}`,
                        render: (row) => <pre className="af-a5-well">{requestText(row.request)}</pre>,
                      }}
                      maxHeight="38vh"
                    />
                  </>
                )}

                {progressBar}
              </>
            )}
          </section>
        </div>
      )}

      <AppModal
        show={Boolean(asking)}
        onHide={() => setAsking(null)}
        size="md"
        title="Fill in required values"
        lead="The file gives no value for these. A field you leave empty is sent with the example you see in it."
        footerActions={
          <>
            <Button tier="primary" size="lg" onClick={() => sendEndpoints(asking.endpoints)}>
              Populate Burp
            </Button>
            <Button tier="link" size="lg" onClick={() => setAsking(null)}>
              Cancel
            </Button>
          </>
        }
      >
        <div className="af-a5-stack">
          {(asking?.open || []).map((endpoint) => (
            <div key={endpoint.id} className="af-a5-card">
              <div className="af-a5-inline">
                <span className="af-a5-tag af-mono">{endpoint.method}</span>
                <code className="af-mono">{endpoint.path}</code>
              </div>
              {endpoint.inputs.map((input) => (
                <Form.Group key={input.key} controlId={`af-tools-${endpoint.id}-${input.key}`}>
                  <Form.Label className="af-a5-muted mb-1">
                    {input.name} <span className="af-a5-hint">({input.where})</span>
                  </Form.Label>
                  {input.description && <div className="af-a5-hint mb-1">{input.description}</div>}
                  <Form.Control
                    size="sm"
                    type={input.type === 'string' ? 'text' : 'number'}
                    step="any"
                    placeholder={String(input.sample)}
                    value={inputs[endpoint.id]?.[input.key] || ''}
                    onChange={(e) => setInputs((prev) => ({
                      ...prev,
                      [endpoint.id]: { ...prev[endpoint.id], [input.key]: e.target.value },
                    }))}
                  />
                </Form.Group>
              ))}
            </div>
          ))}
        </div>
      </AppModal>
    </div>
  );
}
