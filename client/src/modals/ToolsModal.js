import React, { useEffect, useState } from 'react';
import { Form } from 'react-bootstrap';
import jsyaml from 'js-yaml';
import {
  AppModal,
  Button,
  Callout,
  LoadingState,
  PanelHead,
  SegmentedControl,
} from '../components/ui';
import { formatCount } from '../utils/formatters';

function parseDomainsFromInput(input) {
  if (!input || input.trim() === '') return [];
  const urls = input
    .split(/[\n,]+/)
    .map((item) => item.trim())
    .filter((item) => item.length > 0)
    .map((item) => item.replace(/^(https?:\/\/|ftp:\/\/|ftps:\/\/)/i, ''))
    .filter((url) => url.length > 0);
  return [...new Set(urls)];
}

function parseOpenApiSpec(spec) {
  const endpoints = [];
  const basePath = spec.basePath || '';
  const servers = spec.servers || [];
  const baseUrl = servers.length > 0 ? servers[0].url : '';
  const paths = spec.paths || {};
  const methods = ['get', 'post', 'put', 'delete', 'patch', 'options', 'head'];

  Object.keys(paths).forEach((path) => {
    const pathItem = paths[path];
    methods.forEach((method) => {
      if (pathItem[method]) {
        const op = pathItem[method];
        endpoints.push({
          path: basePath + path,
          method,
          summary: op.summary || '',
          description: op.description || '',
          parameters: op.parameters || [],
          requestBody: op.requestBody || null,
          baseUrl,
          operationId: op.operationId || `${method}_${path}`,
          security: op.security || spec.security || [],
        });
      }
    });
  });
  return endpoints;
}

function generateBodyFromSchema(schema) {
  if (!schema) return null;
  if (schema.example !== undefined) return schema.example;
  if (schema.examples && schema.examples.length > 0) return schema.examples[0];
  if (schema.type === 'object') {
    const obj = {};
    const properties = schema.properties || {};
    Object.keys(properties).forEach((key) => {
      const prop = properties[key];
      if (prop.example !== undefined) obj[key] = prop.example;
      else if (prop.default !== undefined) obj[key] = prop.default;
      else if (prop.type === 'string') obj[key] = prop.enum ? prop.enum[0] : `example_${key}`;
      else if (prop.type === 'number' || prop.type === 'integer') obj[key] = prop.minimum !== undefined ? prop.minimum : 0;
      else if (prop.type === 'boolean') obj[key] = false;
      else if (prop.type === 'array') obj[key] = [];
      else if (prop.type === 'object') obj[key] = generateBodyFromSchema(prop);
    });
    return obj;
  }
  if (schema.type === 'array') {
    return schema.items ? [generateBodyFromSchema(schema.items)] : [];
  }
  if (schema.type === 'string') return schema.default || 'example_string';
  if (schema.type === 'number' || schema.type === 'integer') return schema.default || 0;
  if (schema.type === 'boolean') return false;
  return null;
}

function generateRequestBody(endpoint) {
  const content = endpoint.requestBody?.content;
  if (!content) return null;
  const contentType = Object.keys(content)[0];
  const schema = content[contentType]?.schema;
  return schema ? generateBodyFromSchema(schema) : null;
}

function needsManualInput(endpoint, generatedBody) {
  const content = endpoint.requestBody?.content;
  if (!content) return false;
  const contentType = Object.keys(content)[0];
  const schema = content[contentType]?.schema;
  if (!schema || !schema.properties) return false;
  const required = schema.required || [];
  return required.some((key) => {
    const prop = schema.properties[key];
    return prop && !prop.example && !prop.default && !generatedBody?.[key];
  });
}

export default function ToolsModal({
  show,
  handleClose,
  onHide,
  initialTab = 'url-populator',
  initialUrls = '',
}) {
  const closeFn = onHide || handleClose;

  const [activeTab, setActiveTab] = useState(initialTab);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(null);
  const [successMessage, setSuccessMessage] = useState(null);

  const [allSettings, setAllSettings] = useState(null);
  const [burpProxyIP, setBurpProxyIP] = useState('127.0.0.1');
  const [burpProxyPort, setBurpProxyPort] = useState(8080);
  const [rawInput, setRawInput] = useState('');
  const [parsedDomains, setParsedDomains] = useState([]);
  const [verifyStatus, setVerifyStatus] = useState(null);
  const [protocol, setProtocol] = useState('https');
  const [populating, setPopulating] = useState(false);
  const [progress, setProgress] = useState({ current: 0, total: 0 });

  const [apiSpec, setApiSpec] = useState(null);
  const [apiSpecFile, setApiSpecFile] = useState(null);
  const [apiKey, setApiKey] = useState('');
  const [apiProxyIP, setApiProxyIP] = useState('127.0.0.1');
  const [apiProxyPort, setApiProxyPort] = useState(8080);
  const [parsedEndpoints, setParsedEndpoints] = useState([]);
  const [apiPopulating, setApiPopulating] = useState(false);
  const [apiProgress, setApiProgress] = useState({ current: 0, total: 0 });
  const [showManualInputModal, setShowManualInputModal] = useState(false);
  const [manualInputsNeeded, setManualInputsNeeded] = useState([]);
  const [manualInputValues, setManualInputValues] = useState({});

  useEffect(() => {
    if (!show) return;
    setError(null);
    setSuccessMessage(null);
    setVerifyStatus(null);
    setLoading(true);
    setAllSettings(null);
    fetch('/api/user/settings')
      .then((res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.json();
      })
      .then((data) => {
        setAllSettings(data);
        if (data.burp_proxy_ip) setBurpProxyIP(data.burp_proxy_ip);
        if (data.burp_proxy_port) setBurpProxyPort(data.burp_proxy_port);
      })
      .catch(() => {
        setError('Could not load Burp Suite settings. Close and open this dialog to try again.');
      })
      .finally(() => setLoading(false));
  }, [show]);

  useEffect(() => {
    setActiveTab(initialTab);
  }, [initialTab]);

  useEffect(() => {
    if (show && initialUrls) {
      setRawInput(initialUrls);
      setActiveTab('url-populator');
    }
  }, [show, initialUrls]);

  const saveProxySettings = async () => {
    setSaving(true);
    setError(null);
    setSuccessMessage(null);
    try {
      const res = await fetch('/api/user/settings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ...allSettings,
          burp_proxy_ip: burpProxyIP,
          burp_proxy_port: parseInt(burpProxyPort, 10),
        }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      setSuccessMessage('Burp Suite proxy settings saved.');
    } catch (err) {
      setError(`Could not save proxy settings: ${err.message}`);
    } finally {
      setSaving(false);
    }
  };

  const handleVerify = () => {
    setVerifyStatus(null);
    setError(null);
    const allUrls = parseDomainsFromInput(rawInput);
    const urlPattern =
      /^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*|\[[0-9a-fA-F:]+\])(:[0-9]+)?(\/.*)?$/;
    const validUrls = allUrls.filter((u) => urlPattern.test(u));
    if (validUrls.length === 0) {
      setVerifyStatus({ success: false, message: 'No valid URLs found. Check your input.' });
      setParsedDomains([]);
      return;
    }
    setParsedDomains(validUrls);
    setVerifyStatus({
      success: true,
      message: `Parsed ${formatCount(validUrls.length)} unique URLs.${
        allUrls.length > validUrls.length ? ` (${allUrls.length - validUrls.length} invalid removed)` : ''
      }`,
    });
  };

  const handlePopulateBurp = async () => {
    setError(null);
    setSuccessMessage(null);
    if (parsedDomains.length === 0) {
      setError('Verify your URL list first.');
      return;
    }
    const urls =
      protocol === 'Both'
        ? [...parsedDomains.map((u) => `https://${u}`), ...parsedDomains.map((u) => `http://${u}`)]
        : parsedDomains.map((u) => `${protocol}://${u}`);

    setPopulating(true);
    setProgress({ current: 0, total: urls.length });
    let successCount = 0;
    let errorCount = 0;

    try {
      for (let i = 0; i < urls.length; i += 1) {
        try {
          // eslint-disable-next-line no-await-in-loop
          const res = await fetch('/api/burpsuite/populate', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ urls: [urls[i]] }),
          });
          if (res.ok) successCount += 1;
          else errorCount += 1;
        } catch {
          errorCount += 1;
        }
        setProgress({ current: i + 1, total: urls.length });
      }
      setSuccessMessage(
        errorCount === 0
          ? `Sent ${formatCount(urls.length)} URLs through Burp Suite.`
          : `Populated ${formatCount(successCount)} succeeded, ${formatCount(errorCount)} failed of ${formatCount(urls.length)}.`
      );
    } catch (err) {
      setError(`Populate failed: ${err.message}`);
    } finally {
      setPopulating(false);
      setProgress({ current: 0, total: 0 });
    }
  };

  const handleApiSpecUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setError(null);
    setApiSpecFile(file);
    try {
      const text = await file.text();
      let spec;
      if (file.name.endsWith('.json')) spec = JSON.parse(text);
      else if (file.name.endsWith('.yaml') || file.name.endsWith('.yml')) spec = jsyaml.load(text);
      else throw new Error('Upload a JSON or YAML OpenAPI file.');
      setApiSpec(spec);
      const endpoints = parseOpenApiSpec(spec);
      setParsedEndpoints(endpoints);
      if (endpoints.length === 0) setError('No endpoints found in the OpenAPI specification.');
    } catch (err) {
      setError(`Could not parse OpenAPI spec: ${err.message}`);
      setApiSpecFile(null);
      setApiSpec(null);
      setParsedEndpoints([]);
    }
  };

  const processApiEndpoints = async (endpoints) => {
    setApiPopulating(true);
    setApiProgress({ current: 0, total: endpoints.length });
    let successCount = 0;
    let errorCount = 0;
    try {
      for (let i = 0; i < endpoints.length; i += 1) {
        const ep = endpoints[i];
        try {
          // eslint-disable-next-line no-await-in-loop
          const res = await fetch('/api/api-populator/process', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              method: ep.method,
              path: ep.path,
              baseUrl: ep.baseUrl,
              body: generateRequestBody(ep),
              apiKey,
              proxyIP: apiProxyIP,
              proxyPort: parseInt(apiProxyPort, 10),
              parameters: ep.parameters,
              manualInputValues: manualInputValues[ep.operationId] || {},
            }),
          });
          if (res.ok) successCount += 1;
          else errorCount += 1;
        } catch {
          errorCount += 1;
        }
        setApiProgress({ current: i + 1, total: endpoints.length });
      }
      setSuccessMessage(
        errorCount === 0
          ? `Processed ${formatCount(endpoints.length)} endpoints.`
          : `Processed ${formatCount(successCount)} succeeded, ${formatCount(errorCount)} failed of ${formatCount(endpoints.length)}.`
      );
    } catch (err) {
      setError(`Could not process API endpoints: ${err.message}`);
    } finally {
      setApiPopulating(false);
      setApiProgress({ current: 0, total: 0 });
    }
  };

  const handleProcessApiSpec = async () => {
    setError(null);
    setSuccessMessage(null);
    if (!apiSpec || parsedEndpoints.length === 0) {
      setError('Upload a valid OpenAPI specification first.');
      return;
    }
    const needing = [];
    for (const ep of parsedEndpoints) {
      const generatedBody = generateRequestBody(ep);
      if (needsManualInput(ep, generatedBody)) {
        const content = ep.requestBody.content;
        const contentType = Object.keys(content)[0];
        const schema = content[contentType]?.schema;
        const required = schema.required || [];
        const properties = schema.properties || {};
        const inputs = required
          .filter((key) => properties[key] && !properties[key].example && !properties[key].default)
          .map((key) => ({
            key,
            type: properties[key].type || 'string',
            description: properties[key].description || '',
            example: properties[key].example || '',
            enum: properties[key].enum || null,
            required: true,
          }));
        if (inputs.length > 0) needing.push({ endpoint: ep, inputs });
      }
    }
    if (needing.length > 0) {
      setManualInputsNeeded(needing);
      setShowManualInputModal(true);
      return;
    }
    await processApiEndpoints(parsedEndpoints);
  };

  const railItems = [
    { id: 'url-populator', label: 'URL populator' },
    { id: 'api-populator', label: 'API populator' },
  ];

  const urlPct = progress.total > 0 ? Math.round((progress.current / progress.total) * 100) : 0;
  const apiPct = apiProgress.total > 0 ? Math.round((apiProgress.current / apiProgress.total) * 100) : 0;

  return (
    <>
      <AppModal
        show={show}
        onHide={closeFn}
        size="xl"
        bodyFlush
        title="Tools and utilities"
        lead="Proxy population helpers using your Burp Suite integration."
        closeInFooter
        footerMeta="Each panel runs on its own"
      >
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
                      setError(null);
                      setSuccessMessage(null);
                    }}
                  >
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>

            <section className="af-a9-panel">
              {error && <Callout tone="danger" compact>{error}</Callout>}
              {successMessage && <Callout tone="success" compact>{successMessage}</Callout>}

              {activeTab === 'url-populator' && (
                <>
                  <PanelHead
                    title="URL populator"
                    lead="Sends a list of URLs through your Burp Suite proxy so it maps every one."
                    actions={
                      <Button
                        tier="primary"
                        size="sm"
                        busy={populating}
                        busyLabel="Populating…"
                        disabled={populating || parsedDomains.length === 0}
                        onClick={handlePopulateBurp}
                      >
                        Populate Burp
                      </Button>
                    }
                  />

                  <div className="af-a5-card">
                    <strong className="af-a5-card-title">Burp Suite proxy settings</strong>
                    <div className="af-a5-form-grid">
                      <div>
                        <Form.Label className="af-a5-hint mb-1">Proxy IP address</Form.Label>
                        <Form.Control
                          size="sm"
                          value={burpProxyIP}
                          onChange={(e) => setBurpProxyIP(e.target.value)}
                          placeholder="127.0.0.1"
                        />
                      </div>
                      <div>
                        <Form.Label className="af-a5-hint mb-1">Proxy port</Form.Label>
                        <Form.Control
                          size="sm"
                          type="number"
                          value={burpProxyPort}
                          onChange={(e) => setBurpProxyPort(e.target.value)}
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

                  <div className="af-a5-stack">
                    <Form.Label htmlFor="af-tools-urls" className="af-a5-muted mb-0">
                      URL list (newline or comma separated)
                    </Form.Label>
                    <Form.Control
                      id="af-tools-urls"
                      as="textarea"
                      rows={8}
                      className="af-mono"
                      value={rawInput}
                      onChange={(e) => {
                        setRawInput(e.target.value);
                        setVerifyStatus(null);
                        setParsedDomains([]);
                      }}
                      placeholder={'example.com/path?param=value\nhttps://another-example.com/endpoint'}
                    />
                    <div className="af-a5-inline">
                      <Button tier="secondary" size="sm" onClick={handleVerify}>
                        Verify list
                      </Button>
                      <Button
                        tier="link"
                        size="sm"
                        onClick={() => {
                          setRawInput('');
                          setVerifyStatus(null);
                          setParsedDomains([]);
                        }}
                      >
                        Clear
                      </Button>
                    </div>
                    {verifyStatus && (
                      <Callout tone={verifyStatus.success ? 'success' : 'warning'} compact>
                        {verifyStatus.message}
                      </Callout>
                    )}
                  </div>

                  {parsedDomains.length > 0 && (
                    <div className="af-a5-stack">
                      <strong className="af-a5-muted">
                        Parsed URLs ({formatCount(parsedDomains.length)})
                      </strong>
                      <pre className="af-a5-well" style={{ maxHeight: '12rem' }}>
                        {parsedDomains.join('\n')}
                      </pre>
                    </div>
                  )}

                  <SegmentedControl
                    label="Protocol"
                    value={protocol}
                    onChange={setProtocol}
                    options={[
                      { value: 'https', label: 'HTTPS' },
                      { value: 'http', label: 'HTTP' },
                      { value: 'Both', label: 'Both' },
                    ]}
                  />

                  {populating && progress.total > 0 && (
                    <div className="af-a5-stack">
                      <div className="af-a5-split-head af-a5-hint">
                        <span>
                          Sending {progress.current} of {progress.total} URLs
                        </span>
                        <span className="af-tabular">{urlPct}%</span>
                      </div>
                      <div className="af-progress-track">
                        <div className="af-progress-fill" style={{ width: `${urlPct}%` }} />
                      </div>
                    </div>
                  )}
                </>
              )}

              {activeTab === 'api-populator' && (
                <>
                  <PanelHead
                    title="API populator"
                    lead="Sends API endpoints from an OpenAPI spec through your proxy."
                    actions={
                      <Button
                        tier="primary"
                        size="sm"
                        busy={apiPopulating}
                        busyLabel="Processing…"
                        disabled={apiPopulating || !apiSpecFile}
                        onClick={handleProcessApiSpec}
                      >
                        Process
                      </Button>
                    }
                  />

                  <Callout tone="warning" compact>
                    Experimental utility. Review generated request payloads before running against sensitive environments.
                  </Callout>

                  <div className="af-a5-form-grid">
                    <div>
                      <Form.Label className="af-a5-hint mb-1">Proxy IP address</Form.Label>
                      <Form.Control
                        size="sm"
                        value={apiProxyIP}
                        onChange={(e) => setApiProxyIP(e.target.value)}
                      />
                    </div>
                    <div>
                      <Form.Label className="af-a5-hint mb-1">Proxy port</Form.Label>
                      <Form.Control
                        size="sm"
                        type="number"
                        value={apiProxyPort}
                        onChange={(e) => setApiProxyPort(e.target.value)}
                      />
                    </div>
                    <div>
                      <Form.Label className="af-a5-hint mb-1">API key (optional)</Form.Label>
                      <Form.Control
                        size="sm"
                        type="password"
                        autoComplete="off"
                        value={apiKey}
                        onChange={(e) => setApiKey(e.target.value)}
                      />
                    </div>
                  </div>

                  <div>
                    <Form.Label htmlFor="af-tools-spec" className="af-a5-muted mb-1">
                      OpenAPI specification (JSON or YAML)
                    </Form.Label>
                    <div className="af-a5-inline">
                      <Form.Control
                        id="af-tools-spec"
                        size="sm"
                        type="file"
                        accept=".json,.yaml,.yml"
                        onChange={handleApiSpecUpload}
                      />
                      {apiSpecFile && (
                        <Button
                          tier="link"
                          size="sm"
                          disabled={apiPopulating}
                          onClick={() => {
                            setApiSpecFile(null);
                            setApiSpec(null);
                            setParsedEndpoints([]);
                            setApiKey('');
                          }}
                        >
                          Clear
                        </Button>
                      )}
                    </div>
                  </div>

                  {parsedEndpoints.length > 0 && (
                    <div className="af-a5-stack">
                      <strong className="af-a5-muted">
                        Parsed endpoints ({formatCount(parsedEndpoints.length)})
                      </strong>
                      <pre className="af-a5-well" style={{ maxHeight: '14rem' }}>
                        {parsedEndpoints
                          .map((ep) => `${ep.method.toUpperCase()} ${ep.path}${ep.summary ? ` - ${ep.summary}` : ''}`)
                          .join('\n')}
                      </pre>
                    </div>
                  )}

                  {apiPopulating && apiProgress.total > 0 && (
                    <div className="af-a5-stack">
                      <div className="af-a5-split-head af-a5-hint">
                        <span>
                          Processing {apiProgress.current} of {apiProgress.total} endpoints
                        </span>
                        <span className="af-tabular">{apiPct}%</span>
                      </div>
                      <div className="af-progress-track">
                        <div className="af-progress-fill" style={{ width: `${apiPct}%` }} />
                      </div>
                    </div>
                  )}
                </>
              )}
            </section>
          </div>
        )}
      </AppModal>

      <AppModal
        show={showManualInputModal}
        onHide={() => setShowManualInputModal(false)}
        size="md"
        title="Manual input required"
        lead="Provide required parameters that have no default or example value in the OpenAPI spec."
        footerActions={
          <>
            <Button
              tier="primary"
              size="lg"
              onClick={() => {
                setShowManualInputModal(false);
                processApiEndpoints(parsedEndpoints);
              }}
            >
              Process with manual input
            </Button>
            <Button
              tier="link"
              size="lg"
              onClick={() => {
                setShowManualInputModal(false);
                setManualInputsNeeded([]);
                setManualInputValues({});
              }}
            >
              Cancel
            </Button>
          </>
        }
      >
        <div className="af-a5-stack">
          {manualInputsNeeded.map((item, idx) => (
            <div key={idx} className="af-a5-card">
              <div className="af-a5-inline">
                <span className="af-a5-tag af-mono">{item.endpoint.method.toUpperCase()}</span>
                <code className="af-mono">{item.endpoint.path}</code>
              </div>
              {item.inputs.map((input, inputIdx) => (
                <Form.Group key={inputIdx}>
                  <Form.Label className="af-a5-muted mb-1">{input.key}</Form.Label>
                  {input.description && <div className="af-a5-hint mb-1">{input.description}</div>}
                  {input.enum ? (
                    <Form.Select
                      size="sm"
                      value={manualInputValues[item.endpoint.operationId]?.[input.key] || ''}
                      onChange={(e) =>
                        setManualInputValues((prev) => ({
                          ...prev,
                          [item.endpoint.operationId]: {
                            ...(prev[item.endpoint.operationId] || {}),
                            [input.key]: e.target.value,
                          },
                        }))
                      }
                    >
                      <option value="">Select {input.key}</option>
                      {input.enum.map((opt) => (
                        <option key={opt} value={opt}>{opt}</option>
                      ))}
                    </Form.Select>
                  ) : input.type === 'boolean' ? (
                    <Form.Check
                      type="checkbox"
                      checked={Boolean(manualInputValues[item.endpoint.operationId]?.[input.key])}
                      onChange={(e) =>
                        setManualInputValues((prev) => ({
                          ...prev,
                          [item.endpoint.operationId]: {
                            ...(prev[item.endpoint.operationId] || {}),
                            [input.key]: e.target.checked,
                          },
                        }))
                      }
                      label={input.key}
                    />
                  ) : (
                    <Form.Control
                      size="sm"
                      type={input.type === 'number' || input.type === 'integer' ? 'number' : 'text'}
                      placeholder={`Enter ${input.key}`}
                      value={manualInputValues[item.endpoint.operationId]?.[input.key] || ''}
                      onChange={(e) =>
                        setManualInputValues((prev) => ({
                          ...prev,
                          [item.endpoint.operationId]: {
                            ...(prev[item.endpoint.operationId] || {}),
                            [input.key]:
                              input.type === 'number' || input.type === 'integer'
                                ? parseFloat(e.target.value)
                                : e.target.value,
                          },
                        }))
                      }
                    />
                  )}
                </Form.Group>
              ))}
            </div>
          ))}
        </div>
      </AppModal>
    </>
  );
}
