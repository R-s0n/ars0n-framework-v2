import React, { useEffect, useState } from 'react';
import { Form } from 'react-bootstrap';
import { AppModal, Button, Callout, SegmentedControl } from '../components/ui';

const EXAMPLE = [
  'POST /cookieless/verify HTTP/1.1',
  'Host: dev-partner-auth.contoso.example',
  'Content-Type: application/json',
  '',
  '{"email":"a@b.test","device_id":"1234"}',
].join('\n');

export default function AddAttackVectorModal({ show, handleClose, onHide, activeTarget, onAdded }) {
  const closeFn = onHide || handleClose;

  const [mode, setMode] = useState('raw');
  const [raw, setRaw] = useState('');
  const [scheme, setScheme] = useState('');
  const [method, setMethod] = useState('GET');
  const [url, setUrl] = useState('');
  const [insertionPoint, setInsertionPoint] = useState('');
  const [parameters, setParameters] = useState('');
  const [fragment, setFragment] = useState('');
  const [notes, setNotes] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);

  useEffect(() => {
    if (!show) return;
    setError('');
    setResult(null);
  }, [show]);

  const submit = async () => {
    if (!activeTarget) return;
    setBusy(true);
    setError('');
    setResult(null);
    try {
      const body =
        mode === 'raw'
          ? { raw_request: raw, scheme, insertion_point: insertionPoint, notes }
          : {
              method,
              url,
              insertion_point: insertionPoint,
              parameters: parameters
                .split(',')
                .map((p) => p.trim())
                .filter(Boolean),
              fragment,
              notes,
            };
      const res = await fetch(`/api/attack-vectors/${activeTarget.id}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.message || 'That could not be added as an attack vector.');
        return;
      }
      setResult(data);
      setRaw('');
      setUrl('');
      setParameters('');
      setFragment('');
      onAdded?.();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  // The place and the notes stay after a vector was added, to be used for the next one.
  const dirty = [raw, url, parameters, fragment, ...(result ? [] : [insertionPoint, notes])]
    .some((text) => text.trim() !== '');
  const canSubmit = Boolean(activeTarget) && (mode === 'raw' ? Boolean(raw.trim()) : Boolean(url.trim()));

  return (
    <AppModal
      show={show}
      onHide={closeFn}
      size="md"
      title="Add an attack vector"
      lead="A vector is one request carrying user-controlled input and the place a payload goes."
      dirty={dirty}
      footerActions={({ requestClose }) => (
        <>
          <Button
            tier="primary"
            size="lg"
            busy={busy}
            busyLabel="Adding…"
            disabled={busy || !canSubmit}
            onClick={submit}
          >
            Add vector
          </Button>
          <Button tier="link" size="lg" disabled={busy} onClick={requestClose}>
            Cancel
          </Button>
        </>
      )}
    >
      <div className="af-form-stack">
        <SegmentedControl
          label="Input mode"
          value={mode}
          onChange={setMode}
          options={[
            { value: 'raw', label: 'Paste a request' },
            { value: 'form', label: 'Fill in the parts' },
          ]}
        />

        {result && (
          <Callout tone="success" compact>
            {result.summary}
            {result.vectors > 1 && (
              <div className="mt-1">
                The request carried parameters in more than one place, creating {result.vectors} vectors.
              </div>
            )}
          </Callout>
        )}

        {mode === 'raw' ? (
          <div>
            <Form.Label htmlFor="af-aav-raw" className="af-a5-muted mb-1">
              Raw HTTP request
            </Form.Label>
            <Form.Control
              id="af-aav-raw"
              as="textarea"
              rows={10}
              className="af-mono"
              placeholder={EXAMPLE}
              value={raw}
              onChange={(e) => setRaw(e.target.value)}
            />
            <div className="af-a5-hint mt-1">
              The Host header sets the host. Query string, body, and cookies are parsed for parameter names.
            </div>
            <Form.Label htmlFor="af-aav-scheme" className="af-a5-muted mb-1 mt-2">Send it over</Form.Label>
            <Form.Select
              id="af-aav-scheme"
              size="sm"
              value={scheme}
              onChange={(e) => setScheme(e.target.value)}
            >
              <option value="">Same as the target</option>
              <option value="https">https</option>
              <option value="http">http</option>
            </Form.Select>
          </div>
        ) : (
          <div className="af-a5-stack">
            <div className="af-a5-form-grid">
              <div>
                <Form.Label htmlFor="af-aav-method" className="af-a5-muted mb-1">Verb</Form.Label>
                <Form.Select
                  id="af-aav-method"
                  size="sm"
                  value={method}
                  onChange={(e) => setMethod(e.target.value)}
                >
                  {['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].map((m) => (
                    <option key={m} value={m}>{m}</option>
                  ))}
                </Form.Select>
              </div>
              <div style={{ gridColumn: 'span 2' }}>
                <Form.Label htmlFor="af-aav-url" className="af-a5-muted mb-1">URL</Form.Label>
                <Form.Control
                  id="af-aav-url"
                  size="sm"
                  placeholder="https://host/path?a=1"
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                />
              </div>
            </div>

            <div>
              <Form.Label htmlFor="af-aav-params" className="af-a5-muted mb-1">Parameters</Form.Label>
              <Form.Control
                id="af-aav-params"
                size="sm"
                placeholder="Comma separated, e.g. id, redirect_uri"
                value={parameters}
                onChange={(e) => setParameters(e.target.value)}
              />
              <div className="af-a5-hint mt-1">
                Leave empty to read parameters from the URL query string.
              </div>
            </div>

            {insertionPoint === 'fragment' && (
              <div>
                <Form.Label htmlFor="af-aav-frag" className="af-a5-muted mb-1">Fragment</Form.Label>
                <Form.Control
                  id="af-aav-frag"
                  size="sm"
                  placeholder="/billing, or access_token=...&token_type=..."
                  value={fragment}
                  onChange={(e) => setFragment(e.target.value)}
                />
                <div className="af-a5-hint mt-1">
                  The part after #, as held by the browser.
                </div>
              </div>
            )}
          </div>
        )}

        <div className="af-a5-form-grid">
          <div>
            <Form.Label htmlFor="af-aav-ip" className="af-a5-muted mb-1">Insertion point</Form.Label>
            <Form.Select
              id="af-aav-ip"
              size="sm"
              value={insertionPoint}
              onChange={(e) => setInsertionPoint(e.target.value)}
            >
              <option value="">{mode === 'raw' ? 'Every place it carries one' : 'Choose one'}</option>
              {['query', 'body', 'header', 'cookie', 'path', 'fragment'].map((p) => (
                <option key={p} value={p}>{p}</option>
              ))}
            </Form.Select>
          </div>
          <div>
            <Form.Label htmlFor="af-aav-note" className="af-a5-muted mb-1">Note</Form.Label>
            <Form.Control
              id="af-aav-note"
              size="sm"
              placeholder="Why this is worth testing"
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
            />
          </div>
        </div>

        {error && <Callout tone="danger" compact>{error}</Callout>}
      </div>
    </AppModal>
  );
}
