import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Form } from 'react-bootstrap';
import {
  AppModal,
  Button,
  Callout,
  EmptyState,
  InlineConfirm,
  LoadingState,
  MasterDetail,
  PanelHead,
  useTypedForm,
} from '../components/ui';
import { formatCount, matchesQuery } from '../utils/formatters';

const CATEGORIES = [
  { value: 'register', label: 'Register' },
  { value: 'login', label: 'Login' },
  { value: 'mfa_otp', label: 'MFA/OTP' },
  { value: 'magic_link', label: 'Magic link' },
  { value: 'reset', label: 'Reset' },
];

const CATEGORY_LABELS = CATEGORIES.reduce((acc, c) => ({ ...acc, [c.value]: c.label }), {});

const INTERACTION_TYPES = [
  { value: 'otp', label: 'A code I enter (OTP / SMS / email)' },
  { value: 'password', label: 'A password I enter' },
  { value: 'totp', label: 'Authenticator (auto-generate from a secret)' },
  { value: 'approve', label: 'Approve on my device (push / 2FA)' },
  { value: 'magic_link', label: 'A magic link I click' },
];

function interactionType(inter) {
  if (!inter || !inter.kind || inter.kind === 'none') return 'none';
  if (inter.kind === 'action') return inter.action_kind === 'magic_link' ? 'magic_link' : 'approve';
  if (inter.kind === 'totp_auto') return 'totp';
  if (inter.kind === 'input') {
    if (inter.input_kind === 'totp') return 'totp';
    if (inter.input_kind === 'password') return 'password';
    if (inter.input_kind === 'url') return 'magic_link';
  }
  return 'otp';
}

function buildInteraction(type, prev = {}) {
  switch (type) {
    case 'otp':
      return { kind: 'input', input_kind: 'otp', var_name: prev.var_name || 'mfa_code', prompt: prev.prompt || 'Enter the 6-digit code' };
    case 'password':
      return { kind: 'input', input_kind: 'password', var_name: prev.var_name || 'password', prompt: prev.prompt || 'Enter the password' };
    case 'totp':
      return {
        kind: (prev.totp_secret || '').trim() ? 'totp_auto' : 'input',
        input_kind: 'totp',
        var_name: prev.var_name || 'mfa_code',
        prompt: prev.prompt || 'Enter the 6-digit code from your authenticator',
        totp_secret: prev.totp_secret || '',
      };
    case 'approve':
      return { kind: 'action', action_kind: 'approve', prompt: prev.prompt || 'Approve the push notification on your device, then Continue' };
    case 'magic_link':
      return { kind: 'action', action_kind: 'magic_link', input_kind: 'url', var_name: prev.var_name || 'link_url', prompt: prev.prompt || 'Click the emailed link and paste the URL you land on' };
    default:
      return null;
  }
}

const AUTH_TYPES = [
  { value: '', label: '(none)' },
  { value: 'password', label: 'Username / Password' },
  { value: 'magic_link', label: 'Magic link' },
  { value: 'otp', label: 'Email / SMS OTP' },
  { value: 'oauth', label: 'OAuth 2.0' },
  { value: 'oidc', label: 'OpenID Connect' },
  { value: 'saml', label: 'SAML SSO' },
  { value: 'jwt', label: 'JWT / Bearer' },
  { value: 'api_key', label: 'API key' },
  { value: 'session_cookie', label: 'Session cookie' },
  { value: 'mfa', label: 'MFA / 2FA' },
];

const RAW_PLACEHOLDER = `POST /api/login HTTP/1.1
Host: example.com
Content-Type: application/json

{"username":"user","password":"pass"}

or paste a curl command copied from devtools`;

const REQUEST_LINE_RE = /^([A-Za-z]+)\s+((?:\/|\*|https?:\/\/)\S*)(?:\s+(HTTP\/[\d.]+))?$/;

const VALUE_FLAGS = new Set([
  '-o', '--output', '-x', '--proxy', '-m', '--max-time', '--connect-timeout', '-w', '--write-out',
  '-T', '--upload-file', '--cert', '--key', '--resolve', '--retry', '-D', '--dump-header',
  '--cacert', '--capath', '-E', '--interface', '--limit-rate',
  '--proto', '--max-redirs', '--cookie-jar', '-c',
]);

function buildMultipartBody(formParts) {
  const boundary = '----ars0nAuthFlowBoundary' + Math.random().toString(36).slice(2);
  const chunks = [];
  formParts.forEach((part) => {
    const eq = part.indexOf('=');
    if (eq < 0) return;
    const name = part.slice(0, eq);
    let value = part.slice(eq + 1);
    let filename = '';
    if (value.startsWith('@') || value.startsWith('<')) {
      const ref = value.slice(1).split(';')[0];
      filename = ref.split(/[\\/]/).pop() || ref;
      value = '';
    }
    let disp = `Content-Disposition: form-data; name="${name}"`;
    if (filename) disp += `; filename="${filename}"`;
    chunks.push(`--${boundary}\r\n${disp}\r\n\r\n${value}\r\n`);
  });
  return { body: chunks.join('') + `--${boundary}--\r\n`, boundary };
}

function byteLength(text) {
  return new TextEncoder().encode(text || '').length;
}

function tokenizeCurl(input) {
  const text = String(input || '').replace(/\\[ \t]*\r?\n/g, ' ').replace(/\r/g, '');
  const out = [];
  let current = '';
  let quote = null;
  let quoted = false;

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (quote) {
      if (ch === '\\' && quote === '"' && i + 1 < text.length) {
        current += text[i + 1];
        i += 1;
        continue;
      }
      if (ch === quote) { quote = null; continue; }
      current += ch;
      continue;
    }
    if (ch === '"' || ch === "'") { quote = ch; quoted = true; continue; }
    if (/\s/.test(ch)) {
      if (current || quoted) { out.push(current); current = ''; quoted = false; }
      continue;
    }
    if (ch === '\\' && i + 1 < text.length && /\s/.test(text[i + 1])) continue;
    current += ch;
  }
  if (current || quoted) out.push(current);
  return out;
}

function looksLikeUrl(token) {
  if (!token) return false;
  if (/^https?:\/\//i.test(token)) return true;
  return /^[\w.-]+\.[a-z]{2,}(?::\d+)?(?:[/?#]|$)/i.test(token);
}

function curlToRaw(input) {
  const argv = tokenizeCurl(input);
  let i = 0;
  if (argv.length && /^curl(\.exe)?$/i.test(argv[0])) i = 1;

  let method = '';
  let url = '';
  const headerArgs = [];
  const cookieArgs = [];
  const bodyParts = [];
  const formParts = [];

  for (; i < argv.length; i += 1) {
    let token = argv[i];
    let inlineValue = null;
    if (token.startsWith('--') && token.includes('=')) {
      const eq = token.indexOf('=');
      inlineValue = token.slice(eq + 1);
      token = token.slice(0, eq);
    }
    const value = () => {
      if (inlineValue !== null) return inlineValue;
      i += 1;
      return i < argv.length ? argv[i] : '';
    };

    if (token === '-X' || token === '--request') {
      method = value().toUpperCase();
    } else if (token === '-H' || token === '--header') {
      headerArgs.push(value());
    } else if (
      token === '-d' || token === '--data' || token === '--data-raw' ||
      token === '--data-binary' || token === '--data-ascii'
    ) {
      bodyParts.push(value());
    } else if (token === '--data-urlencode') {
      const raw = value();
      const eq = raw.indexOf('=');
      bodyParts.push(
        eq > 0
          ? `${raw.slice(0, eq)}=${encodeURIComponent(raw.slice(eq + 1))}`
          : encodeURIComponent(raw)
      );
    } else if (token === '--url') {
      url = value();
    } else if (token === '-F' || token === '--form' || token === '--form-string') {
      formParts.push(value());
    } else if (token === '-b' || token === '--cookie') {
      cookieArgs.push(value());
    } else if (token === '-A' || token === '--user-agent') {
      headerArgs.push(`User-Agent: ${value()}`);
    } else if (token === '-e' || token === '--referer') {
      headerArgs.push(`Referer: ${value()}`);
    } else if (token === '-u' || token === '--user') {
      headerArgs.push(`Authorization: Basic ${btoa(value())}`);
    } else if (VALUE_FLAGS.has(token)) {
      value();
    } else if (token.startsWith('-')) {
      // Ignore presentational flags
    } else if (!url && looksLikeUrl(token)) {
      url = token;
    }
  }

  if (!url) throw new Error('no URL found in the curl command');
  if (!/^https?:\/\//i.test(url)) url = `https://${url}`;

  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error(`could not parse the URL ${url}`);
  }

  let body = bodyParts.join('&');
  let multipartContentType = '';
  if (!body && formParts.length) {
    const built = buildMultipartBody(formParts);
    body = built.body;
    multipartContentType = `multipart/form-data; boundary=${built.boundary}`;
  }
  if (!method) method = body ? 'POST' : 'GET';

  const cookies = cookieArgs.filter(Boolean);
  const headers = [];
  let hasContentType = false;
  headerArgs.forEach((h) => {
    const eq = h.indexOf(':');
    if (eq < 0) return;
    const name = h.slice(0, eq).trim();
    const lower = name.toLowerCase();
    if (lower === 'host' || lower === 'content-length' || lower === 'accept-encoding') return;
    if (lower === 'cookie') { cookies.push(h.slice(eq + 1).trim()); return; }
    if (lower === 'content-type') hasContentType = true;
    headers.push(`${name}: ${h.slice(eq + 1).trim()}`);
  });

  if (cookies.length) headers.push(`Cookie: ${cookies.join('; ')}`);
  if (body && !hasContentType) {
    headers.push(`Content-Type: ${multipartContentType || 'application/x-www-form-urlencoded'}`);
  }
  if (body) headers.push(`Content-Length: ${byteLength(body)}`);

  const target = `${parsed.pathname || '/'}${parsed.search || ''}`;
  const lines = [`${method} ${target} HTTP/1.1`, `Host: ${parsed.host}`, ...headers];
  return `${lines.join('\n')}\n\n${body}`;
}

function splitRaw(text) {
  const lines = String(text || '').replace(/\r\n/g, '\n').split('\n');
  const requestLine = (lines.shift() || '').trim();
  const headers = [];
  let idx = 0;
  while (idx < lines.length && lines[idx].trim() !== '') {
    headers.push(lines[idx]);
    idx += 1;
  }
  const body = lines.slice(idx + 1).join('\n');
  return { requestLine, headers, body };
}

function detectFormat(text) {
  const trimmed = String(text || '').trim();
  if (!trimmed) return 'empty';
  if (/^curl(\.exe)?\b/i.test(trimmed)) return 'curl';
  const first = trimmed.split('\n')[0].trim();
  if (REQUEST_LINE_RE.test(first)) return 'raw';
  return 'unknown';
}

function normalizeRaw(text) {
  const { requestLine, headers, body } = splitRaw(text);
  const match = REQUEST_LINE_RE.exec(requestLine);
  if (!match) throw new Error(`request line is not "METHOD /path HTTP/1.1": ${requestLine}`);

  const fixedLine = `${match[1].toUpperCase()} ${match[2]} ${match[3] || 'HTTP/1.1'}`;
  const kept = headers.filter((h) => !/^(content-length|accept-encoding):/i.test(h));
  const chunked = headers.some((h) => /^transfer-encoding:/i.test(h));
  if (body.length > 0 && !chunked) kept.push(`Content-Length: ${byteLength(body)}`);

  return `${[fixedLine, ...kept].join('\n')}\n\n${body}`;
}

function lintRaw(text) {
  const notes = [];
  if (detectFormat(text) !== 'raw') return notes;
  const { requestLine, headers, body } = splitRaw(text);
  const match = REQUEST_LINE_RE.exec(requestLine);
  if (match && !match[3]) notes.push('No HTTP version on the request line; HTTP/1.1 will be added.');
  if (
    body.length > 0 &&
    !headers.some((h) => /^content-length:/i.test(h)) &&
    !headers.some((h) => /^transfer-encoding:/i.test(h))
  ) {
    notes.push('Body with no Content-Length; one will be added so the body is actually sent.');
  }
  if (!headers.some((h) => /^host:/i.test(h))) {
    notes.push('No Host header; the flow base URL decides where this is sent.');
  }
  return notes;
}

function toRawRequest(text) {
  return detectFormat(text) === 'curl' ? curlToRaw(text) : normalizeRaw(text);
}

const NEW_FLOW_KEY = '__new__';

export default function ManualAuthFlowModal({ show, handleClose, onHide, scopeTargetId, scopeTargetUrl }) {
  const closeFn = onHide || handleClose;

  const [flows, setFlows] = useState([]);
  const [searchQuery, setSearchQuery] = useState('');
  const [loadingFlows, setLoadingFlows] = useState(false);
  const [editingId, setEditingId] = useState(null);
  const [form, setForm, { dirty: formDirty, load: loadForm, revert: revertForm }] = useTypedForm({ name: '', category: 'login', base_url: '', description: '', auth_type: '' });
  const [steps, setSteps, { dirty: stepsDirty, load: loadSteps, revert: revertSteps }] = useTypedForm([]);
  const [removedStepIds, setRemovedStepIds] = useState([]);
  const [replayOnSave, setReplayOnSave] = useState(false);
  const [previewKey, setPreviewKey] = useState(null);
  const [pendingDeleteFlow, setPendingDeleteFlow] = useState(null);
  const [deleting, setDeleting] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const keyCounter = useRef(0);
  const newStep = useCallback((overrides = {}) => {
    keyCounter.current += 1;
    return { key: `s${keyCounter.current}`, id: null, name: '', text: '', ...overrides };
  }, []);

  const resetToNew = useCallback(() => {
    setEditingId(null);
    loadForm({ name: '', category: 'login', base_url: scopeTargetUrl || '', description: '', auth_type: '' });
    loadSteps([newStep()]);
    setRemovedStepIds([]);
    setPreviewKey(null);
    setPendingDeleteFlow(null);
    setError('');
  }, [scopeTargetUrl, newStep, loadForm, loadSteps]);

  const fetchFlows = useCallback(async () => {
    if (!scopeTargetId) return;
    setLoadingFlows(true);
    try {
      const res = await fetch(`/api/auth-flows/${scopeTargetId}`);
      const data = res.ok ? await res.json() : [];
      setFlows(Array.isArray(data) ? data : []);
      if (!res.ok) setError(`Could not load existing flows (${res.status}).`);
    } catch (e) {
      setError(`Could not reach the framework: ${e.message}`);
    } finally {
      setLoadingFlows(false);
    }
  }, [scopeTargetId]);

  useEffect(() => {
    if (!show) return;
    fetchFlows();
    resetToNew();
    setNotice('');
    setSearchQuery('');
  }, [show, fetchFlows, resetToNew]);

  const loadFlowForEdit = async (flow) => {
    setError('');
    setNotice('');
    setPendingDeleteFlow(null);
    setEditingId(flow.id);
    loadForm({
      name: flow.name || '',
      category: flow.category || 'login',
      base_url: flow.base_url || '',
      description: flow.description || '',
      auth_type: flow.auth_type || '',
    });
    setRemovedStepIds([]);
    setPreviewKey(null);
    try {
      const res = await fetch(`/api/auth-flows/flow/${flow.id}/steps`);
      const data = res.ok ? await res.json() : [];
      const list = Array.isArray(data) ? data : [];
      loadSteps(
        list.length
          ? list.map((s) =>
              newStep({
                id: s.id,
                name: s.name || '',
                text: s.raw_request || '',
                interaction: s.interaction || null,
                suggested: s.suggested_interaction || null,
              })
            )
          : [newStep()]
      );
    } catch (e) {
      loadSteps([newStep()]);
      setError(`Could not load the flow steps: ${e.message}`);
    }
  };

  const updateStep = (key, patch) => {
    setSteps((prev) => prev.map((s) => (s.key === key ? { ...s, ...patch } : s)));
  };

  const moveStep = (index, delta) => {
    setSteps((prev) => {
      const target = index + delta;
      if (target < 0 || target >= prev.length) return prev;
      const next = [...prev];
      const [moved] = next.splice(index, 1);
      next.splice(target, 0, moved);
      return next;
    });
  };

  const removeStep = (key) => {
    setSteps((prev) => {
      const victim = prev.find((s) => s.key === key);
      if (victim && victim.id) setRemovedStepIds((ids) => [...ids, victim.id]);
      const next = prev.filter((s) => s.key !== key);
      return next.length ? next : [newStep()];
    });
    if (previewKey === key) setPreviewKey(null);
  };

  const confirmDeleteFlow = async () => {
    if (!pendingDeleteFlow) return;
    setDeleting(true);
    try {
      const res = await fetch(`/api/auth-flows/flow/${pendingDeleteFlow.id}`, { method: 'DELETE' });
      if (!res.ok) {
        setError(`Could not delete the flow (${res.status}).`);
        return;
      }
      if (editingId === pendingDeleteFlow.id) resetToNew();
      setPendingDeleteFlow(null);
      await fetchFlows();
      setNotice('Flow deleted.');
    } catch (e) {
      setError(`Could not delete the flow: ${e.message}`);
    } finally {
      setDeleting(false);
    }
  };

  const save = async () => {
    if (!scopeTargetId) return false;
    setError('');
    setNotice('');

    if (!form.name.trim()) { setError('Give the flow a name.'); return false; }
    const filled = steps.filter((s) => s.text.trim());
    if (filled.length === 0) { setError('Add at least one step with a request in it.'); return false; }

    const converted = [];
    for (let i = 0; i < filled.length; i += 1) {
      try {
        converted.push({ ...filled[i], raw: toRawRequest(filled[i].text) });
      } catch (e) {
        setError(`Step ${i + 1} could not be converted: ${e.message}`);
        return false;
      }
    }

    setSaving(true);
    try {
      let flowId = editingId;
      const payload = {
        category: form.category,
        name: form.name.trim(),
        description: form.description,
        auth_type: form.auth_type,
        base_url: form.base_url.trim(),
      };

      if (flowId) {
        const res = await fetch(`/api/auth-flows/flow/${flowId}`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        if (!res.ok) { setError((await res.text()) || `Could not update the flow (${res.status}).`); return false; }
      } else {
        const res = await fetch(`/api/auth-flows/${scopeTargetId}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        if (!res.ok) { setError((await res.text()) || `Could not create the flow (${res.status}).`); return false; }
        const created = await res.json();
        flowId = created.id;
        setEditingId(flowId);
      }

      const emptiedIds = steps.filter((s) => s.id && !s.text.trim()).map((s) => s.id);
      const toDelete = [...new Set([...removedStepIds, ...emptiedIds])];

      const failures = [];
      for (const id of toDelete) {
        const res = await fetch(`/api/auth-flows/steps/${id}`, { method: 'DELETE' });
        if (!res.ok && res.status !== 404) failures.push(`delete a step: ${(await res.text()) || res.status}`);
      }

      const newIds = {};
      let savedCount = 0;
      for (let i = 0; i < converted.length; i += 1) {
        const step = converted[i];
        const order = i + 1;
        // Left out until somebody answers. Kind "none" is an answer: this step needs nothing.
        const interaction = step.interaction || undefined;
        if (step.id) {
          const res = await fetch(`/api/auth-flows/steps/${step.id}`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name: step.name, raw_request: step.raw, step_order: order, interaction }),
          });
          if (res.ok) savedCount += 1;
          else failures.push(`step ${order}: ${(await res.text()) || res.status}`);
        } else {
          const res = await fetch(`/api/auth-flows/flow/${flowId}/steps`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name: step.name, raw_request: step.raw, replay: replayOnSave, interaction }),
          });
          if (!res.ok) { failures.push(`step ${order}: ${(await res.text()) || res.status}`); continue; }
          savedCount += 1;
          const createdStep = await res.json();
          if (createdStep && createdStep.id) {
            if (step.key) newIds[step.key] = createdStep.id;
            if (createdStep.step_order !== order) {
              await fetch(`/api/auth-flows/steps/${createdStep.id}`, {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ step_order: order }),
              });
            }
          }
        }
      }

      if (Object.keys(newIds).length) {
        setSteps((prev) => prev.map((s) => (newIds[s.key] ? { ...s, id: newIds[s.key] } : s)));
      }

      await fetchFlows();
      if (failures.length) {
        setError(`Saved ${savedCount} of ${converted.length} steps. ${failures.length} failed: ${failures.join('; ')}`);
        return false;
      }
      await loadFlowForEdit({ id: flowId, ...payload });
      setNotice(`Saved ${savedCount} ${savedCount === 1 ? 'step' : 'steps'}.${replayOnSave ? ' Each new step was sent as it was saved.' : ''}`);
      return true;
    } catch (e) {
      setError(`Save failed: ${e.message}`);
      return false;
    } finally {
      setSaving(false);
    }
  };

  const filteredFlows = useMemo(() => {
    const q = searchQuery.trim();
    const base = q
      ? flows.filter((f) => matchesQuery(`${f.name || ''} ${f.category || ''} ${f.auth_type || ''}`, q))
      : flows;
    if (editingId === null) {
      return [{ id: NEW_FLOW_KEY, name: form.name.trim() || 'New flow', category: form.category, step_count: steps.length, isDraft: true }, ...base];
    }
    return base;
  }, [flows, searchQuery, editingId, form.name, form.category, steps.length]);

  const currentFlowObj = useMemo(
    () => (editingId ? flows.find((f) => f.id === editingId) || { id: editingId, name: form.name } : null),
    [flows, editingId, form.name]
  );

  const previewStep = steps.find((s) => s.key === previewKey) || null;
  let previewText = '';
  if (previewStep) {
    try {
      previewText = toRawRequest(previewStep.text);
    } catch (e) {
      previewText = `Could not convert this step: ${e.message}`;
    }
  }

  const dirty = formDirty || stepsDirty;
  const saveBlockedReason = form.name.trim() === '' || !steps.some((s) => s.text.trim())
    ? 'Give the flow a name and one step with a request to save it.'
    : null;
  const footerMeta = `${formatCount(flows.length)} ${flows.length === 1 ? 'flow' : 'flows'} \u00b7 Steps are stored as raw HTTP`;

  return (
    <AppModal
      show={show}
      onHide={closeFn}
      size="xl"
      bodyFlush
      title="Manual auth flows"
      lead={scopeTargetUrl || 'Author or edit authentication flows step by step'}
      headerActions={
        <Button
          tier="icon"
          size="sm"
          icon="bi-arrow-clockwise"
          aria-label="Refresh flows"
          disabled={loadingFlows}
          onClick={fetchFlows}
        />
      }
      closeInFooter
      footerMeta={footerMeta}
      dirty={dirty}
      onSaveFromGuard={save}
      guardBlockedReason={saveBlockedReason}
    >
      {!scopeTargetId ? (
        <div className="af-md-empty-wrap">
          <EmptyState title="No scope target selected" description="Select a scope target first." />
        </div>
      ) : loadingFlows && flows.length === 0 ? (
        <div className="af-md-empty-wrap">
          <LoadingState label="Loading auth flows…" />
        </div>
      ) : (
        <MasterDetail
          items={filteredFlows}
          itemKey={(f) => String(f.id)}
          selectedKey={editingId === null ? NEW_FLOW_KEY : String(editingId)}
          onSelect={(key, item) => {
            if (key === NEW_FLOW_KEY) {
              resetToNew();
            } else {
              loadFlowForEdit(item);
            }
          }}
          dirty={dirty}
          onSaveBeforeSwitch={save}
          onDiscardBeforeSwitch={() => {
            revertForm();
            revertSteps();
            setRemovedStepIds([]);
          }}
          guardBlockedReason={saveBlockedReason}
          listAriaLabel="Auth flows"
          listHead={{
            title: 'Flows',
            count: flows.length,
            createLabel: 'New flow',
            onCreate: resetToNew,
            emptyText: 'No auth flows yet.',
          }}
          filter={{
            query: searchQuery,
            onQueryChange: setSearchQuery,
            placeholder: 'Filter flows\u2026',
            total: flows.length,
            shown: filteredFlows.filter((f) => !f.isDraft).length,
          }}
          renderItem={(f) => (
            <>
              <div className="af-md-item-title-row">
                <span className="af-md-item-title">{f.name}</span>
                {f.isDraft ? (
                  <span className="af-a5-tag is-info">Draft</span>
                ) : (
                  <span className="af-a5-tag af-tabular">{f.step_count || 0}</span>
                )}
              </div>
              <span className="af-md-item-meta">
                {CATEGORY_LABELS[f.category] || f.category}
                {f.auth_type ? ` \u00b7 ${f.auth_type}` : ''}
              </span>
            </>
          )}
          detail={
            <div className="af-a5-stack">
              <PanelHead
                title={editingId ? (form.name || 'Edit flow') : 'New flow'}
                lead="Steps are stored as raw HTTP. Curl commands are converted before saving."
                actions={
                  <>
                    <Button
                      tier="primary"
                      size="sm"
                      busy={saving}
                      busyLabel="Saving…"
                      disabled={saving || !scopeTargetId}
                      onClick={save}
                    >
                      Save flow
                    </Button>
                    {currentFlowObj && (
                      <Button
                        tier="secondary"
                        size="sm"
                        disabled={saving || deleting}
                        onClick={() => setPendingDeleteFlow(currentFlowObj)}
                      >
                        Delete
                      </Button>
                    )}
                  </>
                }
              />

              {error && <Callout tone="danger" compact>{error}</Callout>}
              {notice && <Callout tone="info" compact>{notice}</Callout>}

              <InlineConfirm
                open={Boolean(pendingDeleteFlow)}
                tone="danger"
                title={pendingDeleteFlow ? `Delete "${pendingDeleteFlow.name || 'this flow'}"?` : ''}
                body="This can't be undone. Every step in this auth flow is deleted too."
                confirmLabel="Delete flow"
                pending={deleting}
                pendingLabel="Deleting…"
                onCancel={() => {
                  if (deleting) return;
                  setPendingDeleteFlow(null);
                }}
                onConfirm={confirmDeleteFlow}
              />

              <div className="af-a5-form-grid">
                <div>
                  <Form.Label htmlFor="af-maf-name" className="af-a5-muted mb-1">Flow name</Form.Label>
                  <Form.Control
                    id="af-maf-name"
                    size="sm"
                    value={form.name}
                    onChange={(e) => setForm({ ...form, name: e.target.value })}
                    placeholder="Password login"
                  />
                </div>
                <div>
                  <Form.Label htmlFor="af-maf-category" className="af-a5-muted mb-1">Category</Form.Label>
                  <Form.Select
                    id="af-maf-category"
                    size="sm"
                    value={form.category}
                    onChange={(e) => setForm({ ...form, category: e.target.value })}
                  >
                    {CATEGORIES.map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
                  </Form.Select>
                </div>
                <div>
                  <Form.Label htmlFor="af-maf-authtype" className="af-a5-muted mb-1">Auth type</Form.Label>
                  <Form.Select
                    id="af-maf-authtype"
                    size="sm"
                    value={form.auth_type}
                    onChange={(e) => setForm({ ...form, auth_type: e.target.value })}
                  >
                    {AUTH_TYPES.map((t) => <option key={t.value} value={t.value}>{t.label}</option>)}
                  </Form.Select>
                </div>
                <div>
                  <Form.Label htmlFor="af-maf-baseurl" className="af-a5-muted mb-1">Base URL</Form.Label>
                  <Form.Control
                    id="af-maf-baseurl"
                    size="sm"
                    value={form.base_url}
                    onChange={(e) => setForm({ ...form, base_url: e.target.value })}
                    placeholder={scopeTargetUrl || 'https://example.com'}
                  />
                  <div className="af-a5-hint mt-1">
                    Left empty, each step goes to its own Host header.
                  </div>
                </div>
                <div>
                  <Form.Label htmlFor="af-maf-desc" className="af-a5-muted mb-1">Description</Form.Label>
                  <Form.Control
                    id="af-maf-desc"
                    size="sm"
                    value={form.description}
                    onChange={(e) => setForm({ ...form, description: e.target.value })}
                    placeholder="What this flow proves and which account it uses"
                  />
                </div>
              </div>

              <div className="af-a5-split-head">
                <strong className="af-a5-card-title">
                  Steps ({formatCount(steps.length)})
                </strong>
                <div className="af-a5-inline">
                  <Form.Check
                    type="switch"
                    id="replay-on-save"
                    className="af-a5-muted"
                    label="Send each new step as it is saved"
                    checked={replayOnSave}
                    onChange={(e) => setReplayOnSave(e.target.checked)}
                  />
                  <Button
                    tier="secondary"
                    size="sm"
                    icon="bi-plus-lg"
                    onClick={() => setSteps((prev) => [...prev, newStep()])}
                  >
                    Add step
                  </Button>
                </div>
              </div>

              <div className="af-a5-stack">
                {steps.map((step, index) => {
                  const format = detectFormat(step.text);
                  const notes = lintRaw(step.text);
                  const itype = interactionType(step.interaction);
                  const isOn = itype !== 'none';
                  const inter = step.interaction || {};
                  const needsVar = itype === 'otp' || itype === 'password' || itype === 'totp' || itype === 'magic_link';

                  return (
                    <div key={step.key} className="af-a5-card">
                      <div className="af-a5-split-head">
                        <div className="af-a5-inline">
                          <span className="af-a5-tag af-tabular">{index + 1}</span>
                          <Form.Control
                            size="sm"
                            style={{ width: '16rem' }}
                            placeholder="Step name (optional)"
                            value={step.name}
                            onChange={(e) => updateStep(step.key, { name: e.target.value })}
                          />
                          {format === 'curl' && <span className="af-a5-tag is-info">curl (converted on save)</span>}
                          {format === 'raw' && <span className="af-a5-tag is-success">raw HTTP</span>}
                          {format === 'unknown' && <span className="af-a5-tag is-warning">Not recognised</span>}
                        </div>
                        <div className="af-a5-inline">
                          <Button
                            tier="icon"
                            size="sm"
                            icon="bi-arrow-up"
                            aria-label={`Move step ${index + 1} up`}
                            disabled={index === 0}
                            onClick={() => moveStep(index, -1)}
                          />
                          <Button
                            tier="icon"
                            size="sm"
                            icon="bi-arrow-down"
                            aria-label={`Move step ${index + 1} down`}
                            disabled={index === steps.length - 1}
                            onClick={() => moveStep(index, 1)}
                          />
                          <Button
                            tier="secondary"
                            size="sm"
                            disabled={!step.text.trim()}
                            onClick={() => setPreviewKey(previewKey === step.key ? null : step.key)}
                          >
                            {previewKey === step.key ? 'Hide preview' : 'Preview'}
                          </Button>
                          <Button
                            tier="secondary"
                            size="sm"
                            onClick={() => removeStep(step.key)}
                          >
                            Remove
                          </Button>
                        </div>
                      </div>

                      <Form.Control
                        as="textarea"
                        rows={7}
                        className="af-mono"
                        placeholder={RAW_PLACEHOLDER}
                        value={step.text}
                        onChange={(e) => updateStep(step.key, { text: e.target.value })}
                      />

                      {format === 'unknown' && step.text.trim() && (
                        <Callout tone="warning" compact>
                          This is neither a curl command nor a request line like &quot;POST /login HTTP/1.1&quot;. It will be rejected on save.
                        </Callout>
                      )}
                      {notes.map((n, ni) => (
                        <div key={ni} className="af-a5-hint">{n}</div>
                      ))}

                      <div className="af-a5-stack">
                        {step.suggested && !step.interaction && (
                          <div className="af-a5-inline af-a5-hint">
                            <span>This step looks like it submits a code. Refresh does not run on its own until you answer.</span>
                            <Button
                              tier="link"
                              size="sm"
                              onClick={() =>
                                updateStep(step.key, { interaction: buildInteraction('otp', step.suggested || {}) })
                              }
                            >
                              Mark as needs a code on refresh
                            </Button>
                            <Button
                              tier="link"
                              size="sm"
                              onClick={() => updateStep(step.key, { interaction: { kind: 'none' } })}
                            >
                              It needs no new code
                            </Button>
                          </div>
                        )}
                        <Form.Check
                          type="switch"
                          id={`interaction-${step.key}`}
                          className="af-a5-muted"
                          label="This step needs me (a code, an approval, or a magic link) on refresh"
                          checked={isOn}
                          onChange={(e) =>
                            updateStep(step.key, { interaction: e.target.checked ? buildInteraction('otp', {}) : { kind: 'none' } })
                          }
                        />
                        {isOn && (
                          <div className="af-a5-form-grid">
                            <Form.Select
                              size="sm"
                              value={itype}
                              onChange={(e) =>
                                updateStep(step.key, { interaction: buildInteraction(e.target.value, inter) })
                              }
                            >
                              {INTERACTION_TYPES.map((t) => (
                                <option key={t.value} value={t.value}>{t.label}</option>
                              ))}
                            </Form.Select>
                            {needsVar && (
                              <Form.Control
                                size="sm"
                                placeholder="var name, e.g. mfa_code"
                                value={inter.var_name || ''}
                                onChange={(e) =>
                                  updateStep(step.key, { interaction: { ...inter, var_name: e.target.value } })
                                }
                              />
                            )}
                            <Form.Control
                              size="sm"
                              placeholder="Prompt shown when refresh pauses"
                              value={inter.prompt || ''}
                              onChange={(e) =>
                                updateStep(step.key, { interaction: { ...inter, prompt: e.target.value } })
                              }
                            />
                            {itype === 'totp' && (
                              <Form.Control
                                size="sm"
                                placeholder="Authenticator secret (base32), optional"
                                value={inter.totp_secret || ''}
                                onChange={(e) => {
                                  const secret = e.target.value;
                                  updateStep(step.key, {
                                    interaction: {
                                      ...inter,
                                      totp_secret: secret,
                                      kind: secret.trim() ? 'totp_auto' : 'input',
                                    },
                                  });
                                }}
                              />
                            )}
                            <div className="af-a5-hint" style={{ gridColumn: '1 / -1' }}>
                              {itype === 'approve'
                                ? 'Refresh pauses here; approve on your device and press Continue, then this step is sent.'
                                : inter.kind === 'totp_auto'
                                  ? <>Code is generated from the secret each refresh and substituted as <code>{`{{af:${inter.var_name || 'mfa_code'}}}`}</code>.</>
                                  : <>Refresh pauses and asks for this value, then substitutes it as <code>{`{{af:${inter.var_name || 'mfa_code'}}}`}</code>.</>}
                            </div>
                          </div>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>

              {previewStep && (
                <div className="af-a5-stack">
                  <strong className="af-a5-card-title">What will be stored for this step</strong>
                  <pre className="af-a5-well">{previewText}</pre>
                </div>
              )}
            </div>
          }
        />
      )}
    </AppModal>
  );
}
