import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Form } from 'react-bootstrap';
import {
  AppModal,
  Button,
  Callout,
  DataTable,
  EmptyState,
  InlineConfirm,
  LoadingState,
  MasterDetail,
  PanelHead,
  useTypedForm,
} from '../components/ui';
import { formatCount, matchesQuery } from '../utils/formatters';

const TOKEN_TYPES = [
  { value: 'header', label: 'Header' },
  { value: 'cookie', label: 'Cookie' },
  { value: 'api_key', label: 'API Key' },
  { value: 'bearer', label: 'Bearer' },
  { value: 'query', label: 'Query parameter' },
];

const TYPE_LABEL = TOKEN_TYPES.reduce((acc, t) => { acc[t.value] = t.label; return acc; }, {});

const FLOW_CATEGORY_LABELS = {
  register: 'Register',
  login: 'Login',
  mfa_otp: 'MFA / OTP',
  magic_link: 'Magic link',
  reset: 'Reset',
};

const TYPE_DEFAULTS = {
  header: { header_name: 'Authorization', value_prefix: 'Bearer ' },
  bearer: { header_name: 'Authorization', value_prefix: 'Bearer ' },
  api_key: { header_name: 'X-API-Key', value_prefix: '' },
  cookie: { cookie_name: 'session', value_prefix: '' },
  query: { param_name: 'token', value_prefix: '' },
};

const SAMESITE_OPTIONS = ['', 'Lax', 'Strict', 'None'];

const EMPTY_FORM = {
  id: null,
  name: '',
  auth_flow_id: '',
  token_type: 'header',
  header_name: 'Authorization',
  cookie_name: '',
  param_name: '',
  value_prefix: 'Bearer ',
  token_value: '',
  scope_domains: [],
  cookie_path: '/',
  cookie_domain: '',
  cookie_secure: true,
  cookie_httponly: true,
  cookie_samesite: 'Lax',
  expires_at: '',
  is_active: true,
  notes: '',
  has_value: false,
  value_fingerprint: '',
  value_length: 0,
};

const EMPTY_KEEPER = { name: '', target_url: '', cadence_seconds: 600 };

const RAW_PASTE_PLACEHOLDER = `Set-Cookie: session=abc123; Path=/; Secure; HttpOnly; SameSite=Lax
or
Cookie: session=abc123; csrftoken=xyz789
or
session=abc123; csrftoken=xyz789`;

const REJECTED_STATUSES = new Set([
  'expired',
  'not_honoured',
  'invalid',
  'unauthorized',
  'rejected',
  'failed',
  'revoked',
]);

function hostFromUrl(u) {
  if (!u) return '';
  try {
    return new URL(u.includes('://') ? u : `https://${u}`).host;
  } catch {
    return String(u).replace(/^https?:\/\//, '').split('/')[0];
  }
}

function toLocalInput(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}

function fromLocalInput(local) {
  if (!local) return null;
  const d = new Date(local);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

export function storedCredentialSummary(row) {
  if (!row || row.has_value !== true) return 'No value stored on this row.';
  const fingerprint =
    row.value_fingerprint && row.value_fingerprint !== 'none'
      ? row.value_fingerprint
      : 'unknown';
  const length = Number(row.value_length);
  const size = Number.isFinite(length) && length > 0 ? `, ${length} bytes` : '';
  return `A credential is stored: fingerprint ${fingerprint}${size}.`;
}

function credentialForWire(row) {
  if (row && row.token_value) return row.token_value;
  return row && row.has_value === true ? '<the stored credential>' : '<no value stored>';
}

export function buildWire(form, host) {
  const shown = credentialForWire(form);
  const prefix = form.value_prefix || '';
  const target = host || 'target-host';

  let requestLine = 'GET /api/me HTTP/1.1';
  let headerLine = '';
  let location = 'request header';

  switch (form.token_type) {
    case 'bearer':
      headerLine = `Authorization: Bearer ${shown}`;
      break;
    case 'api_key':
      headerLine = `${form.header_name || 'X-API-Key'}: ${prefix}${shown}`;
      break;
    case 'cookie':
      headerLine = `Cookie: ${form.cookie_name || 'session'}=${shown}`;
      break;
    case 'query':
      requestLine = `GET /api/me?${form.param_name || 'token'}=${shown} HTTP/1.1`;
      location = 'query string';
      break;
    case 'header':
    default:
      headerLine = `${form.header_name || 'Authorization'}: ${prefix}${shown}`;
      break;
  }

  const lines = [requestLine, `Host: ${target}`];
  if (headerLine) lines.push(headerLine);
  return { text: lines.join('\n'), headerLine, location };
}

function validationTagTone(status) {
  const s = String(status || '').toLowerCase();
  if (!s) return '';
  if (s === 'valid' || s === 'ok' || s === 'active') return 'is-success';
  if (s === 'companion') return 'is-info';
  if (REJECTED_STATUSES.has(s)) return 'is-danger';
  if (s === 'error' || s === 'unknown' || s === 'inconclusive') return 'is-warning';
  return '';
}

function keeperTagTone(status) {
  switch (status) {
    case 'live':
      return 'is-success';
    case 'logging_in':
      return 'is-info';
    case 'needs_recapture':
      return 'is-warning';
    case 'error':
      return 'is-danger';
    default:
      return '';
  }
}

function isTokenExpired(t) {
  if (t.expires_at) {
    const exp = new Date(t.expires_at).getTime();
    if (!Number.isNaN(exp) && exp <= Date.now()) return true;
  }
  return REJECTED_STATUSES.has(String(t.last_validation_status || '').toLowerCase());
}

export default function ManageSessionsModal({
  show,
  handleClose,
  onHide,
  scopeTargetId,
  scopeTargetUrl,
}) {
  const closeFn = onHide || handleClose;

  const [tokens, setTokens] = useState([]);
  const [flows, setFlows] = useState([]);
  const [searchQuery, setSearchQuery] = useState('');
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const [form, setForm, { dirty: formDirty, load: loadForm, revert: revertForm }] = useTypedForm(EMPTY_FORM);
  const [domainDraft, setDomainDraft] = useState('');

  const [pasteOpen, setPasteOpen] = useState(false);
  const [pasteRaw, setPasteRaw] = useState('');
  const [pasteFlowId, setPasteFlowId] = useState('');
  const [pasteName, setPasteName] = useState('');
  const [pasteResult, setPasteResult] = useState(null);

  const [keepersOpen, setKeepersOpen] = useState(false);
  const [keepers, setKeepers] = useState([]);
  const [keeperForm, setKeeperForm, { dirty: keeperDirty, load: loadKeeperForm }] = useTypedForm(EMPTY_KEEPER);
  const [loginCfg, setLoginCfg, { dirty: loginDirty, load: loadLoginCfg }] = useTypedForm(null);

  const [pendingDeleteToken, setPendingDeleteToken] = useState(null);
  const [pendingDeleteKeeper, setPendingDeleteKeeper] = useState(null);

  const targetHost = useMemo(() => hostFromUrl(scopeTargetUrl), [scopeTargetUrl]);
  const expiredActiveCount = useMemo(
    () => tokens.filter((t) => t.is_active !== false && t.token_role !== 'refresh' && isTokenExpired(t)).length,
    [tokens]
  );
  const wire = useMemo(
    () => buildWire(form, form.scope_domains[0] || targetHost),
    [form, targetHost]
  );

  const prefixNeedsSpace = useMemo(() => {
    if (form.token_type !== 'header' && form.token_type !== 'api_key') return false;
    const p = form.value_prefix || '';
    return p.length > 0 && !p.endsWith(' ');
  }, [form.token_type, form.value_prefix]);

  const fetchTokens = useCallback(async () => {
    if (!scopeTargetId) return;
    setLoading(true);
    try {
      const res = await fetch(`/api/session-tokens/target/${scopeTargetId}`);
      const data = res.ok ? await res.json() : [];
      setTokens(Array.isArray(data) ? data : []);
    } catch (e) {
      setError(`Could not load session tokens: ${e.message}`);
      setTokens([]);
    } finally {
      setLoading(false);
    }
  }, [scopeTargetId]);

  const fetchFlows = useCallback(async () => {
    if (!scopeTargetId) return;
    try {
      const res = await fetch(`/api/auth-flows/${scopeTargetId}`);
      const data = res.ok ? await res.json() : [];
      setFlows(Array.isArray(data) ? data : []);
    } catch {
      setFlows([]);
    }
  }, [scopeTargetId]);

  const fetchKeepers = useCallback(async () => {
    if (!scopeTargetId) return;
    try {
      const res = await fetch(`/api/session-keepers/target/${scopeTargetId}`);
      const data = res.ok ? await res.json() : {};
      setKeepers(Array.isArray(data.keepers) ? data.keepers : []);
    } catch {
      setKeepers([]);
    }
  }, [scopeTargetId]);

  useEffect(() => {
    if (show && scopeTargetId) {
      fetchTokens();
      fetchFlows();
      fetchKeepers();
    }
    if (!show) {
      loadForm(EMPTY_FORM);
      setDomainDraft('');
      setSearchQuery('');
      setPasteOpen(false);
      setPasteRaw('');
      setPasteFlowId('');
      setPasteName('');
      setPasteResult(null);
      setKeepersOpen(false);
      setPendingDeleteToken(null);
      setPendingDeleteKeeper(null);
      setError('');
      setNotice('');
      loadKeeperForm(EMPTY_KEEPER);
      loadLoginCfg(null);
    }
  }, [show, scopeTargetId, fetchTokens, fetchFlows, fetchKeepers, loadForm, loadKeeperForm, loadLoginCfg]);

  const createKeeper = useCallback(async () => {
    if (!scopeTargetId) return;
    setBusy(true);
    try {
      const res = await fetch(`/api/session-keepers/target/${scopeTargetId}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: keeperForm.name.trim() || 'default',
          target_url: keeperForm.target_url.trim(),
          cadence_seconds: Number(keeperForm.cadence_seconds) || 600,
        }),
      });
      if (!res.ok) throw new Error(`framework returned ${res.status}`);
      setNotice('Session keeper created. It will hold the session and keep the bearer fresh.');
      loadKeeperForm(EMPTY_KEEPER);
      await fetchKeepers();
    } catch (e) {
      setError(`Could not create the keeper: ${e.message}`);
    } finally {
      setBusy(false);
    }
  }, [scopeTargetId, keeperForm, fetchKeepers, loadKeeperForm]);

  const keeperAction = useCallback(
    async (id, action) => {
      setBusy(true);
      try {
        const method = action === 'delete' ? 'DELETE' : 'POST';
        const path =
          action === 'delete'
            ? `/api/session-keepers/${id}`
            : `/api/session-keepers/${id}/${action}`;
        const res = await fetch(path, { method });
        if (!res.ok) throw new Error(`framework returned ${res.status}`);
        if (action === 'adopt-cookies') {
          const data = await res.json().catch(() => ({}));
          setNotice(
            `Claimed ${data.claimed ?? 0} untagged cookies for keeper "${data.account}" (now owns ${data.owned ?? 0}).`
          );
        }
        if (action === 'delete') {
          setPendingDeleteKeeper(null);
        }
        await fetchKeepers();
        await fetchTokens();
      } catch (e) {
        setError(`Keeper ${action} failed: ${e.message}`);
      } finally {
        setBusy(false);
      }
    },
    [fetchKeepers, fetchTokens]
  );

  const openLoginConfig = useCallback((k) => {
    loadLoginCfg({
      keeper_id: k.id,
      name: k.name,
      login_url: k.login_url || '',
      steps:
        Array.isArray(k.fill_sequence) && k.fill_sequence.length
          ? k.fill_sequence.map((s) => ({
              selector: s.selector || '',
              action: s.action || 'type',
              value_ref: s.value_ref || 'literal',
              literal: s.literal || '',
            }))
          : [
              { selector: '', action: 'type', value_ref: 'username', literal: '' },
              { selector: '', action: 'type', value_ref: 'password', literal: '' },
              { selector: '', action: 'click', value_ref: 'literal', literal: '' },
            ],
      probe_kind: (k.success_probe && k.success_probe.kind) || 'bearer',
      probe_value: (k.success_probe && k.success_probe.value) || '',
      username: k.username || '',
      stored_username: k.username || '',
      password: '',
      auto_login_enabled: k.auto_login_enabled === true,
      has_credentials: k.has_credentials === true,
    });
    setError('');
    setNotice('');
  }, [loadLoginCfg]);

  const addLoginStep = () =>
    setLoginCfg(
      (p) => p && { ...p, steps: [...p.steps, { selector: '', action: 'type', value_ref: 'literal', literal: '' }] }
    );
  const removeLoginStep = (i) =>
    setLoginCfg((p) => p && { ...p, steps: p.steps.filter((_, idx) => idx !== i) });
  const updateLoginStep = (i, patch) =>
    setLoginCfg(
      (p) => p && { ...p, steps: p.steps.map((s, idx) => (idx === i ? { ...s, ...patch } : s)) }
    );

  const saveLoginConfig = useCallback(async () => {
    if (!loginCfg) return false;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const username = loginCfg.username.trim();
      const usernameChanged = username !== loginCfg.stored_username;
      if (usernameChanged && loginCfg.password === '' && !loginCfg.has_credentials) {
        throw new Error('enter the password too. None is stored for this keeper yet.');
      }
      if (loginCfg.password !== '' || usernameChanged) {
        const credRes = await fetch(`/api/session-keepers/${loginCfg.keeper_id}/credentials`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username, password: loginCfg.password }),
        });
        if (!credRes.ok) throw new Error((await credRes.text()) || `framework returned ${credRes.status}`);
      }
      const steps = loginCfg.steps
        .filter((s) => s.selector.trim() !== '' || s.action === 'submit')
        .map((s) => {
          const out = { selector: s.selector.trim(), action: s.action, value_ref: s.value_ref };
          if (s.action === 'type' && s.value_ref === 'literal') out.literal = s.literal;
          return out;
        });
      const probe = { kind: loginCfg.probe_kind };
      if (loginCfg.probe_kind !== 'bearer') probe.value = loginCfg.probe_value.trim();
      const cfgRes = await fetch(`/api/session-keepers/${loginCfg.keeper_id}/login-config`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          login_url: loginCfg.login_url.trim(),
          fill_sequence: steps,
          success_probe: probe,
          auto_login_enabled: loginCfg.auto_login_enabled,
        }),
      });
      if (!cfgRes.ok) throw new Error((await cfgRes.text()) || `framework returned ${cfgRes.status}`);

      setNotice('Auto-login configuration saved.');
      loadLoginCfg(null);
      await fetchKeepers();
      return true;
    } catch (e) {
      setError(`Could not save the auto-login configuration: ${e.message}`);
      return false;
    } finally {
      setBusy(false);
    }
  }, [loginCfg, fetchKeepers, loadLoginCfg]);

  const canSaveLogin =
    Boolean(loginCfg) &&
    loginCfg.login_url.trim() !== '' &&
    loginCfg.steps.some((s) => s.selector.trim() !== '');

  const flowsById = useMemo(() => {
    const m = {};
    flows.forEach((f) => { m[f.id] = f; });
    return m;
  }, [flows]);

  const flowNameOf = useCallback(
    (t) => {
      if (t.auth_flow_name) return t.auth_flow_name;
      const f = flowsById[t.auth_flow_id];
      return f ? f.name : '';
    },
    [flowsById]
  );

  const savedForForm = useMemo(
    () => (form.id ? tokens.find((t) => t.id === form.id) || null : null),
    [tokens, form.id]
  );

  const setField = (patch) => setForm((prev) => ({ ...prev, ...patch }));

  const changeType = (nextType) => {
    const defaults = TYPE_DEFAULTS[nextType] || {};
    setForm((prev) => {
      const patch = { token_type: nextType };
      if (nextType === 'bearer') {
        return { ...prev, ...patch, ...defaults };
      }
      Object.entries(defaults).forEach(([k, v]) => {
        if (!prev[k]) patch[k] = v;
      });
      return { ...prev, ...patch };
    });
  };

  const addDomain = (raw) => {
    const d = hostFromUrl(String(raw || '').trim().replace(/,$/, ''));
    if (!d) return;
    setForm((prev) =>
      prev.scope_domains.includes(d)
        ? prev
        : { ...prev, scope_domains: [...prev.scope_domains, d] }
    );
    setDomainDraft('');
  };

  const removeDomain = (d) =>
    setForm((prev) => ({
      ...prev,
      scope_domains: prev.scope_domains.filter((x) => x !== d),
    }));

  const editToken = (t) => {
    loadForm({
      id: t.id,
      name: t.name || '',
      auth_flow_id: t.auth_flow_id || '',
      token_type: t.token_type || 'header',
      header_name: t.header_name || '',
      cookie_name: t.cookie_name || '',
      param_name: t.param_name || '',
      value_prefix: t.value_prefix || '',
      token_value: t.token_value || '',
      has_value: t.has_value === true,
      value_fingerprint: t.value_fingerprint || '',
      value_length: Number(t.value_length) || 0,
      scope_domains: Array.isArray(t.scope_domains) ? t.scope_domains : [],
      cookie_path: t.cookie_path || '',
      cookie_domain: t.cookie_domain || '',
      cookie_secure: t.cookie_secure !== false,
      cookie_httponly: t.cookie_httponly !== false,
      cookie_samesite: t.cookie_samesite || '',
      expires_at: toLocalInput(t.expires_at),
      is_active: t.is_active !== false,
      notes: t.notes || '',
    });
    setDomainDraft('');
    setPendingDeleteToken(null);
    setError('');
    setNotice('');
  };

  const newToken = () => {
    loadForm(EMPTY_FORM);
    setDomainDraft('');
    setPendingDeleteToken(null);
    setError('');
    setNotice('');
  };

  const canSave =
    form.name.trim() !== '' && (form.token_value.trim() !== '' || form.has_value === true);

  const saveToken = async () => {
    if (!canSave || !scopeTargetId) return false;
    setBusy(true);
    setError('');
    setNotice('');

    const pending = hostFromUrl(domainDraft.trim());
    const domains =
      pending && !form.scope_domains.includes(pending)
        ? [...form.scope_domains, pending]
        : form.scope_domains;

    const body = {
      name: form.name.trim(),
      auth_flow_id: form.auth_flow_id,
      token_type: form.token_type,
      header_name: form.header_name,
      cookie_name: form.cookie_name,
      param_name: form.param_name,
      value_prefix: form.value_prefix,
      scope_domains: domains,
      cookie_path: form.cookie_path,
      cookie_domain: form.cookie_domain,
      cookie_secure: form.cookie_secure,
      cookie_httponly: form.cookie_httponly,
      cookie_samesite: form.cookie_samesite,
      expires_at: fromLocalInput(form.expires_at),
      is_active: form.is_active,
      notes: form.notes,
    };
    if (form.token_value.trim() !== '') {
      body.token_value = form.token_value;
    }

    try {
      const url = form.id
        ? `/api/session-tokens/${form.id}`
        : `/api/session-tokens/target/${scopeTargetId}`;
      const res = await fetch(url, {
        method: form.id ? 'PUT' : 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      if (!res.ok) throw new Error((await res.text()) || `Request failed (${res.status})`);
      const created = await res.json();
      await fetchTokens();
      setDomainDraft('');
      if (!form.id && created && created.id) {
        loadForm((prev) => ({ ...prev, id: created.id, scope_domains: domains, has_value: true }));
        setNotice(created.detail || 'Token saved. It is now available to every tool that sends authenticated requests.');
      } else {
        loadForm((prev) => ({ ...prev, scope_domains: domains }));
        setNotice(created?.detail ? `Token updated. ${created.detail}` : 'Token updated.');
      }
      return true;
    } catch (e) {
      setError(e.message);
      return false;
    } finally {
      setBusy(false);
    }
  };

  const confirmDeleteToken = async () => {
    if (!pendingDeleteToken) return;
    setBusy(true);
    setError('');
    try {
      const res = await fetch(`/api/session-tokens/${pendingDeleteToken.id}`, { method: 'DELETE' });
      if (!res.ok && res.status !== 404) throw new Error((await res.text()) || `Delete failed (${res.status})`);
      if (form.id === pendingDeleteToken.id) loadForm(EMPTY_FORM);
      setPendingDeleteToken(null);
      await fetchTokens();
      setNotice('Token deleted.');
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  const parseRaw = async () => {
    if (!pasteRaw.trim() || !scopeTargetId) return;
    setBusy(true);
    setError('');
    setPasteResult(null);
    try {
      const res = await fetch(`/api/session-tokens/target/${scopeTargetId}/parse`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ raw: pasteRaw, auth_flow_id: pasteFlowId, name: pasteName.trim() }),
      });
      if (!res.ok) throw new Error((await res.text()) || `Parse failed (${res.status})`);
      const data = await res.json();
      const parsed = Array.isArray(data) ? data : (data.tokens || []);
      setPasteResult(parsed);
      if (data.detail) setNotice(data.detail);
      await fetchTokens();
      if (parsed.length === 0) {
        setNotice('Nothing recognisable in that text. A Set-Cookie line, Cookie header, or name=value list all work.');
      }
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  const copyWire = async () => {
    const text = wire.headerLine || wire.text;
    try {
      await navigator.clipboard.writeText(text);
      setNotice('Copied the line above.');
    } catch {
      // Clipboard may be restricted
    }
  };

  const flowOptions = useMemo(() => {
    const groups = {};
    flows.forEach((f) => {
      const key = f.category || 'other';
      if (!groups[key]) groups[key] = [];
      groups[key].push(f);
    });
    return Object.entries(groups);
  }, [flows]);

  const renderFlowSelect = (value, onChange, controlId) => (
    <Form.Select size="sm" id={controlId} value={value} onChange={(e) => onChange(e.target.value)}>
      <option value="">No flow (refresh by re-pasting a fresh value)</option>
      {flowOptions.map(([cat, list]) => (
        <optgroup key={cat} label={FLOW_CATEGORY_LABELS[cat] || cat}>
          {list.map((f) => (
            <option key={f.id} value={f.id}>{f.name}</option>
          ))}
        </optgroup>
      ))}
    </Form.Select>
  );

  const filteredTokens = useMemo(() => {
    const q = searchQuery.trim();
    if (!q) return tokens;
    return tokens.filter((t) =>
      matchesQuery(`${t.name || ''} ${t.token_type || ''} ${t.header_name || ''} ${t.cookie_name || ''}`, q)
    );
  }, [tokens, searchQuery]);

  const keeperColumns = useMemo(
    () => [
      { key: 'name', label: 'Account', sortable: false },
      {
        key: 'status',
        label: 'Status',
        sortable: false,
        render: (k) => (
          <div className="af-a5-inline">
            <span className={`af-a5-tag ${keeperTagTone(k.status)}`.trim()}>{k.status}</span>
            {!k.enabled && <span className="af-a5-tag">off</span>}
            {k.auto_login_enabled && <span className="af-a5-tag is-info">auto-login</span>}
            {k.last_error && (
              <span className="af-a5-tag is-warning" title={k.last_error}>error</span>
            )}
          </div>
        ),
      },
      {
        key: 'last_harvest_at',
        label: 'Last harvest',
        sortable: false,
        render: (k) => (k.last_harvest_at ? new Date(k.last_harvest_at).toLocaleTimeString() : 'none yet'),
      },
      {
        key: 'target_url',
        label: 'Target',
        sortable: false,
        render: (k) => hostFromUrl(k.target_url) || k.target_url || '-',
      },
      {
        key: 'actions',
        label: 'Actions',
        sortable: false,
        align: 'right',
        render: (k) => (
          <div className="af-a5-inline" style={{ justifyContent: 'flex-end' }}>
            <Button tier="secondary" size="sm" disabled={busy} onClick={() => keeperAction(k.id, 'adopt-cookies')}>
              Adopt cookies
            </Button>
            <Button tier="secondary" size="sm" disabled={busy} onClick={() => openLoginConfig(k)}>
              Auto-login
            </Button>
            {k.enabled ? (
              <Button tier="secondary" size="sm" disabled={busy} onClick={() => keeperAction(k.id, 'stop')}>
                Stop
              </Button>
            ) : (
              <Button tier="secondary" size="sm" disabled={busy} onClick={() => keeperAction(k.id, 'start')}>
                Start
              </Button>
            )}
            <Button tier="secondary" size="sm" disabled={busy} onClick={() => setPendingDeleteKeeper(k)}>
              Delete
            </Button>
          </div>
        ),
      },
    ],
    [busy, keeperAction, openLoginConfig]
  );

  const loginStepColumns = useMemo(
    () => [
      {
        key: 'selector',
        label: 'CSS selector',
        sortable: false,
        render: (s, idx) => (
          <Form.Control
            size="sm"
            placeholder="#username, input[name=email]"
            value={s.selector}
            onChange={(e) => updateLoginStep(idx, { selector: e.target.value })}
          />
        ),
      },
      {
        key: 'action',
        label: 'Action',
        sortable: false,
        render: (s, idx) => (
          <Form.Select
            size="sm"
            value={s.action}
            onChange={(e) => updateLoginStep(idx, { action: e.target.value })}
          >
            <option value="type">type</option>
            <option value="click">click</option>
            <option value="waitFor">waitFor</option>
            <option value="submit">submit</option>
          </Form.Select>
        ),
      },
      {
        key: 'value',
        label: 'Value',
        sortable: false,
        render: (s, idx) =>
          s.action === 'type' ? (
            <div className="af-a5-inline">
              <Form.Select
                size="sm"
                value={s.value_ref}
                onChange={(e) => updateLoginStep(idx, { value_ref: e.target.value })}
              >
                <option value="username">username</option>
                <option value="password">password</option>
                <option value="literal">literal</option>
              </Form.Select>
              {s.value_ref === 'literal' && (
                <Form.Control
                  size="sm"
                  placeholder="literal value"
                  value={s.literal}
                  onChange={(e) => updateLoginStep(idx, { literal: e.target.value })}
                />
              )}
            </div>
          ) : (
            <span className="af-cell-muted">n/a</span>
          ),
      },
      {
        key: 'remove',
        label: '',
        sortable: false,
        align: 'right',
        render: (_, idx) => (
          <Button
            tier="icon"
            size="sm"
            icon="bi-trash"
            aria-label={`Remove step ${idx + 1}`}
            onClick={() => removeLoginStep(idx)}
          />
        ),
      },
    ],
    []
  );

  const pasteColumns = useMemo(
    () => [
      { key: 'name', label: 'Name', sortable: false },
      { key: 'cookie_name', label: 'Cookie', type: 'text', mono: true, sortable: false },
      {
        key: 'flags',
        label: 'Flags',
        sortable: false,
        render: (t) => (
          <div className="af-a5-inline">
            {t.cookie_secure && <span className="af-a5-tag is-success">Secure</span>}
            {t.cookie_httponly && <span className="af-a5-tag is-success">HttpOnly</span>}
            {t.cookie_samesite && <span className="af-a5-tag">SameSite={t.cookie_samesite}</span>}
            {!t.cookie_secure && !t.cookie_httponly && !t.cookie_samesite && (
              <span className="af-cell-muted">none set</span>
            )}
          </div>
        ),
      },
      {
        key: 'cookie_path',
        label: 'Path',
        sortable: false,
        render: (t) => <code className="af-mono">{t.cookie_path || '/'}</code>,
      },
      {
        key: 'scope',
        label: 'Scope',
        sortable: false,
        render: (t) =>
          t.scope_domains?.length > 0
            ? t.scope_domains.join(', ')
            : (t.cookie_domain || targetHost || 'target domain'),
      },
      {
        key: 'expires_at',
        label: 'Expires',
        sortable: false,
        render: (t) => (t.expires_at ? new Date(t.expires_at).toLocaleString() : 'session'),
      },
    ],
    [targetHost]
  );

  const tokenDirty = formDirty || domainDraft.trim() !== '';
  const pasteDirty = pasteRaw.trim() !== '' && !pasteResult;
  const dirty = tokenDirty || pasteDirty || keeperDirty || loginDirty;
  // Pasted text and a new keeper only count once their own button is pressed, so there is nothing to save.
  const saveTyped = async () => (!tokenDirty || await saveToken()) && (!loginDirty || saveLoginConfig());
  const tokenBlockedReason = tokenDirty && !canSave ? 'Give the token a name and a value to save it.' : null;
  const activeCount = tokens.filter((t) => t.is_active !== false).length;
  const footerMeta = `${formatCount(tokens.length)} ${tokens.length === 1 ? 'token' : 'tokens'} \u00b7 ${formatCount(activeCount)} active${expiredActiveCount > 0 ? ` \u00b7 ${formatCount(expiredActiveCount)} expired` : ''}`;

  return (
    <AppModal
      show={show}
      onHide={closeFn}
      size="xl"
      bodyFlush
      title="Manage sessions"
      lead={targetHost || 'Define and manage authenticated session credentials'}
      headerActions={
        <Button
          tier="icon"
          size="sm"
          icon="bi-arrow-clockwise"
          aria-label="Refresh sessions"
          disabled={loading || busy}
          onClick={() => {
            fetchTokens();
            fetchKeepers();
          }}
        />
      }
      tools={
        <div className="af-a5-toolbar-row" style={{ width: '100%' }}>
          <Button
            tier="secondary"
            size="sm"
            icon="bi-clipboard"
            disabled={busy}
            onClick={() => setPasteOpen((v) => !v)}
          >
            {pasteOpen ? 'Hide paste cookie' : 'Paste raw cookie'}
          </Button>
          <Button
            tier="secondary"
            size="sm"
            icon="bi-arrow-repeat"
            disabled={busy}
            onClick={() => setKeepersOpen((v) => !v)}
          >
            Session keepers ({formatCount(keepers.length)})
          </Button>
        </div>
      }
      closeInFooter
      footerMeta={footerMeta}
      dirty={dirty}
      onSaveFromGuard={pasteDirty || keeperDirty ? null : saveTyped}
      guardBlockedReason={tokenBlockedReason || (loginDirty && !canSaveLogin ? 'Give auto-login a login URL and one step to save it.' : null)}
    >
      {!scopeTargetId ? (
        <div className="af-md-empty-wrap">
          <EmptyState title="No scope target selected" description="Select a scope target first." />
        </div>
      ) : (
        <div className="af-a5-stack" style={{ minHeight: '62vh' }}>
          {(error || notice || pasteOpen || keepersOpen) && (
            <div style={{ padding: 'var(--space-3) var(--space-4) 0' }} className="af-a5-stack">
              {error && <Callout tone="danger" compact>{error}</Callout>}
              {notice && <Callout tone="info" compact>{notice}</Callout>}

              {keepersOpen && (
                <div className="af-a5-card">
                  <div className="af-a5-split-head">
                    <div>
                      <strong className="af-a5-card-title">Session keepers</strong>
                      <div className="af-a5-hint">
                        A headless browser that reloads the app to keep its session alive and stores each fresh token.
                      </div>
                    </div>
                    <Button tier="secondary" size="sm" disabled={busy} onClick={fetchKeepers}>
                      Refresh keepers
                    </Button>
                  </div>

                  <Callout tone="warning" compact>
                    A keeper holds your IdP session in a framework-run browser. Capture session cookies first; for two accounts (A and B), capture A, add keeper &quot;A&quot;, click Adopt cookies, then repeat for B.
                  </Callout>

                  <InlineConfirm
                    open={Boolean(pendingDeleteKeeper)}
                    tone="danger"
                    title={pendingDeleteKeeper ? `Delete keeper "${pendingDeleteKeeper.name}"?` : ''}
                    body="This stops the headless keeper and removes its configuration."
                    confirmLabel="Delete keeper"
                    pending={busy}
                    pendingLabel="Deleting…"
                    onCancel={() => {
                      if (busy) return;
                      setPendingDeleteKeeper(null);
                    }}
                    onConfirm={() => pendingDeleteKeeper && keeperAction(pendingDeleteKeeper.id, 'delete')}
                  />

                  {keepers.length > 0 && (
                    <DataTable
                      columns={keeperColumns}
                      columnCap={5}
                      rows={keepers}
                      rowKey={(k) => String(k.id)}
                      filter={false}
                      maxHeight="14rem"
                      density="compact"
                      persist={false}
                    />
                  )}

                  {loginCfg && (
                    <div className="af-a5-card">
                      <div className="af-a5-split-head">
                        <strong className="af-a5-card-title">
                          Auto-login for &quot;{loginCfg.name}&quot;
                        </strong>
                        <Button tier="link" size="sm" disabled={busy} onClick={() => loadLoginCfg(null)}>
                          Close
                        </Button>
                      </div>
                      <Callout tone="danger" compact>
                        This stores a reusable account password for a dedicated test account you control. Passwords are stored encrypted at rest, never shown again, and auto-login stops after failed attempts to avoid lockouts.
                      </Callout>
                      <div>
                        <Form.Label className="af-a5-muted mb-1">Login URL</Form.Label>
                        <Form.Control
                          size="sm"
                          placeholder="https://app.example.com/login"
                          value={loginCfg.login_url}
                          onChange={(e) => setLoginCfg({ ...loginCfg, login_url: e.target.value })}
                        />
                      </div>
                      <div className="af-a5-stack">
                        <div className="af-a5-split-head">
                          <strong className="af-a5-muted">Form fill sequence</strong>
                          <Button tier="secondary" size="sm" icon="bi-plus-lg" onClick={addLoginStep}>
                            Add step
                          </Button>
                        </div>
                        <DataTable
                          columns={loginStepColumns}
                          rows={loginCfg.steps}
                          rowKey={(_, idx) => String(idx)}
                          filter={false}
                          maxHeight="14rem"
                          density="compact"
                          persist={false}
                        />
                      </div>
                      <div className="af-a5-form-grid">
                        <div>
                          <Form.Label className="af-a5-muted mb-1">Success probe</Form.Label>
                          <Form.Select
                            size="sm"
                            value={loginCfg.probe_kind}
                            onChange={(e) => setLoginCfg({ ...loginCfg, probe_kind: e.target.value })}
                          >
                            <option value="bearer">Signed in to the app (default)</option>
                            <option value="url">URL contains</option>
                            <option value="selector">Element matches</option>
                            <option value="cookie">Cookie is set</option>
                          </Form.Select>
                        </div>
                        <div>
                          <Form.Label className="af-a5-muted mb-1">Probe value</Form.Label>
                          <Form.Control
                            size="sm"
                            disabled={loginCfg.probe_kind === 'bearer'}
                            value={loginCfg.probe_value}
                            onChange={(e) => setLoginCfg({ ...loginCfg, probe_value: e.target.value })}
                          />
                        </div>
                        <div>
                          <Form.Label className="af-a5-muted mb-1">Username</Form.Label>
                          <Form.Control
                            size="sm"
                            autoComplete="off"
                            value={loginCfg.username}
                            onChange={(e) => setLoginCfg({ ...loginCfg, username: e.target.value })}
                          />
                        </div>
                        <div>
                          <Form.Label className="af-a5-muted mb-1">Password</Form.Label>
                          <Form.Control
                            size="sm"
                            type="password"
                            autoComplete="new-password"
                            placeholder={
                              loginCfg.has_credentials
                                ? 'Leave blank to keep stored password'
                                : 'Account password'
                            }
                            value={loginCfg.password}
                            onChange={(e) => setLoginCfg({ ...loginCfg, password: e.target.value })}
                          />
                        </div>
                      </div>
                      <div className="af-a5-inline">
                        <Form.Check
                          type="switch"
                          id="keeper-auto-login"
                          className="af-a5-muted"
                          label="Enable auto-login"
                          checked={loginCfg.auto_login_enabled}
                          onChange={(e) =>
                            setLoginCfg({ ...loginCfg, auto_login_enabled: e.target.checked })
                          }
                        />
                        <Button
                          tier="primary"
                          size="sm"
                          busy={busy}
                          busyLabel="Saving…"
                          disabled={busy || !canSaveLogin}
                          onClick={saveLoginConfig}
                        >
                          Save auto-login
                        </Button>
                      </div>
                    </div>
                  )}

                  <div className="af-a5-add-bar">
                    <div style={{ flex: '1 1 8rem' }}>
                      <Form.Label className="af-a5-hint mb-1">Account label</Form.Label>
                      <Form.Control
                        size="sm"
                        placeholder="default"
                        value={keeperForm.name}
                        onChange={(e) => setKeeperForm({ ...keeperForm, name: e.target.value })}
                      />
                    </div>
                    <div style={{ flex: '2 1 14rem' }}>
                      <Form.Label className="af-a5-hint mb-1">SPA URL (blank = target host)</Form.Label>
                      <Form.Control
                        size="sm"
                        placeholder="https://app.example.com"
                        value={keeperForm.target_url}
                        onChange={(e) => setKeeperForm({ ...keeperForm, target_url: e.target.value })}
                      />
                    </div>
                    <div style={{ width: '7rem' }}>
                      <Form.Label className="af-a5-hint mb-1">Reload (s)</Form.Label>
                      <Form.Control
                        size="sm"
                        type="number"
                        min={120}
                        value={keeperForm.cadence_seconds}
                        onChange={(e) =>
                          setKeeperForm({ ...keeperForm, cadence_seconds: e.target.value })
                        }
                      />
                    </div>
                    <Button tier="primary" size="sm" disabled={busy} onClick={createKeeper}>
                      Add keeper
                    </Button>
                  </div>
                </div>
              )}

              {pasteOpen && (
                <div className="af-a5-card">
                  <div className="af-a5-split-head">
                    <strong className="af-a5-card-title">Paste raw cookie</strong>
                    <Button tier="link" size="sm" onClick={() => setPasteOpen(false)}>
                      Close
                    </Button>
                  </div>
                  <div className="af-a5-hint">
                    Paste a <code>Set-Cookie</code> line, a <code>Cookie</code> header, a <code>a=1; b=2</code> string, or a request copied as cURL from your browser.
                    To keep two accounts, give each one its own name.
                  </div>
                  <Form.Control
                    as="textarea"
                    rows={4}
                    className="af-mono"
                    placeholder={RAW_PASTE_PLACEHOLDER}
                    value={pasteRaw}
                    onChange={(e) => setPasteRaw(e.target.value)}
                  />
                  <div className="af-a5-form-grid">
                    <div>
                      <Form.Label className="af-a5-hint mb-1">Auth flow (optional)</Form.Label>
                      {renderFlowSelect(pasteFlowId, setPasteFlowId, 'paste-flow')}
                    </div>
                    <div>
                      <Form.Label className="af-a5-hint mb-1">Account name (optional)</Form.Label>
                      <Form.Control
                        size="sm"
                        placeholder="e.g. admin session"
                        value={pasteName}
                        onChange={(e) => setPasteName(e.target.value)}
                      />
                    </div>
                  </div>
                  <div>
                    <Button
                      tier="primary"
                      size="sm"
                      busy={busy}
                      busyLabel="Parsing…"
                      disabled={busy || !pasteRaw.trim()}
                      onClick={parseRaw}
                    >
                      Parse and create
                    </Button>
                  </div>
                  {pasteResult && pasteResult.length > 0 && (
                    <DataTable
                      columns={pasteColumns}
                      columnCap={6}
                      rows={pasteResult}
                      rowKey={(t, idx) => String(t.id || t.cookie_name || idx)}
                      filter={false}
                      maxHeight="14rem"
                      density="compact"
                      persist={false}
                    />
                  )}
                </div>
              )}
            </div>
          )}

          {loading && tokens.length === 0 ? (
            <div className="af-md-empty-wrap">
              <LoadingState label="Loading session tokens…" />
            </div>
          ) : (
            <MasterDetail
              items={filteredTokens}
              itemKey={(t) => String(t.id)}
              selectedKey={form.id ? String(form.id) : null}
              onSelect={(_, t) => editToken(t)}
              dirty={tokenDirty}
              onSaveBeforeSwitch={saveToken}
              onDiscardBeforeSwitch={() => {
                revertForm();
                setDomainDraft('');
              }}
              guardBlockedReason={tokenBlockedReason}
              listAriaLabel="Saved session tokens"
              listHead={{
                title: 'Saved tokens',
                count: tokens.length,
                createLabel: 'New token',
                onCreate: newToken,
                createDisabled: busy,
                emptyText: 'No session tokens yet.',
              }}
              filter={{
                query: searchQuery,
                onQueryChange: setSearchQuery,
                placeholder: 'Filter tokens\u2026',
                total: tokens.length,
                shown: filteredTokens.length,
              }}
              renderItem={(t) => {
                const summary = buildWire(
                  {
                    token_type: t.token_type,
                    header_name: t.header_name,
                    cookie_name: t.cookie_name,
                    param_name: t.param_name,
                    value_prefix: t.value_prefix,
                    token_value: t.token_value,
                    has_value: t.has_value === true,
                    value_fingerprint: t.value_fingerprint,
                    value_length: t.value_length,
                  },
                  ''
                );
                const expired = isTokenExpired(t);
                return (
                  <>
                    <div className="af-md-item-title-row">
                      <span className="af-md-item-title">{t.name}</span>
                      <div className="af-a5-inline">
                        <span className="af-a5-tag">{TYPE_LABEL[t.token_type] || t.token_type}</span>
                        {t.is_active !== false ? (
                          <span className={`af-a5-tag${expired ? '' : ' is-success'}`}>active</span>
                        ) : (
                          <span className="af-a5-tag">off</span>
                        )}
                        {expired && t.token_role !== 'refresh' && (
                          <span className="af-a5-tag is-danger">expired</span>
                        )}
                      </div>
                    </div>
                    <span
                      className="af-md-item-meta af-mono"
                      title={summary.headerLine || summary.text}
                    >
                      {summary.headerLine || summary.text.split('\n')[0]}
                    </span>
                    <span className="af-md-item-meta">
                      {flowNameOf(t) || 'no flow linked'}
                      {t.last_validation_status ? ` \u00b7 ${t.last_validation_status}` : ''}
                    </span>
                  </>
                );
              }}
              detail={
                <div className="af-a5-stack">
                  <PanelHead
                    title={form.id ? (form.name || 'Edit token') : 'New token'}
                    actions={
                      <>
                        <Button
                          tier="primary"
                          size="sm"
                          busy={busy}
                          busyLabel="Saving…"
                          disabled={busy || !canSave}
                          onClick={saveToken}
                        >
                          {form.id ? 'Save changes' : 'Create token'}
                        </Button>
                        {form.id && (
                          <Button tier="secondary" size="sm" disabled={busy} onClick={newToken}>
                            Cancel edit
                          </Button>
                        )}
                        {form.id && (
                          <Button
                            tier="secondary"
                            size="sm"
                            disabled={busy}
                            onClick={() => setPendingDeleteToken(savedForForm || { id: form.id, name: form.name })}
                          >
                            Delete
                          </Button>
                        )}
                      </>
                    }
                  />

                  <InlineConfirm
                    open={Boolean(pendingDeleteToken)}
                    tone="danger"
                    title={pendingDeleteToken ? `Delete "${pendingDeleteToken.name || 'this token'}"?` : ''}
                    body="Tools using this token will fall back to unauthenticated requests."
                    confirmLabel="Delete token"
                    pending={busy}
                    pendingLabel="Deleting…"
                    onCancel={() => {
                      if (busy) return;
                      setPendingDeleteToken(null);
                    }}
                    onConfirm={confirmDeleteToken}
                  />

                  {flows.length === 0 && (
                    <Callout tone="info" compact>
                      No auth flows exist for this target yet. You can still store and paste session tokens; linking a login flow enables automatic refresh.
                    </Callout>
                  )}

                  <div className="af-a5-card">
                    <div className="af-a5-split-head">
                      <strong className="af-a5-card-title">How this will be sent on the wire</strong>
                      <div className="af-a5-inline">
                        <span className="af-a5-tag">{wire.location}</span>
                        <Button tier="secondary" size="sm" onClick={copyWire}>
                          Copy
                        </Button>
                      </div>
                    </div>
                    <pre className="af-a5-well">{wire.text}</pre>
                    {prefixNeedsSpace && (
                      <Callout tone="warning" compact>
                        The prefix has no trailing space, so it runs straight into the value.
                      </Callout>
                    )}
                    <div className="af-a5-hint">
                      {storedCredentialSummary(form)}
                      {form.has_value === true && !form.token_value
                        ? ' The Value box is empty, so a Save leaves what is stored alone.'
                        : ' The preview is the Value box, as it will be sent.'}
                    </div>
                  </div>

                  <div className="af-a5-form-grid">
                    <div>
                      <Form.Label htmlFor="af-ms-name" className="af-a5-muted mb-1">Name</Form.Label>
                      <Form.Control
                        id="af-ms-name"
                        size="sm"
                        placeholder="e.g. admin session, low-priv user"
                        value={form.name}
                        onChange={(e) => setField({ name: e.target.value })}
                      />
                    </div>
                    <div>
                      <Form.Label htmlFor="af-ms-type" className="af-a5-muted mb-1">Type</Form.Label>
                      <Form.Select
                        id="af-ms-type"
                        size="sm"
                        value={form.token_type}
                        onChange={(e) => changeType(e.target.value)}
                      >
                        {TOKEN_TYPES.map((t) => (
                          <option key={t.value} value={t.value}>{t.label}</option>
                        ))}
                      </Form.Select>
                    </div>
                  </div>

                  {(form.token_type === 'header' || form.token_type === 'api_key') && (
                    <div className="af-a5-form-grid">
                      <div>
                        <Form.Label htmlFor="af-ms-header" className="af-a5-muted mb-1">Header name</Form.Label>
                        <Form.Control
                          id="af-ms-header"
                          size="sm"
                          placeholder="Authorization"
                          value={form.header_name}
                          onChange={(e) => setField({ header_name: e.target.value })}
                        />
                      </div>
                      <div>
                        <Form.Label htmlFor="af-ms-prefix" className="af-a5-muted mb-1">Value prefix</Form.Label>
                        <Form.Control
                          id="af-ms-prefix"
                          size="sm"
                          placeholder="Bearer "
                          value={form.value_prefix}
                          onChange={(e) => setField({ value_prefix: e.target.value })}
                        />
                      </div>
                    </div>
                  )}

                  {form.token_type === 'bearer' && (
                    <div className="af-a5-hint">
                      Bearer pins the header to <code>Authorization</code> and the prefix to <code>Bearer </code>.
                    </div>
                  )}

                  {form.token_type === 'cookie' && (
                    <div>
                      <Form.Label htmlFor="af-ms-cookie" className="af-a5-muted mb-1">Cookie name</Form.Label>
                      <Form.Control
                        id="af-ms-cookie"
                        size="sm"
                        placeholder="session"
                        value={form.cookie_name}
                        onChange={(e) => setField({ cookie_name: e.target.value })}
                      />
                    </div>
                  )}

                  {form.token_type === 'query' && (
                    <div>
                      <Form.Label htmlFor="af-ms-param" className="af-a5-muted mb-1">Query parameter name</Form.Label>
                      <Form.Control
                        id="af-ms-param"
                        size="sm"
                        placeholder="token"
                        value={form.param_name}
                        onChange={(e) => setField({ param_name: e.target.value })}
                      />
                    </div>
                  )}

                  <div>
                    <Form.Label htmlFor="af-ms-value" className="af-a5-muted mb-1">Value</Form.Label>
                    <Form.Control
                      id="af-ms-value"
                      as="textarea"
                      rows={3}
                      className="af-mono"
                      placeholder={
                        form.has_value === true
                          ? 'Empty leaves the stored credential alone. Paste a new one to replace it.'
                          : 'Paste the token as issued, with no prefix'
                      }
                      value={form.token_value}
                      onChange={(e) => setField({ token_value: e.target.value })}
                    />
                    <div className="af-a5-hint mt-1">
                      {storedCredentialSummary(form)} Leave the scheme out; the prefix field adds it.
                    </div>
                  </div>

                  {form.token_type === 'cookie' && (
                    <div className="af-a5-form-grid">
                      <div>
                        <Form.Label className="af-a5-hint mb-1">Cookie path</Form.Label>
                        <Form.Control
                          size="sm"
                          placeholder="/"
                          value={form.cookie_path}
                          onChange={(e) => setField({ cookie_path: e.target.value })}
                        />
                      </div>
                      <div>
                        <Form.Label className="af-a5-hint mb-1">Cookie domain</Form.Label>
                        <Form.Control
                          size="sm"
                          placeholder={targetHost || 'example.com'}
                          value={form.cookie_domain}
                          onChange={(e) => setField({ cookie_domain: e.target.value })}
                        />
                      </div>
                      <div>
                        <Form.Label className="af-a5-hint mb-1">SameSite</Form.Label>
                        <Form.Select
                          size="sm"
                          value={form.cookie_samesite}
                          onChange={(e) => setField({ cookie_samesite: e.target.value })}
                        >
                          {SAMESITE_OPTIONS.map((s) => (
                            <option key={s || 'none'} value={s}>{s || 'not set'}</option>
                          ))}
                        </Form.Select>
                      </div>
                      <div className="af-a5-inline">
                        <Form.Check
                          type="switch"
                          id="cookie-secure"
                          className="af-a5-muted"
                          label="Secure"
                          checked={form.cookie_secure}
                          onChange={(e) => setField({ cookie_secure: e.target.checked })}
                        />
                        <Form.Check
                          type="switch"
                          id="cookie-httponly"
                          className="af-a5-muted"
                          label="HttpOnly"
                          checked={form.cookie_httponly}
                          onChange={(e) => setField({ cookie_httponly: e.target.checked })}
                        />
                      </div>
                    </div>
                  )}

                  <div>
                    <Form.Label className="af-a5-muted mb-1">Scoped to domains</Form.Label>
                    <div className="af-a5-inline">
                      {form.scope_domains.map((d) => (
                        <span key={d} className="af-a5-tag">
                          {d}
                          <button
                            type="button"
                            className="af-option-chip-remove"
                            aria-label={`Remove ${d}`}
                            onClick={() => removeDomain(d)}
                          >
                            &times;
                          </button>
                        </span>
                      ))}
                    </div>
                    <Form.Control
                      size="sm"
                      className="mt-1"
                      placeholder={
                        form.scope_domains.length === 0
                          ? `Empty means ${targetHost || "the target's own domain"} only`
                          : 'Add another host, then press Enter'
                      }
                      value={domainDraft}
                      onChange={(e) => {
                        if (e.target.value.endsWith(',')) addDomain(e.target.value);
                        else setDomainDraft(e.target.value);
                      }}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') { e.preventDefault(); addDomain(domainDraft); }
                        if (e.key === 'Backspace' && domainDraft === '' && form.scope_domains.length > 0) {
                          removeDomain(form.scope_domains[form.scope_domains.length - 1]);
                        }
                      }}
                      onBlur={() => addDomain(domainDraft)}
                    />
                  </div>

                  <div className="af-a5-form-grid">
                    <div>
                      <Form.Label htmlFor="token-flow" className="af-a5-muted mb-1">
                        Auth flow (optional)
                      </Form.Label>
                      {renderFlowSelect(form.auth_flow_id, (v) => setField({ auth_flow_id: v }), 'token-flow')}
                    </div>
                    <div>
                      <Form.Label htmlFor="af-ms-expires" className="af-a5-muted mb-1">Expires at</Form.Label>
                      <Form.Control
                        id="af-ms-expires"
                        size="sm"
                        type="datetime-local"
                        value={form.expires_at}
                        onChange={(e) => setField({ expires_at: e.target.value })}
                      />
                    </div>
                    <div className="af-a5-inline">
                      <Form.Check
                        type="switch"
                        id="token-active"
                        className="af-a5-muted"
                        label="Active"
                        checked={form.is_active}
                        onChange={(e) => setField({ is_active: e.target.checked })}
                      />
                    </div>
                  </div>

                  <div>
                    <Form.Label htmlFor="af-ms-notes" className="af-a5-muted mb-1">Notes</Form.Label>
                    <Form.Control
                      id="af-ms-notes"
                      size="sm"
                      placeholder="Which account this belongs to and what role it has"
                      value={form.notes}
                      onChange={(e) => setField({ notes: e.target.value })}
                    />
                  </div>

                  {savedForForm && savedForForm.last_validation_status && (
                    <div className="af-a5-inline">
                      <span className={`af-a5-tag ${validationTagTone(savedForForm.last_validation_status)}`.trim()}>
                        {savedForForm.last_validation_status}
                      </span>
                      <span className="af-a5-hint">
                        {savedForForm.last_validated_at
                          ? `Checked ${new Date(savedForForm.last_validated_at).toLocaleString()}. `
                          : ''}
                        Test and refresh live in Refresh Sessions.
                      </span>
                    </div>
                  )}
                </div>
              }
            />
          )}
        </div>
      )}
    </AppModal>
  );
}
