import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Form, InputGroup } from 'react-bootstrap';
import {
  Button,
  Callout,
  ConfigureToolSheet,
  InlineConfirm,
  LoadingState,
  PickerTable,
  SegmentedControl,
  SettingsPane,
} from '../components/ui';
import { formatCount } from '../utils/formatters';

const MAX_RPS = 10;
const HARD_MAX_REQUESTS = 5000;
const HARD_MAX_REDIRECTS = 10;
const MAX_TIMEOUT_S = 60;

const ENGAGEMENT_DEFAULTS = {
  custom_header_name: '',
  custom_header_value: '',
  user_agent: '',
  user_agent_mode: 'replace',
  rps: 1,
  timeout_s: 15,
  max_requests: 250,
  max_redirects: 5,
  send_cookies: false,
  notes: '',
};

const DEFAULT_FRAMEWORK_USER_AGENT = 'ars0n-framework/2.0 (+authorized-testing)';

const FIELD_LABELS = {
  custom_header_name: 'header name',
  custom_header_value: 'header value',
  user_agent: 'User-Agent',
  user_agent_mode: 'User-Agent mode',
  rps: 'rate limit',
  timeout_s: 'timeout',
  max_requests: 'request budget',
  max_redirects: 'redirect depth',
  send_cookies: 'send cookies',
  notes: 'programme notes',
};

const PREVIEW_CONFIG = {
  methods: ['GET'],
  rps: 1,
  max_requests: HARD_MAX_REQUESTS,
  follow_redirects: true,
  max_redirects: 5,
  timeout_s: 15,
  include_query: false,
};

const HEADER_TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

const DETECTION_DEFAULTS = {
  methods: ['DELETE', 'GET', 'HEAD', 'OPTIONS', 'PATCH', 'POST', 'PUT'],
  rps: 1,
  max_requests: 250,
  max_redirects: 5,
  timeout_s: 15,
  follow_redirects: true,
  include_query: false,
  send_recorded_bodies: true,
  include_writes: false,
  include_infrastructure: false,
};

const DETECTION_METHODS = ['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'];
const METHOD_TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const BODYLESS_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

const SKIP_REASONS = {
  exclusion: 'Excluded by a safety rule',
  write_op: 'Likely writes, held back. Turn on "Replay recorded writes" to send them',
  infrastructure: 'Edge infrastructure or analytics beacon - turn on "Include infrastructure" to include',
  method: 'Verb not selected for this run',
  over_budget: 'Past the request budget',
  unusable_url: 'Row does not parse to an http(s) URL',
  host_excluded: 'Host switched off for this target',
  out_of_scope: 'Host not in scope for this target',
  deselected: 'Deselected in the Endpoints section',
};

const DETECTION_PREVIEW_CAP = 200;

function normalizeDetection(cfg) {
  const c = cfg && typeof cfg === 'object' ? cfg : {};
  const methods =
    Array.isArray(c.methods) && c.methods.length
      ? [...new Set(c.methods.map((m) => String(m).toUpperCase().trim()).filter(Boolean))].sort()
      : [...DETECTION_DEFAULTS.methods];
  const posNum = (v, d) => {
    const n = Number(v);
    return Number.isFinite(n) && n > 0 ? n : d;
  };
  return {
    methods,
    rps: posNum(c.rps, DETECTION_DEFAULTS.rps),
    max_requests: posNum(c.max_requests, DETECTION_DEFAULTS.max_requests),
    max_redirects: posNum(c.max_redirects, DETECTION_DEFAULTS.max_redirects),
    timeout_s: posNum(c.timeout_s, DETECTION_DEFAULTS.timeout_s),
    follow_redirects: c.follow_redirects !== false,
    include_query: Boolean(c.include_query),
    send_recorded_bodies: c.send_recorded_bodies !== false,
    include_writes: Boolean(c.include_writes),
    include_infrastructure: Boolean(c.include_infrastructure),
  };
}

function formatSeconds(total) {
  const s = Math.max(0, Math.round(Number(total) || 0));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  const rem = s % 60;
  if (m < 60) return rem ? `${m}m ${rem}s` : `${m}m`;
  const h = Math.floor(m / 60);
  return `${h}h ${m % 60}m`;
}

const LOCK_EXCLUSION = 'exclusion';
const LOCK_SCOPE = 'scope';

const ENGAGEMENT_API_FIELD = {
  custom_header_name: 'custom_header_name',
  custom_header_value: 'custom_header_value',
  user_agent: 'custom_user_agent',
  user_agent_mode: 'user_agent_mode',
  rps: 'max_rps',
  timeout_s: 'request_timeout_s',
  max_requests: 'max_requests_per_run',
  max_redirects: 'max_redirects',
  send_cookies: 'send_cookies',
  notes: 'programme_notes',
};

const ENGAGEMENT_LOCAL_FIELD = Object.fromEntries(
  Object.entries(ENGAGEMENT_API_FIELD).map(([local, api]) => [api, local])
);

function errorMessage(data, body, status) {
  if (data && typeof data.message === 'string' && data.message) return data.message;
  if (data && typeof data.error === 'string' && data.error) return data.error;
  if (body && body.length < 400) return body;
  return `Request failed (${status})`;
}

async function requestJSON(url, options) {
  const res = await fetch(url, options);
  const body = await res.text();
  let data = null;
  try {
    data = body ? JSON.parse(body) : null;
  } catch {
    data = null;
  }
  return { ok: res.ok, status: res.status, data, body };
}

function splitUrl(url) {
  const raw = String(url || '');
  try {
    const parsed = new URL(raw);
    return { host: parsed.host, path: `${parsed.pathname}${parsed.search}` || '/' };
  } catch {
    return { host: '', path: raw };
  }
}

const LOCAL_KEY_PREFIX = 'local:';

function rowKey(raw, url, method) {
  if (raw && raw.endpoint_key) return String(raw.endpoint_key);
  return `${LOCAL_KEY_PREFIX}${String(method || 'GET').toUpperCase()} ${String(url || '')}`;
}

const LOCK_BY_REASON = {
  exclusion: { kind: LOCK_EXCLUSION, label: 'EXCLUDED' },
  host_excluded: { kind: LOCK_SCOPE, label: 'SWITCHED OFF' },
  out_of_scope: { kind: LOCK_SCOPE, label: 'NOT IN SCOPE' },
};

function normalizeRow(raw) {
  const url = String((raw && raw.url) || '');
  const method = String((raw && raw.method) || 'GET').toUpperCase();
  const parsed = splitUrl(url);
  const host = String((raw && raw.host) || parsed.host || 'unknown host');
  const path = String((raw && raw.path) || parsed.path || '/');

  const reason = String((raw && raw.not_sent_reason) || '');
  const found = LOCK_BY_REASON[reason];
  const lock = found
    ? {
        kind: found.kind,
        label: found.label,
        pattern: String((raw && raw.pattern) || ''),
        reason: String((raw && raw.detail) || ''),
      }
    : null;

  const statuses = Array.isArray(raw && raw.observed_status_codes)
    ? raw.observed_status_codes.map(Number).filter((n) => Number.isFinite(n) && n > 0)
    : [];

  const sources = Array.isArray(raw && raw.sources)
    ? raw.sources.map(String).filter(Boolean)
    : raw && raw.source
      ? [String(raw.source)]
      : [];

  return {
    key: rowKey(raw, url, method),
    hasServerKey: Boolean(raw && raw.endpoint_key),
    url,
    method,
    host,
    path,
    sources,
    statuses,
    lock,
    selected: !(raw && raw.selected === false),
  };
}

function normalizeFallbackRows(plan) {
  const rows = [];
  const targets = plan && Array.isArray(plan.targets) ? plan.targets : [];
  targets.forEach((t) => {
    rows.push(normalizeRow({ ...t, selected: true }));
  });
  let setAside = 0;
  const skipped = plan && Array.isArray(plan.skipped) ? plan.skipped : [];
  skipped.forEach((s) => {
    if (!LOCK_BY_REASON[s && s.reason]) {
      setAside += 1;
      return;
    }
    rows.push(normalizeRow({ ...s, not_sent_reason: s.reason }));
  });
  return { rows, setAside };
}

function displayValue(field, value) {
  if (value === undefined || value === null || value === '') return 'not set';
  if (field === 'send_cookies') return value ? 'on' : 'off';
  if (field === 'rps') return `${value} req/s`;
  if (field === 'timeout_s') return `${value} s`;
  if (field === 'user_agent_mode') return value === 'append' ? 'append' : 'replace';
  return String(value);
}

const Field = ({ label, provenance, hint, children }) => (
  <div className="af-option-field">
    <div className="af-option-label-row flex-wrap">
      <span className="af-option-label">{label}</span>
      {provenance}
    </div>
    {children}
    {hint && <div className="af-option-hint">{hint}</div>}
  </div>
);

const RailRule = ({ icon, headline, children }) => (
  <div
    className="d-flex gap-3 py-3"
    style={{ borderBottom: '1px solid var(--border-hairline)' }}
  >
    <div
      className="flex-shrink-0 text-center"
      style={{ width: '2rem', color: 'var(--success-icon)', fontSize: 'var(--font-size-16)' }}
    >
      <i className={`bi ${icon}`} aria-hidden="true" />
    </div>
    <div style={{ minWidth: 0 }}>
      <div style={{ fontSize: 'var(--font-size-14)', fontWeight: 600, color: 'var(--text)' }}>
        {headline}
      </div>
      <div
        className="mt-1"
        style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)', lineHeight: 1.5 }}
      >
        {children}
      </div>
    </div>
  </div>
);

export const FlowConfigureModal = ({ show, handleClose, activeTarget }) => {
  const targetId = activeTarget && activeTarget.id;

  const [rows, setRows] = useState([]);
  const [deselected, setDeselected] = useState(() => new Set());
  const [savedDeselected, setSavedDeselected] = useState('[]');
  const [endpointsLoading, setEndpointsLoading] = useState(false);
  const [endpointsError, setEndpointsError] = useState('');
  const [endpointsSource, setEndpointsSource] = useState('');
  const [selectionSavable, setSelectionSavable] = useState(true);
  const [selectionNote, setSelectionNote] = useState('');
  const [selectionModel, setSelectionModel] = useState('');
  const [fallbackSetAside, setFallbackSetAside] = useState(0);
  const endpointsSeq = useRef(0);

  const [overrides, setOverrides] = useState({});
  const [savedOverrides, setSavedOverrides] = useState('{}');
  const [inherited, setInherited] = useState({});
  const [baseUserAgent, setBaseUserAgent] = useState('');
  const [engagementError, setEngagementError] = useState('');
  const [engagementAvailable, setEngagementAvailable] = useState(true);
  const [engagementNote, setEngagementNote] = useState('');

  const [detection, setDetection] = useState(() => ({ ...DETECTION_DEFAULTS }));
  const [savedDetection, setSavedDetection] = useState(JSON.stringify(DETECTION_DEFAULTS));
  const [detectionError, setDetectionError] = useState('');
  const [detectionAvailable, setDetectionAvailable] = useState(true);
  const [customMethod, setCustomMethod] = useState('');
  const [customMethodError, setCustomMethodError] = useState('');

  const [exclusions, setExclusions] = useState([]);
  const [exclusionsLoading, setExclusionsLoading] = useState(false);
  const [exclusionsError, setExclusionsError] = useState('');
  const [newPattern, setNewPattern] = useState('');
  const [newReason, setNewReason] = useState('');
  const [addingExclusion, setAddingExclusion] = useState(false);
  const [addExclusionError, setAddExclusionError] = useState('');
  const [pendingDeleteExclusion, setPendingDeleteExclusion] = useState(null);

  const [preview, setPreview] = useState(null);
  const [previewKey, setPreviewKey] = useState('');
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewError, setPreviewError] = useState('');
  const [showAllPreview, setShowAllPreview] = useState(false);

  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState('');
  const [saveNotice, setSaveNotice] = useState('');
  const noticeTimerRef = useRef(null);

  useEffect(() => () => {
    if (noticeTimerRef.current) clearTimeout(noticeTimerRef.current);
  }, []);

  const flashNotice = useCallback((msg) => {
    if (noticeTimerRef.current) clearTimeout(noticeTimerRef.current);
    setSaveNotice(msg);
    if (msg) {
      noticeTimerRef.current = setTimeout(() => setSaveNotice(''), 3000);
    }
  }, []);

  const loadEndpoints = useCallback(async () => {
    if (!targetId) return;
    const seq = endpointsSeq.current + 1;
    endpointsSeq.current = seq;
    setEndpointsLoading(true);
    setEndpointsError('');
    try {
      const primary = await requestJSON(`/api/flow-config/${targetId}/endpoints`);
      if (seq !== endpointsSeq.current) return;

      if (primary.ok && primary.data && Array.isArray(primary.data.endpoints)) {
        const normalized = primary.data.endpoints.map(normalizeRow);
        const off = new Set(normalized.filter((r) => !r.selected && !r.lock).map((r) => r.key));
        setRows(normalized);
        setDeselected(off);
        setSavedDeselected(JSON.stringify([...off].sort()));
        setEndpointsSource('api');
        setSelectionSavable(normalized.every((r) => r.hasServerKey));
        setSelectionNote('');
        setSelectionModel(String(primary.data.selection_model || ''));
        setFallbackSetAside(0);
        return;
      }

      const dryRun = await requestJSON(`/api/flow-detection/${targetId}/dry-run`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(PREVIEW_CONFIG),
      });
      if (seq !== endpointsSeq.current) return;

      if (!dryRun.ok || !dryRun.data) {
        setRows([]);
        setEndpointsSource('');
        setEndpointsError(
          primary.status === 404
            ? `This build has no endpoint selection API, and the detection preview it fell back to also failed: ${errorMessage(dryRun.data, dryRun.body, dryRun.status)}`
            : errorMessage(primary.data, primary.body, primary.status)
        );
        return;
      }

      const { rows: fallbackRows, setAside } = normalizeFallbackRows(dryRun.data);
      setRows(fallbackRows);
      setDeselected(new Set());
      setSavedDeselected('[]');
      setEndpointsSource('preview');
      setSelectionSavable(false);
      setSelectionModel('');
      setSelectionNote(
        'This server build does not expose the endpoint selection API '
          + '(/flow-config/{target}/endpoints), so the list below is read out of a detection preview '
          + 'and a selection made here cannot be saved. Everything shown is still real: the preview is '
          + 'computed by the server under your exclusion rules and this target\'s scope, and it sends '
          + 'no requests. Recorded response statuses are not part of a preview, so that column is empty.'
      );
      setFallbackSetAside(setAside);
    } catch (err) {
      if (seq === endpointsSeq.current) {
        setRows([]);
        setEndpointsSource('');
        setEndpointsError(`Could not reach the framework: ${err.message}`);
      }
    } finally {
      if (seq === endpointsSeq.current) setEndpointsLoading(false);
    }
  }, [targetId]);

  const loadEngagement = useCallback(async () => {
    if (!targetId) return;
    setEngagementError('');
    try {
      const { ok, status, data, body } = await requestJSON(`/api/flow-config/${targetId}/engagement`);
      if (ok && data) {
        const rawOverrides = data.overrides && typeof data.overrides === 'object' ? data.overrides : {};
        const nextOverrides = {};
        Object.entries(rawOverrides).forEach(([apiField, value]) => {
          const local = ENGAGEMENT_LOCAL_FIELD[apiField];
          if (!local || value === null || value === undefined) return;
          nextOverrides[local] = value;
        });

        const effective = data.effective && typeof data.effective === 'object' ? data.effective : {};
        const source = effective.source && typeof effective.source === 'object' ? effective.source : {};
        const next = {};
        Object.keys(ENGAGEMENT_DEFAULTS).forEach((field) => {
          const apiField = ENGAGEMENT_API_FIELD[field];
          const value = effective[apiField];
          next[field] = {
            value: value === undefined || value === null ? ENGAGEMENT_DEFAULTS[field] : value,
            source: ['parent', 'global'].includes(source[apiField]) ? source[apiField] : 'default',
          };
        });

        if (!rawOverrides.send_cookies) delete nextOverrides.send_cookies;

        setOverrides(nextOverrides);
        setSavedOverrides(JSON.stringify(nextOverrides, Object.keys(ENGAGEMENT_DEFAULTS).sort()));
        setInherited(next);
        setBaseUserAgent(
          String((data.global && data.global.custom_user_agent) || DEFAULT_FRAMEWORK_USER_AGENT)
        );
        setEngagementAvailable(true);
        setEngagementNote('');
        return;
      }

      const missing = status === 404 && !(data && data.error);
      setEngagementAvailable(false);
      setOverrides({});
      setSavedOverrides('{}');
      const fallbackInherited = {};
      Object.keys(ENGAGEMENT_DEFAULTS).forEach((field) => {
        fallbackInherited[field] = { value: ENGAGEMENT_DEFAULTS[field], source: 'default' };
      });
      setInherited(fallbackInherited);
      setEngagementNote(
        missing
          ? 'This server build does not expose the per-target engagement API '
            + '(/flow-config/{target}/engagement), so nothing in this section can be saved. Until it '
            + 'does, the global custom header, User-Agent and rate limit in Settings are what every '
            + 'target gets, including this one. The values below are the framework defaults.'
          : `The engagement configuration could not be read: ${errorMessage(data, body, status)}`
      );
    } catch (err) {
      setEngagementAvailable(false);
      setEngagementError(`Could not reach the framework: ${err.message}`);
    }
  }, [targetId]);

  const loadDetection = useCallback(async () => {
    if (!targetId) return;
    setDetectionError('');
    try {
      const { ok, status, data, body } = await requestJSON(`/api/flow-config/${targetId}/detection`);
      if (ok && data && data.config) {
        const norm = normalizeDetection(data.config);
        setDetection(norm);
        setSavedDetection(JSON.stringify(norm));
        setDetectionAvailable(true);
        return;
      }
      if (status === 404) {
        setDetectionAvailable(false);
        setDetection({ ...DETECTION_DEFAULTS });
        setSavedDetection(JSON.stringify(DETECTION_DEFAULTS));
        setDetectionError(
          'This server build does not expose the detection config API '
            + '(/flow-config/{target}/detection), so nothing in this section can be saved. Detect Flows '
            + 'will run on the framework defaults shown below.'
        );
        return;
      }
      // Not loaded means not saved, or the values on screen would replace the stored ones.
      setDetectionAvailable(false);
      setDetectionError(errorMessage(data, body, status));
    } catch (err) {
      setDetectionAvailable(false);
      setDetectionError(`Could not reach the framework: ${err.message}`);
    }
  }, [targetId]);

  const loadExclusions = useCallback(async () => {
    if (!targetId) return;
    setExclusionsLoading(true);
    setExclusionsError('');
    try {
      const { ok, status, data, body } = await requestJSON(`/api/flow-detection/${targetId}/exclusions`);
      if (ok && data && Array.isArray(data.exclusions)) {
        setExclusions(data.exclusions);
        return;
      }
      if (status === 404) {
        setExclusions([]);
        return;
      }
      setExclusionsError(errorMessage(data, body, status));
    } catch (err) {
      setExclusionsError(`Could not reach the framework: ${err.message}`);
    } finally {
      setExclusionsLoading(false);
    }
  }, [targetId]);

  useEffect(() => {
    if (!show || !targetId) return;
    setSaveError('');
    setSaveNotice('');
    setEngagementError('');
    setCustomMethod('');
    setCustomMethodError('');
    setNewPattern('');
    setNewReason('');
    setAddExclusionError('');
    setPendingDeleteExclusion(null);
    setPreview(null);
    setPreviewKey('');
    setPreviewError('');
    setShowAllPreview(false);
    loadEndpoints();
    loadEngagement();
    loadDetection();
    loadExclusions();
  }, [show, targetId, loadEndpoints, loadEngagement, loadDetection, loadExclusions]);

  const selectableRows = useMemo(() => rows.filter((r) => !r.lock), [rows]);
  const lockedRows = useMemo(() => rows.filter((r) => r.lock), [rows]);
  const excludedCount = useMemo(
    () => lockedRows.filter((r) => r.lock.kind === LOCK_EXCLUSION).length,
    [lockedRows]
  );

  const selectedKeySet = useMemo(() => {
    const s = new Set();
    selectableRows.forEach((r) => {
      if (!deselected.has(r.key)) s.add(r.key);
    });
    return s;
  }, [selectableRows, deselected]);

  const selectedCount = selectedKeySet.size;

  const handleEndpointSelectionChange = (nextSelected) => {
    const nextDeselected = new Set();
    selectableRows.forEach((r) => {
      if (!nextSelected.has(r.key)) nextDeselected.add(r.key);
    });
    setDeselected(nextDeselected);
    setSaveNotice('');
  };

  const setHostSelected = (hostRows, on) => {
    const keys = hostRows.filter((r) => !r.lock).map((r) => r.key);
    setDeselected((prev) => {
      const next = new Set(prev);
      keys.forEach((k) => {
        if (on) next.delete(k);
        else next.add(k);
      });
      return next;
    });
    setSaveNotice('');
  };

  const touchDetection = () => {
    setSaveNotice('');
    setSaveError('');
  };

  const toggleMethod = (m) => {
    setDetection((prev) => {
      const set = new Set(prev.methods);
      if (set.has(m)) {
        if (set.size <= 1) return prev;
        set.delete(m);
      } else {
        set.add(m);
      }
      return { ...prev, methods: [...set].sort() };
    });
    touchDetection();
  };

  const addCustomMethod = () => {
    const m = customMethod.trim().toUpperCase();
    if (!m) return;
    if (!METHOD_TOKEN.test(m)) {
      setCustomMethodError(
        `"${customMethod.trim()}" is not a valid HTTP method token. A method is one or more of the `
          + 'characters A-Z, a-z, 0-9 and ! # $ % & \' * + - . ^ _ ` | ~, with no spaces.'
      );
      return;
    }
    setDetection((prev) => ({ ...prev, methods: [...new Set([...prev.methods, m])].sort() }));
    setCustomMethod('');
    setCustomMethodError('');
    touchDetection();
  };

  const setDetectField = (field, value) => {
    setDetection((prev) => ({ ...prev, [field]: value }));
    touchDetection();
  };

  const setDetectNumber = (field, raw, { min, max, integer }) => {
    const parsed = integer ? parseInt(raw, 10) : parseFloat(raw);
    if (!Number.isFinite(parsed)) return;
    setDetectField(field, Math.min(max, Math.max(min, parsed)));
  };

  const detectionHasBodyVerb = useMemo(
    () => detection.methods.some((m) => !BODYLESS_METHODS.has(m)),
    [detection.methods]
  );

  const runPreview = async () => {
    if (!targetId || previewLoading) return;
    setPreviewLoading(true);
    setPreviewError('');
    setShowAllPreview(false);
    const key = JSON.stringify(detection);
    try {
      const { ok, status, data, body } = await requestJSON(`/api/flow-detection/${targetId}/dry-run`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(detection),
      });
      if (ok && data) {
        setPreview(data);
        setPreviewKey(key);
      } else {
        setPreview(null);
        setPreviewError(errorMessage(data, body, status));
      }
    } catch (err) {
      setPreview(null);
      setPreviewError(`Could not reach the framework: ${err.message}`);
    } finally {
      setPreviewLoading(false);
    }
  };

  const addExclusion = async () => {
    const pattern = newPattern.trim();
    const reason = newReason.trim();
    if (!targetId || !pattern || !reason || addingExclusion) return;
    setAddingExclusion(true);
    setAddExclusionError('');
    try {
      const { ok, status, data, body } = await requestJSON(
        `/api/flow-detection/${targetId}/exclusions`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ pattern, reason }),
        }
      );
      if (ok && data && Array.isArray(data.exclusions)) {
        setExclusions(data.exclusions);
        setNewPattern('');
        setNewReason('');
        setPreview(null);
        setPreviewKey('');
      } else {
        setAddExclusionError(errorMessage(data, body, status));
      }
    } catch (err) {
      setAddExclusionError(`Could not reach the framework: ${err.message}`);
    } finally {
      setAddingExclusion(false);
    }
  };

  const deleteExclusion = async (id) => {
    if (!id) return;
    try {
      const { ok, status, data, body } = await requestJSON(`/api/flow-detection/exclusions/${id}`, {
        method: 'DELETE',
      });
      if (ok) {
        setExclusions((prev) => prev.filter((e) => e.id !== id));
        setPreview(null);
        setPreviewKey('');
      } else {
        setExclusionsError(errorMessage(data, body, status));
      }
    } catch (err) {
      setExclusionsError(`Could not reach the framework: ${err.message}`);
    } finally {
      setPendingDeleteExclusion(null);
    }
  };

  const valueOf = useCallback(
    (field) => {
      if (Object.prototype.hasOwnProperty.call(overrides, field)) return overrides[field];
      const entry = inherited[field];
      return entry ? entry.value : ENGAGEMENT_DEFAULTS[field];
    },
    [overrides, inherited]
  );

  const provenanceOf = useCallback(
    (field) => {
      if (Object.prototype.hasOwnProperty.call(overrides, field)) return 'target';
      const entry = inherited[field];
      return entry ? entry.source : 'default';
    },
    [overrides, inherited]
  );

  const setField = (field, value) => {
    setOverrides((prev) => ({ ...prev, [field]: value }));
    setSaveNotice('');
    setSaveError('');
  };

  const clearField = (field) => {
    setOverrides((prev) => {
      const next = { ...prev };
      delete next[field];
      return next;
    });
    setSaveNotice('');
    setSaveError('');
  };

  const setNumberField = (field, raw, { min, max, integer }) => {
    const parsed = integer ? parseInt(raw, 10) : parseFloat(raw);
    if (!Number.isFinite(parsed)) return;
    setField(field, Math.min(max, Math.max(min, parsed)));
  };

  const headerName = String(valueOf('custom_header_name') || '').trim();
  const headerValue = String(valueOf('custom_header_value') || '');
  const uaMode = valueOf('user_agent_mode') === 'append' ? 'append' : 'replace';
  const uaText = String(valueOf('user_agent') || '');
  const sendCookies = Boolean(valueOf('send_cookies'));
  const rps = Number(valueOf('rps')) || 0;

  const headerProblem = useMemo(() => {
    if (!headerName && !headerValue.trim()) return '';
    if (!headerName) {
      return 'There is a header value with no header name. Nothing will be sent: a value on its own is not a header.';
    }
    if (!HEADER_TOKEN.test(headerName)) {
      return `"${headerName}" is not a legal header name. Use letters, digits and - _ . only, with no spaces and no colon: the colon is added for you.`;
    }
    if (!headerValue.trim()) {
      return 'There is a header name with no value. Most programmes are matching on the value (your researcher handle), so an empty one is the same as not sending it.';
    }
    return '';
  }, [headerName, headerValue]);

  const effectiveUA = useMemo(() => {
    if (uaMode === 'append') {
      const tag = uaText.trim();
      if (!tag) return { text: baseUserAgent, unknownBase: !baseUserAgent, appended: '' };
      return { text: baseUserAgent, unknownBase: !baseUserAgent, appended: tag };
    }
    return { text: uaText.trim(), unknownBase: false, appended: '' };
  }, [uaMode, uaText, baseUserAgent]);

  const currentDeselectedKey = useMemo(() => JSON.stringify([...deselected].sort()), [deselected]);
  const currentOverridesKey = useMemo(
    () => JSON.stringify(overrides, Object.keys(ENGAGEMENT_DEFAULTS).sort()),
    [overrides]
  );
  const currentDetectionKey = useMemo(() => JSON.stringify(detection), [detection]);

  const selectionDirty = selectionSavable && currentDeselectedKey !== savedDeselected;
  const engagementDirty = engagementAvailable && currentOverridesKey !== savedOverrides;
  const detectionDirty = detectionAvailable && currentDetectionKey !== savedDetection;
  const dirty = selectionDirty || engagementDirty || detectionDirty;

  const dirtyTabs = useMemo(() => {
    const s = new Set();
    if (selectionDirty) s.add('endpoints');
    if (detectionDirty) s.add('detection');
    if (engagementDirty) s.add('engagement');
    return s;
  }, [selectionDirty, detectionDirty, engagementDirty]);

  const blockedReason = useMemo(() => {
    if (!targetId) return 'No target selected.';
    if (headerProblem) return `Fix the custom header first. ${headerProblem}`;
    return null;
  }, [targetId, headerProblem]);

  const save = async () => {
    if (blockedReason || !dirty || saving) return false;
    setSaving(true);
    setSaveError('');
    setSaveNotice('');
    const done = [];
    const failed = [];
    try {
      if (selectionDirty) {
        const before = new Set(JSON.parse(savedDeselected));
        const now = [...deselected];
        const real = (k) => !k.startsWith(LOCAL_KEY_PREFIX);
        const toDeselect = now.filter((k) => real(k) && !before.has(k));
        const toReselect = [...before].filter((k) => real(k) && !deselected.has(k));

        let selectionFailed = '';
        for (const [keys, selected] of [
          [toDeselect, false],
          [toReselect, true],
        ]) {
          if (!keys.length || selectionFailed) continue;
          // eslint-disable-next-line no-await-in-loop
          const { ok, status, data, body } = await requestJSON(
            `/api/flow-config/${targetId}/endpoints/selection`,
            {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ endpoint_keys: keys, selected }),
            }
          );
          if (!ok) selectionFailed = errorMessage(data, body, status);
        }

        if (selectionFailed) {
          failed.push(`endpoint selection: ${selectionFailed}`);
        } else {
          setSavedDeselected(JSON.stringify(now.sort()));
          done.push(`${formatCount(selectedCount)} of ${formatCount(selectableRows.length)} endpoints selected`);
        }
      }

      if (detectionDirty) {
        const { ok, status, data, body } = await requestJSON(
          `/api/flow-config/${targetId}/detection`,
          {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(detection),
          }
        );
        if (!ok) {
          failed.push(`detection run config: ${errorMessage(data, body, status)}`);
        } else {
          const norm = data && data.config ? normalizeDetection(data.config) : detection;
          setDetection(norm);
          setSavedDetection(JSON.stringify(norm));
          const mc = norm.methods.length;
          done.push(
            `detection: ${mc} verb${mc === 1 ? '' : 's'}, up to ${norm.rps} req/s, budget ${formatCount(norm.max_requests)}`
          );
        }
      }

      if (engagementDirty) {
        const before = JSON.parse(savedOverrides);
        const cleared = Object.keys(before).filter(
          (f) => !Object.prototype.hasOwnProperty.call(overrides, f)
        );

        let engagementFailed = '';
        for (const field of cleared) {
          if (engagementFailed) continue;
          // eslint-disable-next-line no-await-in-loop
          const { ok, status, data, body } = await requestJSON(
            `/api/flow-config/${targetId}/engagement/${ENGAGEMENT_API_FIELD[field]}`,
            { method: 'DELETE' }
          );
          if (!ok) engagementFailed = `${FIELD_LABELS[field]}: ${errorMessage(data, body, status)}`;
        }

        if (!engagementFailed && Object.keys(overrides).length) {
          const payload = {};
          Object.entries(overrides).forEach(([field, value]) => {
            payload[ENGAGEMENT_API_FIELD[field]] = value;
          });
          if (payload.send_cookies) payload.acknowledge_state_risk = true;

          const { ok, status, data, body } = await requestJSON(
            `/api/flow-config/${targetId}/engagement`,
            {
              method: 'PUT',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify(payload),
            }
          );
          if (!ok) engagementFailed = errorMessage(data, body, status);
        }

        if (engagementFailed) {
          failed.push(`engagement rules: ${engagementFailed}`);
        } else {
          setSavedOverrides(currentOverridesKey);
          const count = Object.keys(overrides).length;
          done.push(
            count === 0
              ? 'no engagement overrides: this target inherits everything'
              : `${count} engagement field${count === 1 ? '' : 's'} set for this target`
          );
        }
      }
    } catch (err) {
      failed.push(`could not reach the framework: ${err.message}`);
    } finally {
      setSaving(false);
    }

    if (failed.length) {
      loadEndpoints();
      loadEngagement();
      loadDetection();
    }
    if (done.length) flashNotice(`Saved: ${done.join('; ')}.`);
    if (failed.length) setSaveError(`Not saved - ${failed.join('; ')}.`);
    return failed.length === 0;
  };

  const resetToDefaults = () => {
    setDeselected(new Set());
    setDetection({ ...DETECTION_DEFAULTS });
    setOverrides({});
    setSaveError('');
    setSaveNotice('');
  };

  const discard = () => {
    try {
      setDeselected(new Set(JSON.parse(savedDeselected)));
    } catch {
      setDeselected(new Set());
    }
    try {
      setDetection(JSON.parse(savedDetection));
    } catch {
      setDetection({ ...DETECTION_DEFAULTS });
    }
    try {
      setOverrides(JSON.parse(savedOverrides));
    } catch {
      setOverrides({});
    }
    setSaveError('');
    setSaveNotice('');
  };

  const draft = {
    status: 'ready',
    dirty,
    dirtyTabs,
    saving,
    saveError,
    saveNotice,
    saveNoticeTone: 'success',
    blockedReason,
    save,
    resetToDefaults,
    discard,
  };

  const renderProvenance = (field) => {
    const state = provenanceOf(field);
    const entry = inherited[field];
    const fallbackText = displayValue(field, entry ? entry.value : ENGAGEMENT_DEFAULTS[field]);
    const fallbackWord = { parent: 'the parent target', global: 'global settings' }[entry?.source] || 'the framework default';

    const labelText =
      state === 'target'
        ? 'set for this target'
        : state === 'parent'
          ? 'inherited from the parent target'
          : state === 'global'
            ? 'inherited from global settings'
            : 'framework default';

    const colorVar =
      state === 'target'
        ? 'var(--red-fg)'
        : state === 'default'
          ? 'var(--text-tertiary)'
          : 'var(--info-text)';

    return (
      <span className="d-inline-flex align-items-center gap-2 flex-wrap">
        <span
          style={{
            fontSize: 'var(--font-size-12)',
            padding: '1px var(--space-2)',
            borderRadius: 'var(--radius-sm)',
            border: '1px solid var(--border-subtle)',
            color: colorVar,
          }}
        >
          {labelText}
        </span>
        {state === 'target' ? (
          <Button tier="link" size="sm" onClick={() => clearField(field)}>
            clear override, use {fallbackWord} ({fallbackText})
          </Button>
        ) : (
          <span style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-tertiary)' }}>
            {fallbackText}
          </span>
        )}
      </span>
    );
  };

  const renderEndpoints = () => {
    if (!targetId) return <Callout tone="info">No target selected.</Callout>;
    if (endpointsLoading && rows.length === 0) {
      return <LoadingState label="Reading every endpoint discovered on this target..." />;
    }
    if (endpointsError) {
      return (
        <Callout tone="danger" action={{ label: 'Try again', onClick: loadEndpoints }}>
          {endpointsError}
        </Callout>
      );
    }

    return (
      <div className="d-flex flex-column gap-3">
        <div>
          <h3 style={{ fontSize: 'var(--font-size-16)', fontWeight: 600, marginBottom: 'var(--space-1)' }}>
            Which endpoints active detection may touch
          </h3>
          <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
            Everything discovered on this target, ticked. Untick what you do not want a detection run
            to request. This is scoping, and it is reversible with one click, unlike an exclusion.
            {selectionModel && <span className="d-block mt-1">{selectionModel}</span>}
          </div>
        </div>

        {selectionNote && (
          <Callout tone="warning" compact>
            {selectionNote}
            {fallbackSetAside > 0 && (
              <div className="mt-1">
                {formatCount(fallbackSetAside)} more recorded endpoint
                {fallbackSetAside === 1 ? ' is' : 's are'} not listed because the preview set them aside.
              </div>
            )}
          </Callout>
        )}

        <div
          className="d-flex align-items-baseline gap-3 flex-wrap"
          style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}
        >
          <span className="af-tabular">
            <strong style={{ color: 'var(--text)' }}>{formatCount(selectedCount)}</strong> of{' '}
            <strong style={{ color: 'var(--text)' }}>{formatCount(selectableRows.length)}</strong>{' '}
            selectable endpoints selected
          </span>
          <span>
            <i className="bi bi-shield-lock-fill me-1" style={{ color: 'var(--danger-icon)' }} aria-hidden="true" />
            {formatCount(excludedCount)} excluded by a safety rule
          </span>
          <span>
            <i className="bi bi-shield-lock-fill me-1" style={{ color: 'var(--warning-icon)' }} aria-hidden="true" />
            {formatCount(lockedRows.length - excludedCount)} not in scope
          </span>
          {endpointsSource === 'preview' && <span>(from the detection preview)</span>}
        </div>

        <PickerTable
          tableId="flow-configure-endpoints"
          noun={{ one: 'endpoint', many: 'endpoints' }}
          rows={rows}
          rowKey={(r) => r.key}
          selection={selectedKeySet}
          onSelectionChange={handleEndpointSelectionChange}
          searchPlaceholder="Filter host, path, method or status"
          searchLabel="Filter the endpoint list"
          isRowSelectable={(r) =>
            r.lock
              ? r.lock.kind === LOCK_EXCLUSION
                ? 'Excluded by a safety rule. Not a checkbox: remove it in Detection run.'
                : 'No tool requests this host. You can allow it in the results of Manual crawling, under Hosts.'
              : true
          }
          renderLockedCheck={(r, reason) => (
            <span
              className="d-inline-block text-center"
              style={{
                width: '1.2rem',
                color: r.lock?.kind === LOCK_EXCLUSION ? 'var(--danger-icon)' : 'var(--warning-icon)',
              }}
              title={reason}
            >
              <i className="bi bi-shield-lock-fill" aria-hidden="true" />
            </span>
          )}
          groupBy={{
            key: (r) => r.host,
            checkbox: false,
            label: (host, hostRows) => {
              const selable = hostRows.filter((r) => !r.lock);
              const onCount = selable.filter((r) => !deselected.has(r.key)).length;
              const lockedCount = hostRows.length - selable.length;
              return (
                <div className="d-flex align-items-center gap-2 flex-wrap w-100">
                  <span className="af-mono" style={{ fontSize: 'var(--font-size-13)', fontWeight: 600, color: 'var(--text)' }}>
                    {host}
                  </span>
                  <span style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                    {formatCount(onCount)} of {formatCount(selable.length)} selected
                    {lockedCount > 0 ? ` \u00b7 ${formatCount(lockedCount)} locked` : ''}
                  </span>
                  <span
                    className="ms-auto d-inline-flex align-items-center gap-2"
                    onClick={(e) => e.stopPropagation()}
                  >
                    <Button
                      tier="link"
                      size="sm"
                      disabled={selable.length === 0}
                      onClick={() => setHostSelected(hostRows, true)}
                    >
                      all
                    </Button>
                    <Button
                      tier="link"
                      size="sm"
                      disabled={selable.length === 0}
                      onClick={() => setHostSelected(hostRows, false)}
                    >
                      none
                    </Button>
                  </span>
                </div>
              );
            },
          }}
          empty={{
            title: 'No endpoints discovered yet',
            description: 'Run the URL workflow, consolidate endpoints, or crawl the target and they will appear here.',
          }}
          columns={[
            {
              key: 'endpoint',
              label: 'Endpoint',
              type: 'text',
              accessor: (r) => `${r.method} ${r.host}${r.path} ${r.statuses.join(' ')} ${r.sources.join(' ')}`,
              render: (r) => {
                if (r.lock) {
                  const isExcl = r.lock.kind === LOCK_EXCLUSION;
                  return (
                    <div className="d-flex flex-column gap-1">
                      <div className="d-flex align-items-baseline gap-2 flex-wrap">
                        <span
                          style={{
                            fontSize: 'var(--font-size-12)',
                            padding: '0 var(--space-2)',
                            borderRadius: 'var(--radius-sm)',
                            border: `1px solid ${isExcl ? 'var(--danger-icon)' : 'var(--warning-icon)'}`,
                            color: isExcl ? 'var(--danger-text)' : 'var(--warning-text)',
                          }}
                        >
                          {r.lock.label}
                        </span>
                        <span
                          className="af-mono"
                          style={{
                            fontSize: 'var(--font-size-13)',
                            color: 'var(--text-tertiary)',
                            textDecoration: 'line-through',
                            wordBreak: 'break-all',
                          }}
                        >
                          {r.method} {r.path}
                        </span>
                      </div>
                      <div style={{ fontSize: 'var(--font-size-12)' }}>
                        {r.lock.pattern && (
                          <span style={{ color: 'var(--text-secondary)', marginRight: 'var(--space-2)' }}>
                            matched <code className="af-mono">{r.lock.pattern}</code>
                          </span>
                        )}
                        <span style={{ color: isExcl ? 'var(--danger-text)' : 'var(--warning-text)' }}>
                          {r.lock.reason ||
                            (isExcl
                              ? 'No reason was recorded with this rule.'
                              : 'No tool requests this host. You can allow it in the results of Manual crawling, under Hosts.')}
                        </span>
                      </div>
                    </div>
                  );
                }
                const on = !deselected.has(r.key);
                return (
                  <div className="d-flex align-items-center gap-2 flex-wrap" style={{ opacity: on ? 1 : 0.65 }}>
                    <span className="af-mono" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)', minWidth: '3.2rem' }}>
                      {r.method}
                    </span>
                    <span className="af-mono" style={{ fontSize: 'var(--font-size-13)', color: 'var(--text)', wordBreak: 'break-all' }}>
                      {r.path}
                    </span>
                    {r.statuses.length > 0 ? (
                      r.statuses.map((code) => (
                        <span key={code} className="af-mono af-tabular" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                          {code}
                        </span>
                      ))
                    ) : (
                      <span style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-tertiary)' }}>
                        no status recorded
                      </span>
                    )}
                    {r.sources.length > 0 && (
                      <span style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-tertiary)' }}>
                        {r.sources.join(' + ')}
                      </span>
                    )}
                    {!on && (
                      <span style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-tertiary)' }}>
                        not in this run
                      </span>
                    )}
                  </div>
                );
              },
            },
          ]}
        />
      </div>
    );
  };

  const renderPreviewBody = (p) => {
    const skipped = Array.isArray(p.skipped) ? p.skipped : [];
    const byReason = new Map();
    skipped.forEach((s) => {
      const r = String((s && s.reason) || 'other');
      if (!byReason.has(r)) byReason.set(r, []);
      byReason.get(r).push(s);
    });
    const targets = Array.isArray(p.targets) ? p.targets : [];
    const shownTargets = showAllPreview ? targets : targets.slice(0, DETECTION_PREVIEW_CAP);

    return (
      <div className="d-flex flex-column gap-3">
        {p.warning && <Callout tone="warning" compact>{p.warning}</Callout>}

        <div className="d-flex flex-wrap gap-4">
          <div>
            <div className="af-tabular" style={{ fontSize: 'var(--font-size-20)', fontWeight: 600, color: 'var(--text)' }}>
              {formatCount(Number(p.request_count || 0))}
            </div>
            <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>requests sent</div>
          </div>
          <div>
            <div className="af-tabular" style={{ fontSize: 'var(--font-size-20)', fontWeight: 600, color: 'var(--warning-text)' }}>
              {formatCount(Number(p.skipped_count || 0))}
            </div>
            <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>held back</div>
          </div>
          <div>
            <div className="af-tabular" style={{ fontSize: 'var(--font-size-20)', fontWeight: 600, color: 'var(--text)' }}>
              {formatSeconds(p.estimated_seconds)} - {formatSeconds(p.estimated_seconds_worst_case)}
            </div>
            <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
              estimate at {p.rps} req/s (worst case if everything redirects)
            </div>
          </div>
          <div>
            <div className="af-tabular" style={{ fontSize: 'var(--font-size-20)', fontWeight: 600, color: 'var(--text)' }}>
              {formatCount(Number(p.max_requests_worst_case || 0))}
            </div>
            <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>worst-case requests</div>
          </div>
        </div>

        {p.body_note && (
          <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
            {p.body_note}
          </div>
        )}

        {byReason.size > 0 && (
          <div className="d-flex flex-column gap-1">
            {[...byReason.entries()].map(([reason, list]) => (
              <div key={reason} style={{ fontSize: 'var(--font-size-13)', color: 'var(--warning-text)' }}>
                {SKIP_REASONS[reason] || reason} ({formatCount(list.length)})
              </div>
            ))}
          </div>
        )}

        {targets.length > 0 && (
          <div
            className="pt-2 d-flex flex-column gap-1"
            style={{
              borderTop: '1px solid var(--border-hairline)',
              maxHeight: '16rem',
              overflowY: 'auto',
            }}
          >
            {shownTargets.map((t, i) => (
              <div
                key={`${t.method}-${t.url}-${i}`}
                className="d-flex align-items-baseline gap-2"
                style={{ fontSize: 'var(--font-size-12)' }}
              >
                <span className="af-mono" style={{ minWidth: '3.5rem', color: 'var(--warning-text)' }}>
                  {t.method}
                </span>
                <span className="af-mono" style={{ color: 'var(--text)', wordBreak: 'break-all' }}>
                  {t.url}
                </span>
                {t.body_bytes ? (
                  <span style={{ color: 'var(--text-tertiary)' }}>+{t.body_bytes}b body</span>
                ) : null}
              </div>
            ))}
            {targets.length > shownTargets.length && (
              <Button tier="link" size="sm" onClick={() => setShowAllPreview(true)}>
                show the other {formatCount(targets.length - shownTargets.length)}
              </Button>
            )}
          </div>
        )}
      </div>
    );
  };

  const renderDetection = () => {
    const previewStale = preview && previewKey && previewKey !== currentDetectionKey;
    const targetCaps = [];
    if (provenanceOf('rps') === 'target') targetCaps.push(`rate to ${valueOf('rps')} req/s`);
    if (provenanceOf('max_requests') === 'target') targetCaps.push(`budget to ${formatCount(Number(valueOf('max_requests')))}`);
    if (provenanceOf('timeout_s') === 'target') targetCaps.push(`timeout to ${valueOf('timeout_s')} s`);
    if (provenanceOf('max_redirects') === 'target') targetCaps.push(`redirects to ${valueOf('max_redirects')}`);

    return (
      <div className="d-flex flex-column gap-3">
        <div>
          <h3 style={{ fontSize: 'var(--font-size-16)', fontWeight: 600, marginBottom: 'var(--space-1)' }}>
            How a detection run behaves
          </h3>
          <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
            Detect flows on the card sends only what this section allows: verbs, recorded query and
            body handling, and the two guards holding writes and edge infrastructure back.
          </div>
        </div>

        {detectionError && <Callout tone="warning" compact>{detectionError}</Callout>}

        <SettingsPane
          groups={[
            {
              key: 'verbs',
              title: 'Verbs',
              meta: `${detection.methods.length} selected`,
              fullWidth: true,
              content: (
                <div className="d-flex flex-column gap-2">
                  <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
                    A run only touches endpoints already observed answering that verb. All seven start on;
                    the last ticked verb cannot be emptied.
                  </div>
                  <div className="d-flex flex-wrap gap-2">
                    {DETECTION_METHODS.map((m) => {
                      const on = detection.methods.includes(m);
                      return (
                        <button
                          key={m}
                          id={`detect-method-${m}`}
                          type="button"
                          className="af-chip af-mono"
                          aria-pressed={on}
                          disabled={!detectionAvailable}
                          onClick={() => toggleMethod(m)}
                          title={on ? 'Click to remove this verb from the run.' : 'Click to add this verb to the run.'}
                        >
                          {on && <i className="bi bi-check2" aria-hidden="true" />}
                          <span>{m}</span>
                        </button>
                      );
                    })}
                    {detection.methods
                      .filter((m) => !DETECTION_METHODS.includes(m))
                      .map((m) => (
                        <button
                          key={m}
                          type="button"
                          className="af-chip af-mono"
                          aria-pressed="true"
                          disabled={!detectionAvailable}
                          onClick={() => toggleMethod(m)}
                          title="Custom verb. Click to remove it."
                        >
                          <span>{m}</span>
                          <i className="bi bi-x" aria-hidden="true" />
                        </button>
                      ))}
                  </div>
                  <div className="d-flex align-items-start gap-2" style={{ maxWidth: '28rem' }}>
                    <Form.Control
                      size="sm"
                      value={customMethod}
                      onChange={(e) => {
                        setCustomMethod(e.target.value);
                        setCustomMethodError('');
                      }}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') {
                          e.preventDefault();
                          addCustomMethod();
                        }
                      }}
                      placeholder="your own verb, e.g. PROPFIND"
                      spellCheck={false}
                      disabled={!detectionAvailable}
                      className="af-mono"
                    />
                    <Button
                      tier="secondary"
                      size="sm"
                      onClick={addCustomMethod}
                      disabled={!detectionAvailable || !customMethod.trim()}
                    >
                      Add
                    </Button>
                  </div>
                  {customMethodError && (
                    <Callout tone="warning" compact>{customMethodError}</Callout>
                  )}
                </div>
              ),
            },
            {
              key: 'pacing',
              title: 'Pacing',
              content: (
                <>
                  <Field label="Rate (req/s)">
                    <Form.Control
                      type="number"
                      size="sm"
                      min={0.1}
                      max={MAX_RPS}
                      step={0.1}
                      value={detection.rps}
                      onChange={(e) => setDetectNumber('rps', e.target.value, { min: 0.1, max: MAX_RPS })}
                      disabled={!detectionAvailable}
                      className="af-option-num-input"
                    />
                  </Field>
                  <Field label="Request budget">
                    <Form.Control
                      type="number"
                      size="sm"
                      min={1}
                      max={HARD_MAX_REQUESTS}
                      step={1}
                      value={detection.max_requests}
                      onChange={(e) =>
                        setDetectNumber('max_requests', e.target.value, {
                          min: 1,
                          max: HARD_MAX_REQUESTS,
                          integer: true,
                        })
                      }
                      disabled={!detectionAvailable}
                      className="af-option-num-input"
                    />
                  </Field>
                  <Field label="Timeout (s)">
                    <Form.Control
                      type="number"
                      size="sm"
                      min={1}
                      max={MAX_TIMEOUT_S}
                      step={1}
                      value={detection.timeout_s}
                      onChange={(e) =>
                        setDetectNumber('timeout_s', e.target.value, {
                          min: 1,
                          max: MAX_TIMEOUT_S,
                          integer: true,
                        })
                      }
                      disabled={!detectionAvailable}
                      className="af-option-num-input"
                    />
                  </Field>
                  <Field label="Redirect depth">
                    <Form.Control
                      type="number"
                      size="sm"
                      min={0}
                      max={HARD_MAX_REDIRECTS}
                      step={1}
                      value={detection.max_redirects}
                      onChange={(e) =>
                        setDetectNumber('max_redirects', e.target.value, {
                          min: 0,
                          max: HARD_MAX_REDIRECTS,
                          integer: true,
                        })
                      }
                      disabled={!detectionAvailable || !detection.follow_redirects}
                      className="af-option-num-input"
                    />
                  </Field>
                  <div
                    style={{
                      gridColumn: '1 / -1',
                      fontSize: 'var(--font-size-13)',
                      color: 'var(--text-secondary)',
                    }}
                  >
                    Ceilings are {MAX_RPS} req/s and {formatCount(HARD_MAX_REQUESTS)} requests.
                    Engagement rules can only tighten these:{' '}
                    {targetCaps.length
                      ? `${targetCaps.join(', ')}. Edit them in Engagement rules.`
                      : 'no engagement caps are set for this target.'}
                  </div>
                </>
              ),
            },
            {
              key: 'carries',
              title: 'What each request carries',
              fullWidth: true,
              content: (
                <div className="d-flex flex-column gap-3">
                  <Form.Check
                    type="switch"
                    id="detect-follow-redirects"
                    checked={detection.follow_redirects}
                    disabled={!detectionAvailable}
                    onChange={(e) => setDetectField('follow_redirects', e.target.checked)}
                    label={
                      <span>
                        Follow redirects
                        <span className="d-block" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                          Each redirect destination is re-checked against scope and exclusions before it is followed.
                        </span>
                      </span>
                    }
                  />
                  <Form.Check
                    type="switch"
                    id="detect-include-query"
                    checked={detection.include_query}
                    disabled={!detectionAvailable}
                    onChange={(e) => setDetectField('include_query', e.target.checked)}
                    label={
                      <span>
                        Send the recorded query string
                        <span className="d-block" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                          Off by default. Off deduplicates endpoints by path so /search?q=a and /search?q=b are one request.
                        </span>
                      </span>
                    }
                  />
                  {detectionHasBodyVerb && (
                    <Form.Check
                      type="switch"
                      id="detect-send-bodies"
                      checked={detection.send_recorded_bodies}
                      disabled={!detectionAvailable}
                      onChange={(e) => setDetectField('send_recorded_bodies', e.target.checked)}
                      label={
                        <span>
                          Send recorded bodies with body-taking verbs
                          <span className="d-block" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                            On by default. Off sends POST, PUT, and PATCH with an empty body.
                          </span>
                        </span>
                      }
                    />
                  )}
                </div>
              ),
            },
            {
              key: 'guards',
              title: 'Guards',
              fullWidth: true,
              content: (
                <div className="d-flex flex-column gap-3">
                  <Form.Check
                    type="switch"
                    id="detect-include-writes"
                    checked={detection.include_writes}
                    disabled={!detectionAvailable}
                    onChange={(e) => setDetectField('include_writes', e.target.checked)}
                    label={
                      <span>
                        Replay recorded writes
                        <span className="d-block" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                          Off by default. POST, PUT, PATCH and DELETE requests are held back, and so is any endpoint named like a change. A POST is still sent when it is clearly a read, such as a GraphQL query or a search.
                        </span>
                      </span>
                    }
                  />
                  <Form.Check
                    type="switch"
                    id="detect-include-infra"
                    checked={detection.include_infrastructure}
                    disabled={!detectionAvailable}
                    onChange={(e) => setDetectField('include_infrastructure', e.target.checked)}
                    label={
                      <span>
                        Include edge infrastructure and analytics
                        <span className="d-block" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                          Off by default. Cloudflare /cdn-cgi/* and analytics beacons are held with reason infrastructure unless enabled.
                        </span>
                      </span>
                    }
                  />
                </div>
              ),
            },
            {
              key: 'exclusions',
              title: 'Exclusions',
              meta: exclusions.length > 0 ? `${exclusions.length} active` : undefined,
              fullWidth: true,
              content: (
                <div className="d-flex flex-column gap-3">
                  <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
                    A safety statement with a written reason, enforced on every endpoint and redirect
                    destination. Takes effect immediately when added.
                  </div>

                  {exclusionsError && <Callout tone="danger" compact>{exclusionsError}</Callout>}

                  {exclusionsLoading ? (
                    <LoadingState label="Reading this target's exclusion rules..." />
                  ) : exclusions.length === 0 ? (
                    <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-tertiary)' }}>
                      No exclusions on this target yet.
                    </div>
                  ) : (
                    <div className="d-flex flex-column gap-2">
                      {exclusions.map((ex) => (
                        <div
                          key={ex.id}
                          className="p-2 d-flex flex-column gap-2"
                          style={{
                            borderLeft: '3px solid var(--danger-icon)',
                            background: 'var(--surface-panel)',
                            borderRadius: 'var(--radius-sm)',
                          }}
                        >
                          <div className="d-flex align-items-start justify-content-between gap-2">
                            <div style={{ minWidth: 0 }}>
                              <div className="af-mono" style={{ fontSize: 'var(--font-size-13)', color: 'var(--warning-text)', wordBreak: 'break-all' }}>
                                {ex.pattern}
                              </div>
                              <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                                {ex.reason}
                              </div>
                            </div>
                            {pendingDeleteExclusion !== ex.id && (
                              <Button
                                tier="link"
                                size="sm"
                                onClick={() => setPendingDeleteExclusion(ex.id)}
                                title="Remove this exclusion"
                              >
                                Remove
                              </Button>
                            )}
                          </div>
                          {pendingDeleteExclusion === ex.id && (
                            <InlineConfirm
                              open
                              tone="danger"
                              title={`Remove exclusion for ${ex.pattern}?`}
                              body="Removing this rule allows detection runs to reach this endpoint again."
                              confirmLabel="Remove exclusion"
                              cancelLabel="Keep"
                              onConfirm={() => deleteExclusion(ex.id)}
                              onCancel={() => setPendingDeleteExclusion(null)}
                            />
                          )}
                        </div>
                      ))}
                    </div>
                  )}

                  <div className="d-flex gap-2 flex-wrap align-items-start">
                    <Form.Control
                      size="sm"
                      style={{ flex: '1 1 12rem' }}
                      value={newPattern}
                      onChange={(e) => {
                        setNewPattern(e.target.value);
                        setAddExclusionError('');
                      }}
                      placeholder="/account/verify"
                      spellCheck={false}
                      className="af-mono"
                    />
                    <Form.Control
                      size="sm"
                      style={{ flex: '2 1 18rem' }}
                      value={newReason}
                      onChange={(e) => {
                        setNewReason(e.target.value);
                        setAddExclusionError('');
                      }}
                      placeholder="what this endpoint does, e.g. texts a verification code"
                      spellCheck={false}
                    />
                    <Button
                      tier="secondary"
                      size="sm"
                      busy={addingExclusion}
                      disabled={addingExclusion || !newPattern.trim() || !newReason.trim()}
                      onClick={addExclusion}
                    >
                      Add exclusion
                    </Button>
                  </div>
                  {addExclusionError && <Callout tone="warning" compact>{addExclusionError}</Callout>}
                </div>
              ),
            },
            {
              key: 'dry-run',
              title: 'Dry run',
              fullWidth: true,
              content: (
                <div className="d-flex flex-column gap-3">
                  <div className="d-flex align-items-center justify-content-between gap-2 flex-wrap">
                    <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
                      Computed by the server under your exclusions, scope, and engagement caps. Sends no requests.
                    </div>
                    <Button
                      tier="secondary"
                      size="sm"
                      busy={previewLoading}
                      disabled={!targetId || previewLoading}
                      onClick={runPreview}
                    >
                      {preview ? 'Re-run preview' : 'Preview what a run would send'}
                    </Button>
                  </div>
                  {previewError && <Callout tone="danger" compact>{previewError}</Callout>}
                  {previewStale && (
                    <Callout tone="warning" compact>
                      The configuration changed since this preview. Re-run it to see what a run would do now.
                    </Callout>
                  )}
                  {preview && renderPreviewBody(preview)}
                </div>
              ),
            },
          ]}
        />
      </div>
    );
  };

  const renderEngagement = () => (
    <div className="d-flex flex-column gap-3">
      <div>
        <h3 style={{ fontSize: 'var(--font-size-16)', fontWeight: 600, marginBottom: 'var(--space-1)' }}>
          What every request to this target has to carry
        </h3>
        <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
          Every tool that sends requests to this target uses the header, the User-Agent and a rate limit
          set here. What you leave unset comes from the target this one belongs to, then from global
          Settings. The help page Custom HTTP lists the few tools that cannot send a header or keep a
          rate.
        </div>
      </div>

      {engagementNote && <Callout tone="warning" compact>{engagementNote}</Callout>}
      {engagementError && <Callout tone="danger" compact>{engagementError}</Callout>}

      <div
        className="p-3 af-mono"
        style={{
          background: 'var(--surface-sunken)',
          border: '1px solid var(--border-subtle)',
          borderRadius: 'var(--radius-md)',
          fontSize: 'var(--font-size-12)',
          lineHeight: 1.6,
        }}
      >
        <div style={{ color: 'var(--text-tertiary)' }}>GET /some/path HTTP/1.1</div>
        <div style={{ color: 'var(--text-tertiary)' }}>
          Host: <span style={{ color: 'var(--info-text)' }}>{(activeTarget && activeTarget.scope_target) || 'target-host'}</span>
        </div>
        <div>
          <span style={{ color: 'var(--text-tertiary)' }}>User-Agent: </span>
          {effectiveUA.text ? (
            <span style={{ color: 'var(--info-text)' }}>{effectiveUA.text}</span>
          ) : (
            <span style={{ color: 'var(--text-tertiary)' }}>
              {effectiveUA.unknownBase && uaMode === 'append'
                ? '(whatever User-Agent this run would otherwise send)'
                : '(framework default User-Agent)'}
            </span>
          )}
          {effectiveUA.appended && <span style={{ color: 'var(--warning-text)' }}> {effectiveUA.appended}</span>}
        </div>
        {headerName && headerValue.trim() ? (
          <div style={{ color: 'var(--warning-text)' }}>
            {headerName}: {headerValue}
          </div>
        ) : (
          <div style={{ color: 'var(--text-tertiary)' }}>(no programme header)</div>
        )}
        <div>
          {sendCookies ? (
            <span style={{ color: 'var(--red-fg)' }}>Cookie: your saved session for this target</span>
          ) : (
            <span style={{ color: 'var(--text-tertiary)' }}>(no Cookie header: anonymous)</span>
          )}
        </div>
      </div>

      <SettingsPane
        groups={[
          {
            key: 'header',
            title: 'Programme header',
            content: (
              <>
                <Field label="Header name" provenance={renderProvenance('custom_header_name')}>
                  <Form.Control
                    size="sm"
                    value={String(valueOf('custom_header_name') || '')}
                    onChange={(e) => setField('custom_header_name', e.target.value)}
                    placeholder="X-HackerOne-Research"
                    spellCheck={false}
                    disabled={!engagementAvailable}
                    className="af-mono"
                  />
                </Field>
                <Field
                  label="Header value"
                  provenance={renderProvenance('custom_header_value')}
                  hint="Usually your researcher handle, exactly as the brief writes it."
                >
                  <Form.Control
                    size="sm"
                    value={String(valueOf('custom_header_value') || '')}
                    onChange={(e) => setField('custom_header_value', e.target.value)}
                    placeholder="researcher-handle"
                    spellCheck={false}
                    disabled={!engagementAvailable}
                    className="af-mono"
                  />
                </Field>
                {headerProblem && (
                  <div style={{ gridColumn: '1 / -1' }}>
                    <Callout tone="danger" compact>{headerProblem}</Callout>
                  </div>
                )}
              </>
            ),
          },
          {
            key: 'ua',
            title: 'User-Agent',
            content: (
              <>
                <Field
                  label="Mode"
                  provenance={renderProvenance('user_agent_mode')}
                  hint="Append adds a tag to a browser User-Agent; Replace sends the exact string."
                >
                  <SegmentedControl
                    ariaLabel="User-Agent mode"
                    value={uaMode}
                    onChange={(v) => setField('user_agent_mode', v)}
                    options={[
                      { value: 'replace', label: 'Replace' },
                      { value: 'append', label: 'Append tag' },
                    ]}
                  />
                </Field>
                <Field
                  label={uaMode === 'append' ? 'Tag to append' : 'Full User-Agent'}
                  provenance={renderProvenance('user_agent')}
                >
                  <Form.Control
                    size="sm"
                    value={uaText}
                    onChange={(e) => setField('user_agent', e.target.value)}
                    placeholder={uaMode === 'append' ? '<H1-handle>' : 'Mozilla/5.0 ...'}
                    spellCheck={false}
                    disabled={!engagementAvailable}
                    className="af-mono"
                  />
                </Field>
              </>
            ),
          },
          {
            key: 'pace',
            title: 'Pace and budget',
            content: (
              <>
                <Field
                  label="Rate limit"
                  provenance={renderProvenance('rps')}
                  hint={`= ${formatCount(Math.round(rps * 60))} requests per minute. Once you set it, each tool keeps to it. A rate typed in a tool's own settings wins.`}
                >
                  <div className="af-option-num-row">
                    <Form.Control
                      type="number"
                      size="sm"
                      min={0.1}
                      max={MAX_RPS}
                      step={0.05}
                      value={valueOf('rps')}
                      disabled={!engagementAvailable}
                      onChange={(e) => setNumberField('rps', e.target.value, { min: 0.1, max: MAX_RPS })}
                      className="af-option-num-input"
                    />
                    <span className="af-option-unit">req/s</span>
                  </div>
                </Field>
                <Field label="Request timeout" provenance={renderProvenance('timeout_s')}>
                  <div className="af-option-num-row">
                    <Form.Control
                      type="number"
                      size="sm"
                      min={1}
                      max={MAX_TIMEOUT_S}
                      value={valueOf('timeout_s')}
                      disabled={!engagementAvailable}
                      onChange={(e) =>
                        setNumberField('timeout_s', e.target.value, { min: 1, max: MAX_TIMEOUT_S, integer: true })
                      }
                      className="af-option-num-input"
                    />
                    <span className="af-option-unit">seconds</span>
                  </div>
                </Field>
                <Field label="Max requests per run" provenance={renderProvenance('max_requests')}>
                  <Form.Control
                    type="number"
                    size="sm"
                    min={1}
                    max={HARD_MAX_REQUESTS}
                    step={10}
                    value={valueOf('max_requests')}
                    disabled={!engagementAvailable}
                    onChange={(e) =>
                      setNumberField('max_requests', e.target.value, { min: 1, max: HARD_MAX_REQUESTS, integer: true })
                    }
                    className="af-option-num-input"
                  />
                </Field>
                <Field
                  label="Redirect depth"
                  provenance={renderProvenance('max_redirects')}
                  hint="Every hop is re-checked against scope and exclusions."
                >
                  <Form.Control
                    type="number"
                    size="sm"
                    min={0}
                    max={HARD_MAX_REDIRECTS}
                    value={valueOf('max_redirects')}
                    disabled={!engagementAvailable}
                    onChange={(e) =>
                      setNumberField('max_redirects', e.target.value, { min: 0, max: HARD_MAX_REDIRECTS, integer: true })
                    }
                    className="af-option-num-input"
                  />
                </Field>
              </>
            ),
          },
          {
            key: 'session-notes',
            title: 'Session and programme notes',
            fullWidth: true,
            content: (
              <div className="d-flex flex-column gap-3">
                <div>
                  <Form.Check
                    type="checkbox"
                    id="fcm-send-cookies"
                    checked={sendCookies}
                    disabled={!engagementAvailable}
                    onChange={(e) => setField('send_cookies', e.target.checked)}
                    label={
                      <span>
                        Send my saved session cookies
                        <span className="d-block" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                          Applies to Flow builder and Replay requests; active detection has no cookie jar.
                        </span>
                      </span>
                    }
                  />
                  <div className="mt-1">{renderProvenance('send_cookies')}</div>
                </div>

                <Field
                  label="Programme notes"
                  provenance={renderProvenance('notes')}
                  hint="Free text kept with this target for brief requirements, windows, and out-of-bounds notes."
                >
                  <Form.Control
                    as="textarea"
                    rows={5}
                    value={String(valueOf('notes') || '')}
                    onChange={(e) => setField('notes', e.target.value)}
                    placeholder="Rate caps, required headers, testing windows, excluded hosts..."
                    spellCheck={false}
                    disabled={!engagementAvailable}
                  />
                </Field>
              </div>
            ),
          },
        ]}
      />
    </div>
  );

  const renderRails = () => (
    <div className="d-flex flex-column gap-3">
      <div>
        <h3 style={{ fontSize: 'var(--font-size-16)', fontWeight: 600, marginBottom: 'var(--space-1)' }}>
          Enforced by the server, not by this screen
        </h3>
        <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
          Three rules hold whatever is configured here or in Detect flows. Enforced in{' '}
          <code className="af-mono">server/utils/flowDetectionActive.go</code> and{' '}
          <code className="af-mono">server/utils/detectedFlowRun.go</code>.
        </div>
      </div>

      <div
        className="px-3"
        style={{
          border: '1px solid var(--success-icon)',
          borderRadius: 'var(--radius-md)',
          background: 'var(--surface-panel)',
        }}
      >
        <RailRule icon="bi-slash-circle" headline="A host that is not in scope is never contacted.">
          Checked on the original endpoint and again on every redirect destination, so a redirect
          cannot walk a run onto a host you did not allow. Those hosts appear in the endpoint list
          padlocked.
        </RailRule>
        <RailRule icon="bi-speedometer2" headline="The engagement rate limit paces every request.">
          Applied per host with jitter, and a run may go slower than it but never faster. Ceilings
          are {MAX_RPS} req/s and {formatCount(HARD_MAX_REQUESTS)} requests per run. A run aborts on
          its own if the target answers 429 or 503.
        </RailRule>
        <RailRule icon="bi-arrow-repeat" headline="Conditional flows are bounded by an execution cap.">
          The budget counts steps executed, not steps defined, so a backwards edge cannot spin. A
          run stops at the cap and says which cap it hit.
        </RailRule>
      </div>
    </div>
  );

  const rail = [
    {
      key: 'endpoints',
      label: 'Endpoints',
      count: rows.length ? `${formatCount(selectedCount)}/${formatCount(selectableRows.length)}` : undefined,
      render: renderEndpoints,
    },
    {
      key: 'detection',
      label: 'Detection run',
      count: `${detection.methods.length}v`,
      render: renderDetection,
    },
    {
      key: 'engagement',
      label: 'Engagement rules',
      count: Object.keys(overrides).length > 0 ? Object.keys(overrides).length : undefined,
      render: renderEngagement,
    },
    {
      key: 'rails',
      label: 'Always true',
      render: renderRails,
    },
  ];

  const lead = activeTarget?.scope_target
    ? `${activeTarget.scope_target} \u00b7 HTTP request flows`
    : 'HTTP request flows';

  const metaText = dirty
    ? `Unsaved changes to ${[
        selectionDirty && 'endpoint selection',
        detectionDirty && 'detection run config',
        engagementDirty && 'engagement rules',
      ]
        .filter(Boolean)
        .join(', ')}`
    : "Saved and up to date. The card's Detect flows button runs on these values.";

  return (
    <ConfigureToolSheet
      show={show}
      onHide={handleClose}
      size="xl"
      title="Configure request flow detection"
      lead={lead}
      rail={rail}
      draft={draft}
      saveLabel="Save"
      saveDisabled={!dirty || Boolean(blockedReason)}
      metaText={metaText}
    />
  );
};

export default FlowConfigureModal;
