import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Button, Callout } from '../components/ui';
import { showToast } from '../components/ui/ToastProvider';
import { useAuth } from '../contexts/AuthContext';
import { workflowForTargetType } from '../data/targetTypes';
import { useWorkspace } from './WorkspaceContext';
import {
  GIVES_OPTIONS,
  TAKES_OPTIONS,
  buildCustomToolSpecPayload,
  customToolWorkflows,
  defaultLabelForKey,
  deriveToolNameFromImage,
  downloadToolYaml,
  extractCustomPlaceholders,
  formatImageSize,
  givesLowLabel,
  parseToolDocumentText,
  registryDisplayName,
  renderPreviewCommand,
  shortDigest,
  takesLowLabel,
  toolSpecToYaml,
} from './shared/customToolHelpers';

const READ_MODES = [
  { value: 'lines', label: 'Each line is one result' },
  { value: 'json', label: 'A field in JSON' },
  { value: 'pattern', label: 'Text that matches a pattern' },
];

const SETTING_KINDS = [
  { value: 'number', label: 'Number' },
  { value: 'text', label: 'Text' },
  { value: 'switch', label: 'On or off' },
  { value: 'choice', label: 'Choice' },
];

function emptyDraft() {
  return {
    name: '',
    about: '',
    image: '',
    program: '',
    takes: 'subdomains',
    gives: 'subdomains',
    feed: 'file',
    command: '-l {targets}',
    settings: [],
    read: { mode: 'lines', field: '', pattern: '' },
    minutes: 30,
    size_bytes: 0,
  };
}

/**
 * Add / Edit your own tool form (BUILD.md section 7, screenshot 05-add-your-own-tool.png).
 * Four numbered boxes on the left, live "What people see" and "As a file" preview on the right.
 */
export default function AddCustomToolPage({ toolId = null, onBack, onSaved }) {
  const ws = useWorkspace();
  const { isAdmin, customToolsEnabled } = useAuth();
  const customTools = useMemo(
    () => (Array.isArray(ws.customTools) ? ws.customTools : []),
    [ws.customTools]
  );
  const existingTool = useMemo(
    () => (toolId ? customTools.find((t) => t.id === toolId) || null : null),
    [toolId, customTools]
  );

  const [draft, setDraft] = useState(() => emptyDraft());
  const [nameEdited, setNameEdited] = useState(false);
  const [lookupBusy, setLookupBusy] = useState(false);
  const [lookupInfo, setLookupInfo] = useState(null);
  const [lookupError, setLookupError] = useState('');
  const [previewTab, setPreviewTab] = useState('form'); // 'form' | 'file'
  const [previewValues, setPreviewValues] = useState({});
  const [tryBusy, setTryBusy] = useState(false);
  const [tryResult, setTryResult] = useState(null);
  const [tryError, setTryError] = useState('');
  const [tryTargetId, setTryTargetId] = useState('');
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState('');
  const [fileError, setFileError] = useState('');
  const [targetHttpMeta, setTargetHttpMeta] = useState({ hasHeader: false, hasRate: false });

  const fileInputRef = useRef(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  // Hydrate when editing an existing tool.
  useEffect(() => {
    if (!existingTool) return;
    const spec = existingTool.spec || {};
    const settings = Array.isArray(spec.settings)
      ? spec.settings.map((s) => ({
          ...s,
          optionsText: Array.isArray(s.options) ? s.options.join(', ') : '',
        }))
      : [];
    setDraft({
      name: spec.name || existingTool.slug || '',
      about: spec.about || '',
      image: spec.image || existingTool.image || '',
      program: spec.program || '',
      takes: spec.takes || 'subdomains',
      gives: spec.gives || 'subdomains',
      feed: spec.feed || 'file',
      command: spec.command || '-l {targets}',
      settings,
      read: {
        mode: spec.read?.mode || 'lines',
        field: spec.read?.field || '',
        pattern: spec.read?.pattern || '',
      },
      minutes: Number(spec.minutes) || 30,
      size_bytes: Number(spec.size_bytes) || 0,
    });
    setNameEdited(true);
    const dig = shortDigest(spec.image || existingTool.image);
    if (dig) {
      setLookupInfo({
        registry: registryDisplayName(spec.image || existingTool.image),
        size_bytes: Number(spec.size_bytes) || 0,
        digestShort: dig,
      });
    }
  }, [existingTool]);

  // Synchronize settings rows whenever a new {word} placeholder is typed in the command.
  const syncPlaceholders = (nextCommand, prevSettings) => {
    const keys = extractCustomPlaceholders(nextCommand);
    const byKey = new Map((prevSettings || []).map((s) => [s.key, s]));
    return keys.map((key) => {
      if (byKey.has(key)) return byKey.get(key);
      return {
        key,
        label: defaultLabelForKey(key),
        kind: 'text',
        default: '',
        options: [],
        optionsText: '',
        adds: '',
      };
    });
  };

  const compatibleWorkflows = useMemo(
    () => customToolWorkflows(draft.takes, draft.gives),
    [draft.takes, draft.gives]
  );

  // Pick a matching target for "Try it" (prefer active target if it fits).
  const matchingTargets = useMemo(() => {
    const all = Array.isArray(ws.scopeTargets) ? ws.scopeTargets : [];
    const allowed = new Set(compatibleWorkflows);
    return all.filter((t) => allowed.has(workflowForTargetType(t.type)));
  }, [ws.scopeTargets, compatibleWorkflows]);

  const effectiveTryTarget = useMemo(() => {
    if (tryTargetId) {
      const explicit = matchingTargets.find((t) => t.id === tryTargetId);
      if (explicit) return explicit;
    }
    if (ws.activeTarget && matchingTargets.some((t) => t.id === ws.activeTarget.id)) {
      return ws.activeTarget;
    }
    return matchingTargets[0] || null;
  }, [tryTargetId, matchingTargets, ws.activeTarget]);

  // Check whether the open target has a custom header or rate limit so we can show the
  // single plain line in the form if the command does not use {header} or {rate} (BUILD.md section 7).
  useEffect(() => {
    const tid = effectiveTryTarget?.id;
    if (!tid) {
      setTargetHttpMeta({ hasHeader: false, hasRate: false });
      return;
    }
    let cancelled = false;
    fetch(`/api/flow-config/${encodeURIComponent(tid)}/engagement`)
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (cancelled || !data) return;
        const http = data.effective || {};
        // Every target has a general speed. Only one set on this target is passed to tools.
        const rate = Number(data.overrides?.max_rps || 0);
        setTargetHttpMeta({
          hasHeader: Boolean(String(http.custom_header_name || '').trim() && String(http.custom_header_value || '').trim()),
          hasRate: Number.isFinite(rate) && rate > 0,
        });
      })
      .catch(() => {
        if (!cancelled) setTargetHttpMeta({ hasHeader: false, hasRate: false });
      });
    return () => {
      cancelled = true;
    };
  }, [effectiveTryTarget?.id]);

  const yamlPreview = useMemo(() => {
    try {
      return toolSpecToYaml(draft);
    } catch {
      return '';
    }
  }, [draft]);

  if (!customToolsEnabled) {
    return (
      <div className="af-ct-page">
        <h1 id="af-section-title" tabIndex={-1}>Custom tools are turned off</h1>
        <p className="af-ct-muted">Set ARS0N_CUSTOM_TOOLS=1 on this installation to add your own tools.</p>
      </div>
    );
  }

  if (!isAdmin) {
    return (
      <div className="af-ct-page">
        <div className="af-ct-crumb">
          <a href="#/library" className="af-inline-link" onClick={(e) => { e.preventDefault(); onBack?.(); }}>
            Library
          </a>
          <span aria-hidden="true">/</span>
          <span>Add your own tool</span>
        </div>
        <h1 id="af-section-title" tabIndex={-1}>Admin access required</h1>
        <p className="af-ct-muted">Only an admin can add or edit custom Docker tools.</p>
      </div>
    );
  }

  const updateField = (key, value) => {
    setDraft((prev) => {
      const next = { ...prev, [key]: value };
      if (key === 'image') {
        if (!nameEdited) {
          next.name = deriveToolNameFromImage(value);
        }
        setLookupInfo(null);
        setLookupError('');
        setTryResult(null);
      }
      if (key === 'command') {
        next.settings = syncPlaceholders(value, prev.settings);
      }
      if (key === 'feed') {
        if (value === 'each' && prev.command.includes('{targets}') && !prev.command.includes('{target}')) {
          next.command = prev.command.replace('{targets}', '{target}');
        } else if (value === 'file' && prev.command.includes('{target}') && !prev.command.includes('{targets}')) {
          next.command = prev.command.replace('{target}', '{targets}');
        }
      }
      return next;
    });
  };

  const updateSetting = (idx, patch) => {
    setDraft((prev) => {
      const nextSettings = prev.settings.map((s, i) => {
        if (i !== idx) return s;
        const merged = { ...s, ...patch };
        if (patch.kind === 'switch') {
          merged.default = Boolean(merged.default === true || merged.default === 'true');
        } else if (patch.kind === 'choice') {
          const opts = String(merged.optionsText || '').split(',').map((x) => x.trim()).filter(Boolean);
          merged.options = opts;
          if (!merged.default && opts[0]) merged.default = opts[0];
        }
        if (patch.optionsText !== undefined) {
          const opts = String(patch.optionsText).split(',').map((x) => x.trim()).filter(Boolean);
          merged.options = opts;
          if (!opts.includes(merged.default)) merged.default = opts[0] || '';
        }
        return merged;
      });
      return { ...prev, settings: nextSettings };
    });
  };

  const handleAddSetting = () => {
    const existingKeys = new Set(draft.settings.map((s) => s.key));
    let n = 1;
    while (existingKeys.has(`setting_${n}`)) n += 1;
    const newKey = `setting_${n}`;
    const nextCmd = `${draft.command.trimEnd()} {${newKey}}`.trim();
    setDraft((prev) => ({
      ...prev,
      command: nextCmd,
      settings: syncPlaceholders(nextCmd, prev.settings),
    }));
  };

  const handleLookup = async () => {
    const rawImage = draft.image.trim();
    if (!rawImage || lookupBusy) return;
    setLookupBusy(true);
    setLookupError('');
    setLookupInfo(null);
    try {
      const res = await fetch('/api/custom-tools/lookup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ image: rawImage }),
      });
      if (!mountedRef.current) return;
      const body = await res.json().catch(() => null);
      if (!res.ok) {
        throw new Error(body?.message || body?.error || `Lookup failed (${res.status})`);
      }
      // The tag stays next to the digest for people to read. Only the digest runs.
      const named = String(body.image || '').split('@')[0];
      const lockedImage = named && body.digest ? `${named}@${body.digest}` : body.pinned_image || rawImage;
      const dig = shortDigest(body.digest || lockedImage);
      setDraft((prev) => ({
        ...prev,
        image: lockedImage,
        name: nameEdited && prev.name ? prev.name : deriveToolNameFromImage(body.image || lockedImage),
        size_bytes: Number(body.size_bytes) || prev.size_bytes || 0,
      }));
      setLookupInfo({
        registry: registryDisplayName(body.registry || lockedImage),
        size_bytes: Number(body.size_bytes) || 0,
        digestShort: dig,
      });
    } catch (err) {
      if (!mountedRef.current) return;
      setLookupError(err?.message || 'Could not look up that image.');
    } finally {
      if (mountedRef.current) setLookupBusy(false);
    }
  };

  const handleTryIt = async () => {
    if (!effectiveTryTarget || tryBusy) return;
    setTryBusy(true);
    setTryError('');
    setTryResult(null);
    try {
      const spec = buildCustomToolSpecPayload(draft);
      const res = await fetch('/api/custom-tools/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          spec,
          scope_target_id: effectiveTryTarget.id,
          settings: previewValues,
        }),
      });
      if (!mountedRef.current) return;
      const body = await res.json().catch(() => null);
      if (!res.ok) {
        throw new Error(body?.message || body?.error || `Try it failed (${res.status})`);
      }
      setTryResult(body);
    } catch (err) {
      if (!mountedRef.current) return;
      setTryError(err?.message || 'Could not run tool test.');
    } finally {
      if (mountedRef.current) setTryBusy(false);
    }
  };

  const handleOpenFile = async (e) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    setFileError('');
    try {
      const text = await file.text();
      const parsed = parseToolDocumentText(text);
      if (!parsed.ok) {
        setFileError(parsed.error);
        return;
      }
      // Opening a file only fills the form; nothing is pulled or saved until the person presses the button.
      setDraft(parsed.spec);
      setNameEdited(Boolean(parsed.spec.name));
      setLookupError('');
      setTryResult(null);
      setTryError('');
      const dig = shortDigest(parsed.spec.image);
      setLookupInfo(
        dig
          ? {
              registry: registryDisplayName(parsed.spec.image),
              size_bytes: parsed.spec.size_bytes || 0,
              digestShort: dig,
            }
          : null
      );
      showToast({ variant: 'success', title: `Loaded "${parsed.spec.name || file.name}" into the form` });
    } catch {
      setFileError('Could not read the selected file.');
    }
  };

  const handleSave = async () => {
    if (saving) return;
    setSaving(true);
    setSaveError('');
    try {
      const spec = buildCustomToolSpecPayload(draft);
      const url = existingTool ? `/api/custom-tools/${encodeURIComponent(existingTool.id)}` : '/api/custom-tools';
      const method = existingTool ? 'PUT' : 'POST';
      const res = await fetch(url, {
        method,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(spec),
      });
      const body = await res.json().catch(() => null);
      if (!res.ok) {
        throw new Error(body?.message || body?.error || `Save failed (${res.status})`);
      }
      await ws.fetchCustomTools?.();
      showToast({
        variant: 'success',
        title: existingTool ? `Saved "${spec.name}"` : `Added "${spec.name}" to your library`,
      });
      if (onSaved) onSaved(body);
      else onBack?.();
    } catch (err) {
      setSaveError(err?.message || 'Could not save tool.');
    } finally {
      setSaving(false);
    }
  };

  const displayName = draft.name.trim() || deriveToolNameFromImage(draft.image) || 'tool';
  const neededPlaceholder = draft.feed === 'each' ? '{target}' : '{targets}';
  const missingFeedToken = !draft.command.includes(neededPlaceholder);
  const missingHeaderHint = targetHttpMeta.hasHeader && !draft.command.includes('{header}');
  const missingRateHint = targetHttpMeta.hasRate && !draft.command.includes('{rate}');
  const isPinned = Boolean(shortDigest(draft.image));
  const previewCommand = renderPreviewCommand(
    draft.program.trim() || displayName,
    draft.command,
    draft.settings,
    previewValues,
    draft.feed
  );

  const imgStatusMessage = (() => {
    if (lookupBusy) return 'Pulling the image now. You can leave this page and come back if you want.';
    if (lookupError) return lookupError;
    if (lookupInfo) {
      const sizeStr = formatImageSize(lookupInfo.size_bytes);
      return `Found on ${lookupInfo.registry}${sizeStr ? `, ${sizeStr}` : ''}. Locked to this exact version (${lookupInfo.digestShort}).`;
    }
    if (!draft.image.trim()) return 'Only public images from Docker Hub, GitHub or Quay.';
    return 'Look it up to pull the image and lock it to an exact version.';
  })();

  const tryVerdict = (() => {
    if (tryBusy) return 'Running on up to 3 targets...';
    if (tryError) return tryError;
    if (!tryResult) return 'Not tried yet.';
    if (tryResult.error) return tryResult.error;
    const count = Array.isArray(tryResult.parsed_items) ? tryResult.parsed_items.length : 0;
    const givesLow = givesLowLabel(draft.gives);
    if (count > 0) {
      const dest = draft.gives === 'findings'
        ? 'They stay on the step.'
        : "They go into the same list as every other tool's.";
      return `${count} ${givesLow} found. ${dest}${tryResult.limit_note ? ` ${tryResult.limit_note}` : ''}`;
    }
    return `Nothing understood from the output (exit ${tryResult.exit_code}).${tryResult.limit_note ? ` ${tryResult.limit_note}` : ''}`;
  })();

  return (
    <div className="af-ct-page">
      <div className="af-ct-crumb">
        <a
          href="#/library"
          className="af-inline-link"
          onClick={(e) => {
            e.preventDefault();
            onBack?.();
          }}
        >
          Library
        </a>
        <span aria-hidden="true">/</span>
        <span>{existingTool ? `Edit ${existingTool.spec?.name || existingTool.slug}` : 'Add your own tool'}</span>
      </div>

      <div className="af-ct-head">
        <h1 id="af-section-title" tabIndex={-1}>
          {existingTool ? `Edit ${existingTool.spec?.name || existingTool.slug}` : 'Add your own tool'}
        </h1>
        <div className="af-ct-head-actions">
          <input
            ref={fileInputRef}
            type="file"
            accept=".yaml,.yml,.json,text/yaml,application/json"
            style={{ display: 'none' }}
            onChange={handleOpenFile}
          />
          <Button tier="secondary" size="md" onClick={() => fileInputRef.current?.click()}>
            Open a file
          </Button>
          {existingTool && (
            <Button tier="secondary" size="md" onClick={() => downloadToolYaml(existingTool)}>
              Export file
            </Button>
          )}
        </div>
      </div>

      {fileError && <Callout tone="danger" compact>{fileError}</Callout>}
      {saveError && <Callout tone="danger" compact>{saveError}</Callout>}

      <div className="af-ct-layout">
        <div className="af-ct-main">
          {/* Box 1: Which tool? */}
          <section className="af-ct-card" aria-labelledby="ct-box-1">
            <h2 id="ct-box-1">1. Which tool?</h2>
            <div className="af-ct-row">
              <label className="af-ct-field af-ct-field--wide">
                Public Docker image
                <input
                  type="text"
                  className="af-ct-input af-ct-input--mono"
                  placeholder="docker.io/projectdiscovery/tlsx:v1.5.0"
                  value={draft.image}
                  spellCheck={false}
                  onChange={(e) => updateField('image', e.target.value)}
                />
              </label>
              <Button
                tier="secondary"
                size="md"
                busy={lookupBusy}
                busyLabel="Looking up..."
                disabled={!draft.image.trim() || lookupBusy}
                onClick={handleLookup}
              >
                Look it up
              </Button>
            </div>
            <p
              role="status"
              className={`af-ct-status-note${lookupError ? ' is-error' : lookupInfo ? ' is-ok' : ''}`}
            >
              {imgStatusMessage}
            </p>
            <div className="af-ct-row">
              <label className="af-ct-field">
                Name
                <input
                  type="text"
                  className="af-ct-input"
                  maxLength={40}
                  placeholder="tlsx"
                  value={draft.name}
                  onChange={(e) => {
                    setNameEdited(true);
                    updateField('name', e.target.value);
                  }}
                />
              </label>
              <label className="af-ct-field af-ct-field--wide">
                What does it do?
                <input
                  type="text"
                  className="af-ct-input"
                  maxLength={200}
                  placeholder="Reads the names on each server's certificate."
                  value={draft.about}
                  onChange={(e) => updateField('about', e.target.value)}
                />
              </label>
            </div>
            <div className="af-ct-row">
              <label className="af-ct-field">
                Program (optional, replaces image entrypoint)
                <input
                  type="text"
                  className="af-ct-input af-ct-input--mono"
                  maxLength={128}
                  placeholder="Leave empty to use image default"
                  value={draft.program}
                  spellCheck={false}
                  onChange={(e) => updateField('program', e.target.value)}
                />
              </label>
              <label className="af-ct-field af-ct-field--sm">
                Time limit (min)
                <input
                  type="number"
                  className="af-ct-input"
                  min={1}
                  max={360}
                  value={draft.minutes}
                  onChange={(e) => updateField('minutes', e.target.value)}
                />
              </label>
            </div>
          </section>

          {/* Box 2: What goes in, what comes out? */}
          <section className="af-ct-card" aria-labelledby="ct-box-2">
            <h2 id="ct-box-2">2. What goes in, what comes out?</h2>
            <div className="af-ct-row">
              <label className="af-ct-field">
                Takes
                <select
                  className="af-ct-select"
                  value={draft.takes}
                  onChange={(e) => updateField('takes', e.target.value)}
                >
                  {TAKES_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>{opt.label}</option>
                  ))}
                </select>
              </label>
              <span className="af-ct-arrow" aria-hidden="true">
                <i className="bi bi-arrow-right" />
              </span>
              <label className="af-ct-field">
                Gives
                <select
                  className="af-ct-select"
                  value={draft.gives}
                  onChange={(e) => updateField('gives', e.target.value)}
                >
                  {GIVES_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>{opt.label}</option>
                  ))}
                </select>
              </label>
            </div>
            {compatibleWorkflows.length === 0 ? (
              <p className="af-ct-status-note is-error">
                Those two kinds do not belong to the same workflow type. Choose a matching pair.
              </p>
            ) : (
              <p className="af-ct-muted">
                {`Fits: ${compatibleWorkflows.map((w) => w.charAt(0).toUpperCase() + w.slice(1)).join(', ')} workflows.`}
              </p>
            )}

            <fieldset className="af-ct-radios">
              <legend>How targets are passed in</legend>
              <label className="af-ct-radio-label">
                <input
                  type="radio"
                  name="ct-feed"
                  checked={draft.feed === 'file'}
                  onChange={() => updateField('feed', 'file')}
                />
                <span>Whole list as one file ({'{targets}'})</span>
              </label>
              <label className="af-ct-radio-label">
                <input
                  type="radio"
                  name="ct-feed"
                  checked={draft.feed === 'each'}
                  onChange={() => updateField('feed', 'each')}
                />
                <span>One run per target ({'{target}'})</span>
              </label>
            </fieldset>

            <fieldset className="af-ct-radios">
              <legend>How to read what it prints</legend>
              {READ_MODES.map((m) => (
                <label key={m.value} className="af-ct-radio-label">
                  <input
                    type="radio"
                    name="ct-read-mode"
                    checked={draft.read.mode === m.value}
                    onChange={() => updateField('read', { ...draft.read, mode: m.value })}
                  />
                  <span>{m.label}</span>
                </label>
              ))}
            </fieldset>

            {draft.read.mode === 'json' && (
              <label className="af-ct-field">
                Field name (for example host or matched-at)
                <input
                  type="text"
                  className="af-ct-input af-ct-input--mono"
                  value={draft.read.field}
                  spellCheck={false}
                  onChange={(e) => updateField('read', { ...draft.read, field: e.target.value })}
                />
              </label>
            )}
            {draft.read.mode === 'pattern' && (
              <label className="af-ct-field">
                Pattern (Go RE2 regular expression; first group counts, or whole match)
                <input
                  type="text"
                  className="af-ct-input af-ct-input--mono"
                  value={draft.read.pattern}
                  spellCheck={false}
                  onChange={(e) => updateField('read', { ...draft.read, pattern: e.target.value })}
                />
              </label>
            )}
          </section>

          {/* Box 3: How do you run it? */}
          <section className="af-ct-card" aria-labelledby="ct-box-3">
            <h2 id="ct-box-3">3. How do you run it?</h2>
            <label className="af-ct-field">
              <span>{'Command. Put { } around anything people should be able to change.'}</span>
              <textarea
                rows={2}
                className="af-ct-textarea"
                spellCheck={false}
                value={draft.command}
                onChange={(e) => updateField('command', e.target.value)}
              />
            </label>
            {missingFeedToken && (
              <p className="af-ct-status-note is-error">
                {draft.feed === 'each'
                  ? 'Add {target} where the tool expects one target.'
                  : 'Add {targets} where the tool expects the file with your list.'}
              </p>
            )}
            {(missingHeaderHint || missingRateHint) && (
              <p className="af-ct-muted" data-testid="ct-header-rate-notice">
                {missingHeaderHint && missingRateHint
                  ? 'This target sets a custom header and speed limit. Add [-H {header}] and [-rl {rate}] if this tool supports them.'
                  : missingHeaderHint
                    ? 'This target sets a custom header. Add [-H {header}] if this tool supports it.'
                    : 'This target sets a speed limit. Add [-rl {rate}] if this tool supports it.'}
              </p>
            )}

            {draft.settings.length > 0 && (
              <div className="d-flex flex-column gap-2">
                {draft.settings.map((s, idx) => (
                  <div key={s.key} className="af-ct-setting-row">
                    <code className="af-ct-token">{`{${s.key}}`}</code>
                    <label className="af-ct-field">
                      Name people see
                      <input
                        type="text"
                        className="af-ct-input"
                        value={s.label}
                        onChange={(e) => updateSetting(idx, { label: e.target.value })}
                      />
                    </label>
                    <label className="af-ct-field af-ct-field--sm">
                      Kind
                      <select
                        className="af-ct-select"
                        value={s.kind}
                        onChange={(e) => updateSetting(idx, { kind: e.target.value })}
                      >
                        {SETTING_KINDS.map((k) => (
                          <option key={k.value} value={k.value}>{k.label}</option>
                        ))}
                      </select>
                    </label>
                    {s.kind === 'switch' ? (
                      <label className="af-ct-field">
                        Adds this when on
                        <input
                          type="text"
                          className="af-ct-input af-ct-input--mono"
                          placeholder="-verbose"
                          value={s.adds || ''}
                          onChange={(e) => updateSetting(idx, { adds: e.target.value })}
                        />
                      </label>
                    ) : s.kind === 'choice' ? (
                      <label className="af-ct-field">
                        Choices, with commas
                        <input
                          type="text"
                          className="af-ct-input"
                          placeholder="fast, deep"
                          value={s.optionsText ?? (Array.isArray(s.options) ? s.options.join(', ') : '')}
                          onChange={(e) => updateSetting(idx, { optionsText: e.target.value })}
                        />
                      </label>
                    ) : (
                      <label className="af-ct-field af-ct-field--sm">
                        Starts at
                        <input
                          type={s.kind === 'number' ? 'number' : 'text'}
                          className="af-ct-input"
                          value={s.default ?? ''}
                          onChange={(e) => updateSetting(idx, { default: e.target.value })}
                        />
                      </label>
                    )}
                  </div>
                ))}
              </div>
            )}

            <button type="button" className="af-ct-add-dashed" onClick={handleAddSetting}>
              Add a setting
            </button>
          </section>

          {/* Box 4: Try it */}
          <section className="af-ct-card" aria-labelledby="ct-box-4">
            <div className="af-ct-card-head">
              <h2 id="ct-box-4">4. Try it</h2>
              <div className="d-flex flex-wrap align-items-center gap-2">
                {matchingTargets.length > 1 && (
                  <select
                    aria-label="Target to try on"
                    className="af-ct-select"
                    style={{ width: 'auto' }}
                    value={effectiveTryTarget?.id || ''}
                    onChange={(e) => setTryTargetId(e.target.value)}
                  >
                    {matchingTargets.map((t) => (
                      <option key={t.id} value={t.id}>{t.scope_target}</option>
                    ))}
                  </select>
                )}
                <Button
                  tier="secondary"
                  size="md"
                  busy={tryBusy}
                  busyLabel="Running..."
                  disabled={!effectiveTryTarget || !isPinned || tryBusy || compatibleWorkflows.length === 0}
                  onClick={handleTryIt}
                >
                  {effectiveTryTarget
                    ? `Run on 3 ${takesLowLabel(draft.takes)} of ${effectiveTryTarget.scope_target}`
                    : 'No matching target yet'}
                </Button>
              </div>
            </div>

            {tryResult && (
              <div className="af-ct-try-grid">
                <div>
                  <span className="af-ct-pre-label">What it printed</span>
                  <pre className="af-ct-pre" data-testid="ct-try-raw">
                    {tryResult.raw_stdout || tryResult.raw_stderr || '(nothing printed)'}
                  </pre>
                </div>
                <div>
                  <span className="af-ct-pre-label">What the app understood</span>
                  <pre className="af-ct-pre" data-testid="ct-try-parsed">
                    {Array.isArray(tryResult.parsed_items) && tryResult.parsed_items.length > 0
                      ? tryResult.parsed_items.join('\n')
                      : 'Nothing'}
                  </pre>
                </div>
              </div>
            )}

            <p role="status" className={`af-ct-status-note${tryError ? ' is-error' : ''}`}>
              {tryVerdict}
            </p>
          </section>
        </div>

        {/* Right column: live preview + safety + save */}
        <aside className="af-ct-aside" aria-label="Tool preview">
          <div className="af-ct-tabs" role="tablist" aria-label="Preview view">
            <button
              type="button"
              role="tab"
              aria-selected={previewTab === 'form'}
              className={`af-ct-tab${previewTab === 'form' ? ' is-active' : ''}`}
              onClick={() => setPreviewTab('form')}
            >
              What people see
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={previewTab === 'file'}
              className={`af-ct-tab${previewTab === 'file' ? ' is-active' : ''}`}
              onClick={() => setPreviewTab('file')}
            >
              As a file
            </button>
          </div>

          {previewTab === 'form' ? (
            <section className="af-ct-card" aria-label="What people see">
              <div className="af-ct-card-head">
                <h2>{displayName}</h2>
                <span className="af-ct-yours">Yours</span>
              </div>
              {draft.about && <p className="af-ct-muted">{draft.about}</p>}
              {draft.settings.map((s) => {
                const val = previewValues[s.key] !== undefined ? previewValues[s.key] : s.default;
                if (s.kind === 'switch') {
                  const checked = val === true || val === 'true';
                  return (
                    <label key={s.key} className="af-ct-radio-label">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={(e) => setPreviewValues((p) => ({ ...p, [s.key]: e.target.checked }))}
                      />
                      <span>{s.label || s.key}</span>
                    </label>
                  );
                }
                if (s.kind === 'choice') {
                  const opts = Array.isArray(s.options) ? s.options : [];
                  return (
                    <fieldset key={s.key} className="af-ct-radios">
                      <legend>{s.label || s.key}</legend>
                      {opts.map((opt) => (
                        <label key={opt} className="af-ct-radio-label">
                          <input
                            type="radio"
                            name={`preview-${s.key}`}
                            checked={String(val) === opt}
                            onChange={() => setPreviewValues((p) => ({ ...p, [s.key]: opt }))}
                          />
                          <span>{opt}</span>
                        </label>
                      ))}
                    </fieldset>
                  );
                }
                return (
                  <label key={s.key} className="af-ct-field">
                    {s.label || s.key}
                    <input
                      type={s.kind === 'number' ? 'number' : 'text'}
                      className="af-ct-input"
                      value={val ?? ''}
                      onChange={(e) => setPreviewValues((p) => ({ ...p, [s.key]: e.target.value }))}
                    />
                  </label>
                );
              })}
              <div>
                <span className="af-ct-pre-label">Runs</span>
                <pre className="af-ct-pre" data-testid="ct-preview-command">{previewCommand}</pre>
              </div>
            </section>
          ) : (
            <section className="af-ct-card" aria-label="As a file">
              <p className="af-ct-muted">
                The whole tool is this one small text file. Send it to someone and they have your tool.
              </p>
              <pre className="af-ct-pre" data-testid="ct-preview-yaml">{yamlPreview}</pre>
              <div className="d-flex gap-2">
                <Button
                  tier="secondary"
                  size="sm"
                  onClick={() => {
                    navigator.clipboard?.writeText?.(yamlPreview);
                    showToast({ variant: 'success', title: 'Copied tool YAML' });
                  }}
                >
                  Copy
                </Button>
                <Button tier="secondary" size="sm" onClick={() => downloadToolYaml(draft)}>
                  Download YAML
                </Button>
              </div>
            </section>
          )}

          <section className="af-ct-card" aria-label="Save tool">
            <p className="af-ct-safety">
              {`This runs someone else's program on your computer. It gets the ${takesLowLabel(draft.takes)} you send it and the internet, but not your database, sign-ins or files.`}
            </p>
            <Button
              tier="primary"
              size="lg"
              busy={saving}
              busyLabel="Saving..."
              disabled={saving || !draft.name.trim() || !isPinned || compatibleWorkflows.length === 0 || missingFeedToken}
              onClick={handleSave}
            >
              {existingTool ? 'Save changes' : 'Add to my library'}
            </Button>
          </section>
        </aside>
      </div>
    </div>
  );
}
