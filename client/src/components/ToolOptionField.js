import { useState } from 'react';
import { Form } from 'react-bootstrap';
import Button from './ui/Button';
import {
  asList,
  constraintSummary,
  hazardOf,
  isNumericKind,
  stepFor,
} from './toolOptionSchema';

const PROVENANCE_STYLE = {
  measured: { tone: 'success', fieldClass: 'is-measured' },
  runner: { tone: 'info', fieldClass: 'is-runner' },
  unverified: { tone: 'warning', fieldClass: 'is-unverified' },
};

export const provenanceStyle = (p) =>
  PROVENANCE_STYLE[p] || { tone: 'muted', fieldClass: '' };

function TriStateSwitch({ id, label, value, onChange, onBlur, disabled }) {
  const current = value === 'true' ? 'true' : value === 'false' ? 'false' : '';
  const choices = [
    { v: '', suffix: 'unset', label: 'Not set' },
    { v: 'true', suffix: 'on', label: 'On' },
    { v: 'false', suffix: 'off', label: 'Off' },
  ];
  return (
    <div className="af-option-tristate" role="group" id={id} aria-label={label}>
      {choices.map((c) => (
        <span key={c.suffix} className="af-option-tristate-item">
          <input
            type="radio"
            className="btn-check"
            name={id}
            id={`${id}-${c.suffix}`}
            autoComplete="off"
            disabled={disabled}
            checked={current === c.v}
            onChange={() => onChange(c.v)}
            onBlur={onBlur}
          />
          <label
            className={`af-option-tristate-label${current === c.v ? ' is-selected' : ''}`}
            htmlFor={`${id}-${c.suffix}`}
          >
            {c.label}
          </label>
        </span>
      ))}
    </div>
  );
}

function ChoiceList({ id, choices, selected, onChange, onBlur, disabled, invalid, describedBy }) {
  return (
    <div
      className={`af-option-choicelist${invalid ? ' is-invalid' : ''}`}
      onBlur={onBlur}
      aria-describedby={describedBy}
    >
      <div className="d-flex flex-wrap">
        {choices.map((c) => (
          <div key={c} style={{ width: '33%', minWidth: '150px' }}>
            <Form.Check
              type="checkbox"
              id={`${id}-${c}`}
              label={c}
              disabled={disabled}
              checked={selected.includes(c)}
              style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}
              onChange={(e) =>
                onChange(
                  e.target.checked ? [...selected, c] : selected.filter((s) => s !== c),
                )
              }
            />
          </div>
        ))}
      </div>
      <div className="d-flex align-items-center gap-3 mt-2">
        <Button
          tier="link"
          size="sm"
          disabled={disabled || selected.length === choices.length}
          onClick={() => onChange([...choices])}
        >
          Select all
        </Button>
        <Button
          tier="link"
          size="sm"
          disabled={disabled || selected.length === 0}
          onClick={() => onChange([])}
        >
          Clear
        </Button>
        <span className="af-option-note ms-auto">
          {selected.length === 0
            ? 'none selected, so the tool uses its own list'
            : `${selected.length} of ${choices.length} selected`}
        </span>
      </div>
    </div>
  );
}

function FreeList({ id, items, onChange, onBlur, disabled, invalid, minItems, placeholder, describedBy }) {
  const [draft, setDraft] = useState('');

  const addAll = (text) => {
    const next = String(text)
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean)
      .filter((v, i, all) => all.indexOf(v) === i && !items.includes(v));
    if (next.length === 0) return false;
    onChange([...items, ...next]);
    return true;
  };

  const commit = () => {
    addAll(draft);
    setDraft('');
  };

  const onPaste = (e) => {
    const text = e.clipboardData?.getData('text') ?? '';
    if (!text.includes('\n')) return;
    e.preventDefault();
    addAll(text);
    setDraft('');
  };

  return (
    <div className="d-flex flex-column gap-2">
      <div className="d-flex gap-2">
        <Form.Control
          id={id}
          className="custom-input"
          size="sm"
          type="text"
          disabled={disabled}
          isInvalid={invalid}
          aria-invalid={invalid || undefined}
          aria-describedby={describedBy}
          placeholder={placeholder || 'type a value and press Enter'}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onPaste={onPaste}
          onBlur={() => {
            commit();
            if (onBlur) onBlur();
          }}
          onKeyDown={(e) => {
            if (e.key === 'Enter') {
              e.preventDefault();
              commit();
            }
          }}
        />
        <Button
          tier="secondary"
          size="sm"
          disabled={disabled || draft.trim() === ''}
          onClick={commit}
        >
          Add
        </Button>
      </div>
      {items.length > 0 && (
        <div className="d-flex flex-wrap gap-1">
          {items.map((v) => (
            <span key={v} className="af-option-chip">
              <span>{v}</span>
              <button
                type="button"
                className="af-option-chip-remove"
                aria-label={`remove ${v}`}
                disabled={disabled}
                onClick={() => onChange(items.filter((x) => x !== v))}
              >
                <i className="bi bi-x" aria-hidden="true" />
              </button>
            </span>
          ))}
        </div>
      )}
      <div className="af-option-note">
        {items.length === 0
          ? 'Empty, so the tool uses its own default.'
          : `${items.length} entr${items.length === 1 ? 'y' : 'ies'}${
              minItems !== undefined ? `, at least ${minItems} needed` : ''
            }`}
      </div>
    </div>
  );
}

export function ToolOptionControl({ id, meta, value, onChange, onBlur, disabled, invalid, describedBy }) {
  if (meta.kind === 'bool') {
    return (
      <TriStateSwitch
        id={id}
        label={meta.label}
        value={value}
        onChange={onChange}
        onBlur={onBlur}
        disabled={disabled}
      />
    );
  }

  if (meta.kind === 'enum') {
    const choices = meta.choices || [];
    const current = String(value ?? '');
    const stray = current !== '' && !choices.includes(current);
    return (
      <Form.Select
        id={id}
        size="sm"
        className="custom-input"
        disabled={disabled}
        isInvalid={invalid}
        aria-invalid={invalid || undefined}
        aria-describedby={describedBy}
        value={current}
        onChange={(e) => onChange(e.target.value)}
        onBlur={onBlur}
      >
        <option value="">Not set</option>
        {choices.map((c) => (
          <option key={c} value={c}>
            {c}
          </option>
        ))}
        {stray && (
          <option value={current}>
            {current} (stored, not a value this tool accepts)
          </option>
        )}
      </Form.Select>
    );
  }

  if (meta.kind === 'list') {
    const items = asList(value);
    const choices = meta.choices || [];
    if (choices.length > 0) {
      return (
        <ChoiceList
          id={id}
          choices={choices}
          selected={items}
          onChange={onChange}
          onBlur={onBlur}
          disabled={disabled}
          invalid={invalid}
          describedBy={describedBy}
          minItems={meta.min_items}
        />
      );
    }
    return (
      <FreeList
        id={id}
        items={items}
        onChange={onChange}
        onBlur={onBlur}
        disabled={disabled}
        invalid={invalid}
        describedBy={describedBy}
        minItems={meta.min_items}
      />
    );
  }

  const numeric = isNumericKind(meta.kind);
  return (
    <Form.Control
      id={id}
      className={`custom-input${numeric ? ' af-tabular' : ''}`}
      size="sm"
      type={numeric ? 'number' : 'text'}
      step={stepFor(meta)}
      min={numeric && meta.min !== undefined ? meta.min : undefined}
      max={numeric && meta.max !== undefined ? meta.max : undefined}
      disabled={disabled}
      isInvalid={invalid}
      aria-invalid={invalid || undefined}
      aria-describedby={describedBy}
      placeholder="not set"
      value={value ?? ''}
      onChange={(e) => onChange(e.target.value)}
      onBlur={onBlur}
    />
  );
}

export function ToolOptionField({
  idPrefix,
  optionKey,
  meta,
  value,
  onChange,
  onBlur,
  inertReason,
  clientError,
  serverError,
  advisory,
  provenanceMeaning,
  showError,
}) {
  const id = `${idPrefix}-${optionKey}`;
  const style = provenanceStyle(meta.provenance);
  const disabled = Boolean(inertReason);
  const problem = serverError || (showError ? clientError : '');
  const range = constraintSummary(meta);
  const hazard = disabled ? null : hazardOf(meta);

  return (
    <div className={`af-option-field ${style.fieldClass}${disabled ? ' is-inert' : ''}`}>
      <div className="af-option-label-row">
        <Form.Label
          htmlFor={meta.kind === 'bool' ? undefined : id}
          className="af-option-label"
        >
          {meta.label || optionKey}
        </Form.Label>
        {meta.flag && <code className="af-option-flag">{meta.flag}</code>}
        <code className="af-option-flag">{optionKey}</code>
        {meta.provenance && (
          <span
            className={`af-a2-badge is-${style.tone}`}
            title={provenanceMeaning || ''}
          >
            {meta.provenance}
          </span>
        )}
        {meta.unit && <span className="af-option-note">in {meta.unit}</span>}
        {range && <span className="af-option-note">({range})</span>}
        {!meta.flag && (
          <span
            className="af-option-note"
            title="No command-line flag: this changes what the runner does, not what it passes."
          >
            no flag
          </span>
        )}
      </div>

      <ToolOptionControl
        id={id}
        meta={meta}
        value={value}
        onChange={onChange}
        onBlur={onBlur}
        disabled={disabled}
        invalid={Boolean(problem)}
        describedBy={problem ? `${id}-error` : undefined}
      />

      {problem && (
        <div
          id={`${id}-error`}
          className="invalid-feedback d-block af-option-error"
          data-testid={`error-${optionKey}`}
        >
          {problem}
        </div>
      )}

      {inertReason && <div className="af-option-note">{inertReason}</div>}

      {hazard && (
        <div className="af-option-hazard">
          <i className="bi bi-exclamation-triangle-fill" aria-hidden="true" />
          <span>
            <strong>{hazard.label}.</strong> {hazard.text}
          </span>
        </div>
      )}

      {meta.placeholder && (
        <div className="af-option-help">
          <strong style={{ color: 'var(--text)' }}>If you leave this alone: </strong>
          {meta.placeholder}
        </div>
      )}

      {meta.why && <div className="af-option-help">{meta.why}</div>}

      {meta.danger && !hazard && (
        <div className="af-option-help">{meta.danger}</div>
      )}

      {meta.shadowed_by && (
        <div className="af-option-help">
          Competes with the existing setting <code className="af-mono">{meta.shadowed_by}</code>. Two
          screens can disagree about this value.
        </div>
      )}

      {advisory && <div className="af-option-advisory">{advisory}</div>}
    </div>
  );
}

export function ToolOptionRow({ ctl, optionKey }) {
  const meta = ctl.options[optionKey] || {};
  const commitsOnChange = meta.kind === 'bool' || meta.kind === 'enum' || meta.kind === 'list';
  return (
    <ToolOptionField
      idPrefix={ctl.idPrefix}
      optionKey={optionKey}
      meta={meta}
      value={ctl.values[optionKey]}
      onChange={(v) => {
        ctl.setValue(optionKey, v);
        if (commitsOnChange) ctl.markTouched(optionKey);
      }}
      onBlur={() => ctl.markTouched(optionKey)}
      inertReason={ctl.inertReason(optionKey)}
      clientError={ctl.clientErrors[optionKey]}
      serverError={ctl.serverErrorFor(optionKey)}
      showError={ctl.isTouched(optionKey)}
      advisory={ctl.data?.advisories?.[optionKey]}
      provenanceMeaning={ctl.meanings?.provenance?.[meta.provenance] || ''}
    />
  );
}

export function ProvenanceLegend({ meanings }) {
  if (!meanings?.provenance) return null;
  return (
    <div className="af-a2-card">
      {Object.entries(meanings.provenance).map(([name, why]) => (
        <div key={name} className="d-flex align-items-baseline gap-2" style={{ fontSize: 'var(--font-size-12)' }}>
          <span className={`af-a2-badge is-${provenanceStyle(name).tone}`}>{name}</span>
          <span style={{ color: 'var(--text-secondary)' }}>{why}</span>
        </div>
      ))}
    </div>
  );
}

export function BlockedSaveNote({ ctl, className = '' }) {
  if (!ctl || ctl.invalidKeys.length === 0) return null;
  const names = ctl.invalidKeys.map((k) => ctl.options[k]?.label || k);
  return (
    <span className={`af-config-blocked ${className}`.trim()}>
      <i className="bi bi-exclamation-circle me-1" aria-hidden="true" />
      Fix {names.slice(0, 3).join(', ')}
      {names.length > 3 ? ` and ${names.length - 3} more` : ''} to save.
    </span>
  );
}

export default ToolOptionField;
