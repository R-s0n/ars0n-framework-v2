import React from 'react';
import { ToolOptionField } from '../../components/ToolOptionField';
import { buildSettingsPayload, invalidFields, validateOptionValue } from '../../components/toolOptionSchema';
import { customToolSettingsToOptionSchema } from './customToolHelpers';

function fieldText(meta, saved) {
  const v = saved !== undefined && saved !== null ? saved : meta.default;
  if (meta.kind === 'bool') return String(v === true || v === 'true');
  return String(v ?? '');
}

/**
 * The settings of one own tool in one step: lesson page, list editor and board. What is typed goes to
 * onChange as it is. ownToolSettingsPayload turns it into the saved values.
 */
export default function OwnToolSettings({ tool, settings, onChange, readOnly = false }) {
  const schema = customToolSettingsToOptionSchema(tool?.spec?.settings || []);
  const entries = Object.entries(schema);
  if (entries.length === 0) return null;
  return (
    <fieldset disabled={readOnly} className="d-flex flex-column gap-3">
      {entries.map(([key, meta]) => {
        const text = fieldText(meta, settings?.[key]);
        return (
          <ToolOptionField
            key={key}
            idPrefix={`own-${tool.slug}`}
            optionKey={key}
            meta={meta}
            value={text}
            clientError={validateOptionValue(meta, text)}
            showError
            onChange={(val) => onChange?.(key, meta.kind === 'bool' && val === '' ? undefined : val)}
          />
        );
      })}
    </fieldset>
  );
}

/** Returns { settings } ready to save, or { error } for the first value the tool doesn't accept. */
export function ownToolSettingsPayload(tool, settings) {
  const schema = customToolSettingsToOptionSchema(tool?.spec?.settings || []);
  const known = Object.fromEntries(
    Object.keys(schema).filter((k) => settings?.[k] !== undefined).map((k) => [k, settings[k]])
  );
  const problems = Object.entries(invalidFields(schema, known));
  if (problems.length > 0) {
    const [key, problem] = problems[0];
    return { error: `${tool.spec?.name || tool.slug}, ${schema[key].label}: ${problem}` };
  }
  const payload = buildSettingsPayload(schema, known);
  // Only values that differ from the tool's own are kept, so a new default still reaches this step.
  for (const [k, v] of Object.entries(payload)) {
    if (fieldText(schema[k], v) === fieldText(schema[k], undefined)) delete payload[k];
  }
  return { settings: payload };
}
