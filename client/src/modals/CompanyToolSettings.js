import React from 'react';
import {
  Callout,
  LoadingState,
  SecretText,
  SettingsPane,
} from '../components/ui';
import { useToolSettings } from '../components/useToolSettings';
import { withLabels } from '../components/toolOptionSchema';
import { ToolOptionRow, BlockedSaveNote } from '../components/ToolOptionField';

export { ToolOptionRow, BlockedSaveNote };

const firstSentence = (text) => {
  const s = String(text || '');
  if (s.length <= 190) return { head: s, rest: '' };
  const cut = s.indexOf('. ');
  if (cut === -1 || cut > 400) return { head: s.slice(0, 190) + '...', rest: s };
  return { head: s.slice(0, cut + 1), rest: s.slice(cut + 2) };
};

export function useCompanyToolSettings({ activeTarget, toolKey, show }) {
  return useToolSettings({
    base: 'company-tools',
    idPrefix: `company-${toolKey}`,
    activeTarget,
    toolKey,
    show,
  });
}

export function CompanyToolStatusStrip({ ctl }) {
  const data = ctl.data;
  const limitation = firstSentence(data?.limitation);

  return (
    <div className="d-flex flex-column gap-2">
      {!data && ctl.error && (
        <Callout tone="danger" compact>
          {ctl.error}
        </Callout>
      )}

      {data?.runner_reads_settings === false && data?.pending_wiring && (
        <Callout tone="warning" compact>
          {data.pending_wiring}
        </Callout>
      )}

      {ctl.orphaned.length > 0 && (
        <Callout tone="warning" compact>
          This tool no longer uses these saved settings:{' '}
          <code className="af-mono">{ctl.orphaned.join(', ')}</code>. They are removed the next time you
          save.
        </Callout>
      )}

      {data?.limitation && (
        <div className="af-option-help">
          {limitation.rest ? (
            <details>
              <summary style={{ cursor: 'pointer' }}>{limitation.head}</summary>
              <div className="mt-2">{limitation.rest}</div>
            </details>
          ) : (
            limitation.head
          )}
        </div>
      )}

      {data?.settings_store_note && (
        <div className="af-option-help">
          {data.settings_store_note}
        </div>
      )}
    </div>
  );
}

export function CompanyToolSettingsPane({ ctl, group = null }) {
  if (ctl.loading) {
    return <LoadingState label="Loading tool settings..." />;
  }
  return (
    <SettingsPane
      ctl={ctl}
      group={group}
      statusStrip={<CompanyToolStatusStrip ctl={ctl} />}
    />
  );
}

/**
 * "What runs" read-only reference pane (BUILD-SPEC 3.9.7).
 */
export function CompanyToolReferencePane({ ctl }) {
  const data = ctl.data;
  if (ctl.loading) {
    return <LoadingState label="Loading reference..." />;
  }
  if (!data) {
    return <CompanyToolStatusStrip ctl={ctl} />;
  }

  const ownedSample = ctl.ownedFlagKeys.slice(0, 3);
  const ownedNote = ownedSample.length > 0
    ? `The framework adds ${ownedSample.join(', ')}${ctl.ownedFlagKeys.length > 3 ? ` and ${ctl.ownedFlagKeys.length - 3} more` : ''} itself. Copied text hides secrets unless you reveal them first.`
    : 'Copied text hides secrets unless you reveal them first.';

  const commandText = Array.isArray(data.would_add_args)
    ? (data.would_add_args.length > 0 ? data.would_add_args.join(' ') : 'Nothing yet')
    : null;

  const containerSummary = [data.image || data.container, data.version].filter(Boolean).join(' ');

  return (
    <div className="d-flex flex-column gap-4">
      <CompanyToolStatusStrip ctl={ctl} />

      {/* 1. Command (BUILD-SPEC 3.9.7) */}
      {data.no_command_line_note ? (
        <div className="af-a2-card">
          <div className="af-a2-strip-label">Command</div>
          <div className="af-option-help">{data.no_command_line_note}</div>
        </div>
      ) : ctl.hasVocabulary && commandText !== null ? (
        <div className="d-flex flex-column gap-2">
          <div className="af-a2-strip-label">Added to the command by your saved settings</div>
          <SecretText
            text={commandText}
            copyLabel="Copy command"
            revealLabel="Reveal"
          />
          {ownedNote && <div className="af-option-help">{ownedNote}</div>}
          {Array.isArray(data.compose_warnings) && data.compose_warnings.map((wmsg, i) => (
            <div key={i} className="af-option-hazard">{withLabels(wmsg, data.options)}</div>
          ))}
        </div>
      ) : null}

      {/* 2. Container line and note */}
      {(containerSummary || data.note) && (
        <div className="af-a2-card">
          {containerSummary && (
            <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
              Container <code className="af-mono">{containerSummary}</code> {'\u00b7'} Core
            </div>
          )}
          {data.note && (
            <div className="af-option-help mt-1">{data.note}</div>
          )}
        </div>
      )}

      {/* 3. Target selection note */}
      {data.target_selection && (
        <div className="af-a2-card">
          <div className="af-a2-strip-label">What is scanned</div>
          <div className="af-option-help">
            {data.target_selection.note}
          </div>
        </div>
      )}

      {/* 4. Framework-owned flags */}
      {ctl.ownedFlagKeys.length > 0 && (
        <div className="d-flex flex-column gap-2">
          <h4 className="af-settings-group-title" style={{ fontSize: 'var(--font-size-14)' }}>
            The framework sets these {ctl.ownedFlagKeys.length} value
            {ctl.ownedFlagKeys.length === 1 ? '' : 's'} itself
          </h4>
          {ctl.meanings?.ownedFlags && (
            <div className="af-option-help">{ctl.meanings.ownedFlags}</div>
          )}
          <div className="af-a2-card" style={{ maxHeight: '20rem', overflowY: 'auto' }}>
            {ctl.ownedFlagKeys.map((flag) => (
              <div key={flag} className="d-flex flex-column gap-1" style={{ fontSize: 'var(--font-size-13)' }}>
                <code className="af-mono">{flag}</code>
                <div className="af-option-note">{ctl.ownedFlags[flag]}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 5. More about the tool */}
      {data.notes && (
        <details className="af-a2-card">
          <summary style={{ cursor: 'pointer', fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
            More about {data.tool_name || ctl.toolKey}
          </summary>
          <pre className="af-a2-pre mt-2">{data.notes}</pre>
        </details>
      )}
    </div>
  );
}
