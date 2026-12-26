import React, { useMemo } from 'react';
import {
  Button,
  ConfigureToolSheet,
  SettingsPane,
  draftFromToolSettings,
} from '../components/ui';
import { useToolSettings } from '../components/useToolSettings';
import { CompanyToolReferencePane, CompanyToolStatusStrip } from './CompanyToolSettings';
import { ToolOptionRow } from '../components/ToolOptionField';

function WildcardToolConfigModal({ show, handleClose, activeTarget, tool, onDelegate }) {
  const toolKey = tool?.key;
  const toolName = tool?.name || toolKey;

  const ctl = useToolSettings({
    base: 'wildcard-tools',
    idPrefix: `wildcard-${toolKey}`,
    activeTarget,
    toolKey,
    show,
  });

  const draft = useMemo(() => draftFromToolSettings(ctl), [ctl]);

  const { data, hasVocabulary } = ctl;
  const displayName = data?.tool_name || toolName || 'tool';
  const title = toolKey === 'nuclei' ? 'Nuclei tool settings' : `Configure ${displayName}`;
  const leadParts = [activeTarget?.scope_target, data?.phase].filter(Boolean);

  // For ShuffleDNS, promote 3+ file/list inputs into 'list' tabs so ConfigureToolSheet
  // folds them into one 'Lists N' tab per BUILD-SPEC 3.9.2 / 3.9.8.
  const listOptionKeys = useMemo(() => {
    if (toolKey !== 'shuffledns' || !data?.options) return [];
    const candidates = Object.entries(data.options)
      .filter(([k, meta]) => meta?.kind === 'list' || /wordlist|resolver|list/i.test(k))
      .map(([k]) => k);
    return candidates.length >= 3 ? candidates : [];
  }, [toolKey, data?.options]);

  const tabs = useMemo(() => {
    if (!data) return [];
    const list = [];

    if (listOptionKeys.length >= 3) {
      listOptionKeys.forEach((k) => {
        const meta = data.options[k] || {};
        const val = ctl.values[k];
        const summary = Array.isArray(val)
          ? (val.length > 0 ? `${val.length} entries` : 'Default')
          : (val ? String(val) : 'Default');
        list.push({
          key: `list-${k}`,
          kind: 'list',
          label: meta.label || k,
          selectedSummary: summary,
          sizeSummary: meta.unit || '-',
          render: () => <ToolOptionRow ctl={ctl} optionKey={k} />,
        });
      });
    }

    if (hasVocabulary || data.delegates_to) {
      list.push({
        key: 'options',
        kind: 'options',
        label: 'Options',
        count: ctl.configuredCount > 0 ? `${ctl.configuredCount} set` : undefined,
        render: () => (
          <div className="d-flex flex-column gap-3">
            {data.delegates_to && (
              <div className="d-flex flex-column gap-2">
                <CompanyToolStatusStrip ctl={ctl} />
                <div>
                  <Button
                    tier="secondary"
                    icon="bi-box-arrow-up-right"
                    onClick={() => onDelegate && onDelegate(data.delegates_to, data)}
                    disabled={!onDelegate}
                  >
                    Open the existing {data.delegates_to} configuration
                  </Button>
                </div>
                {!onDelegate && (
                  <div className="af-option-help">
                    This tool is configured through <code className="af-mono">{data.delegates_to}</code>.
                  </div>
                )}
              </div>
            )}
            {hasVocabulary && (
              <SettingsPane
                ctl={ctl}
                statusStrip={<CompanyToolStatusStrip ctl={ctl} />}
              />
            )}
          </div>
        ),
      });
    }

    list.push({
      key: 'what-runs',
      kind: 'what-runs',
      label: 'What runs',
      render: () => <CompanyToolReferencePane ctl={ctl} />,
    });

    return list;
  }, [data, listOptionKeys, hasVocabulary, ctl, onDelegate]);

  return (
    <ConfigureToolSheet
      show={show}
      onHide={handleClose}
      size="lg"
      title={title}
      lead={leadParts.join(' \u00b7 ') || undefined}
      tabs={tabs}
      draft={draft}
      showSave={Boolean(hasVocabulary)}
      showReset={Boolean(hasVocabulary)}
      metaText={
        hasVocabulary
          ? `${ctl.configuredCount} of ${ctl.optionCount} options set`
          : 'No configurable options'
      }
    >
      {!data && <CompanyToolStatusStrip ctl={ctl} />}
    </ConfigureToolSheet>
  );
}

export default WildcardToolConfigModal;
