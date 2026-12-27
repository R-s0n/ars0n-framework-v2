import React, { useMemo } from 'react';
import {
  ConfigureToolSheet,
  draftFromToolSettings,
} from '../components/ui';
import {
  useCompanyToolSettings,
  CompanyToolSettingsPane,
  CompanyToolReferencePane,
  CompanyToolStatusStrip,
} from './CompanyToolSettings';

function CompanyToolConfigModal({ show, handleClose, activeTarget, tool }) {
  const ctl = useCompanyToolSettings({ activeTarget, toolKey: tool?.key, show });
  const draft = useMemo(() => draftFromToolSettings(ctl), [ctl]);

  const displayName = ctl.data?.tool_name || tool?.name || tool?.key || 'tool';
  const isNucleiSettings = tool?.key === 'nuclei';
  const title = isNucleiSettings ? 'Nuclei tool settings' : `Configure ${displayName}`;
  const leadParts = [activeTarget?.scope_target, ctl.data?.phase].filter(Boolean);

  const tabs = useMemo(() => {
    if (!ctl.data) return [];
    const list = [];
    if (ctl.hasVocabulary) {
      list.push({
        key: 'options',
        kind: 'options',
        label: 'Options',
        count: ctl.configuredCount > 0 ? `${ctl.configuredCount} set` : undefined,
        render: () => <CompanyToolSettingsPane ctl={ctl} />,
      });
    }
    list.push({
      key: 'what-runs',
      kind: 'what-runs',
      label: 'What runs',
      render: () => (
        <div className="d-flex flex-column gap-3">
          {!ctl.hasVocabulary && !ctl.data.limitation && (
            <div className="af-option-help">
              The registry lists no configurable options for {displayName}.
            </div>
          )}
          <CompanyToolReferencePane ctl={ctl} />
        </div>
      ),
    });
    return list;
  }, [ctl, displayName]);

  return (
    <ConfigureToolSheet
      show={show}
      onHide={handleClose}
      size="lg"
      title={title}
      lead={leadParts.join(' \u00b7 ') || undefined}
      tabs={tabs}
      draft={draft}
      showSave={Boolean(ctl.hasVocabulary)}
      showReset={Boolean(ctl.hasVocabulary)}
      metaText={
        ctl.hasVocabulary
          ? `${ctl.configuredCount} of ${ctl.optionCount} options set`
          : 'No configurable options'
      }
    >
      {!ctl.data && <CompanyToolStatusStrip ctl={ctl} />}
    </ConfigureToolSheet>
  );
}

export default CompanyToolConfigModal;
