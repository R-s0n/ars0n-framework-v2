import React, { useEffect, useMemo } from 'react';
import { Form } from 'react-bootstrap';
import {
  Callout,
  ConfigureToolSheet,
  PickerTable,
  SettingsPane,
  useConfigDraft,
} from '../components/ui';
import { formatCount } from '../utils/formatters';

const DEFAULT_STEPS = {
  screenshots: true,
  katana: false,
  ffuf: false,
  technology: true,
  ssl: true,
};

const STANDARD_STEPS = [
  {
    key: 'screenshots',
    label: 'Screenshots',
    description: 'Capture visual screenshots of web applications for manual analysis',
  },
  {
    key: 'technology',
    label: 'Technology detection',
    description: 'Identify frameworks, CMS platforms, server software, and third-party services',
  },
  {
    key: 'ssl',
    label: 'SSL/TLS analysis',
    description: 'Certificate details, encryption settings, and potential misconfigurations',
  },
];

const ADVANCED_STEPS = [
  {
    key: 'katana',
    label: 'Katana crawl for endpoints',
    description: 'Fast web crawler for discovering hidden endpoints and content',
  },
  {
    key: 'ffuf',
    label: 'ffuf fuzz for endpoints',
    description: 'Fast web fuzzer with support for multiple protocols and filtering',
  },
];

const ConfigureMetaDataModal = ({
  show,
  handleClose,
  targetURLs = [],
  onSaveConfig,
  currentConfig,
  activeTarget,
  loading = false,
  error = null,
}) => {
  const allIds = useMemo(() => targetURLs.map((u) => String(u.id)), [targetURLs]);

  const draft = useConfigDraft({
    show,
    load: async () => {
      const steps = currentConfig?.steps ? { ...DEFAULT_STEPS, ...currentConfig.steps } : { ...DEFAULT_STEPS };
      const urls = currentConfig?.urls
        ? currentConfig.urls.map((id) => String(id))
        : allIds;
      return {
        values: { steps },
        defaults: { steps: { ...DEFAULT_STEPS } },
        selection: new Set(urls),
        defaultSelection: new Set(allIds),
      };
    },
    validate: ({ values, selection }) => {
      const steps = values.steps || DEFAULT_STEPS;
      const anyStep = Object.values(steps).some(Boolean);
      if (selection.size === 0) return { blockedReason: 'Select at least one URL.' };
      if (!anyStep) return { blockedReason: 'Select at least one scan step.' };
      return { blockedReason: null };
    },
    save: async ({ values, selection }) => {
      const idLookup = new Map(targetURLs.map((u) => [String(u.id), u.id]));
      const urls = [...selection].map((k) => (idLookup.has(k) ? idLookup.get(k) : k));
      await onSaveConfig?.({ urls, steps: values.steps || DEFAULT_STEPS });
      return { ok: true };
    },
  });

  // The list can arrive after the dialog opened. With nothing stored, every URL is selected.
  const idsKey = allIds.join();
  useEffect(() => {
    if (!show || currentConfig?.urls) return;
    if (!draft.dirty) draft.reload();
    else if (!draft.dirtyTabs.has('targets')) draft.setSelection(allIds);
  }, [show, idsKey, currentConfig]); // eslint-disable-line react-hooks/exhaustive-deps

  const steps = draft.values?.steps || DEFAULT_STEPS;
  const enabledStepCount = Object.values(steps).filter(Boolean).length;

  const toggleStep = (key) => {
    draft.setValue('steps', { ...steps, [key]: !steps[key] });
  };

  const columns = useMemo(
    () => [
      { key: 'url', label: 'URL', type: 'url', accessor: (u) => u.url },
      { key: 'title', label: 'Title', type: 'text', accessor: (u) => u.title || '-' },
      {
        key: 'status_code',
        label: 'Status',
        type: 'status-code',
        accessor: (u) => (u.status_code != null ? Number(u.status_code) : null),
      },
    ],
    []
  );

  const tabs = [
    {
      key: 'targets',
      kind: 'targets',
      label: 'Targets',
      count: draft.selection.size,
      render: () => (
        <PickerTable
          tableId="metadata-config-urls"
          noun={{ one: 'URL', many: 'URLs' }}
          rows={targetURLs}
          columns={columns}
          rowKey={(u) => u.id}
          selection={draft.selection}
          onSelectionChange={draft.setSelection}
          status={loading ? 'loading' : error ? 'error' : 'ready'}
          error={error}
          empty={{
            title: 'No target URLs yet',
            description: 'Run httpx first to discover live web servers before configuring metadata.',
          }}
        />
      ),
    },
    {
      key: 'options',
      kind: 'options',
      label: 'Options',
      count: `${enabledStepCount} set`,
      render: () => (
        <SettingsPane
          groups={[
            {
              key: 'standard',
              title: 'Standard scans',
              fullWidth: true,
              content: (
                <div className="d-flex flex-column gap-3">
                  {STANDARD_STEPS.map((step) => (
                    <div key={step.key}>
                      <Form.Check
                        type="switch"
                        id={`step-${step.key}`}
                        checked={Boolean(steps[step.key])}
                        onChange={() => toggleStep(step.key)}
                        label={step.label}
                      />
                      <div className="af-option-help">{step.description}</div>
                    </div>
                  ))}
                </div>
              ),
            },
            {
              key: 'advanced',
              title: 'Advanced scans',
              fullWidth: true,
              content: (
                <div className="d-flex flex-column gap-3">
                  <Callout tone="warning" compact>
                    These scans can significantly increase scan time (10x to 100x longer). Use selectively for high-value targets.
                  </Callout>
                  {ADVANCED_STEPS.map((step) => (
                    <div key={step.key}>
                      <Form.Check
                        type="switch"
                        id={`step-${step.key}`}
                        checked={Boolean(steps[step.key])}
                        onChange={() => toggleStep(step.key)}
                        label={step.label}
                      />
                      <div className="af-option-help">{step.description}</div>
                    </div>
                  ))}
                </div>
              ),
            },
          ]}
        />
      ),
    },
  ];

  const leadParts = [activeTarget?.scope_target, 'Metadata collection'].filter(Boolean);

  return (
    <ConfigureToolSheet
      show={show}
      onHide={handleClose}
      size="xl"
      title="Configure metadata"
      lead={leadParts.join(' \u00b7 ')}
      tabs={tabs}
      draft={draft}
      saveLabel={`Save (${formatCount(draft.selection.size)} ${draft.selection.size === 1 ? 'URL' : 'URLs'})`}
      metaText={`${formatCount(draft.selection.size)} URLs \u00b7 ${enabledStepCount} ${enabledStepCount === 1 ? 'step' : 'steps'}`}
    />
  );
};

export default ConfigureMetaDataModal;
