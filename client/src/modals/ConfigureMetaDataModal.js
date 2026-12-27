import React, { useEffect, useMemo, useRef } from 'react';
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

// The steps are stored per target on the server, so a reload, Auto scan and MCP runs use them too.
const STORED_STEP_KEYS = {
  screenshots: 'runScreenshots',
  katana: 'runKatana',
  ffuf: 'runFfuf',
  technology: 'runTech',
  ssl: 'runSSL',
};

const settingsUrl = (targetId) => `/api/wildcard-tools/${targetId}/metadata/settings`;

async function loadStoredSettings(targetId) {
  const response = await fetch(settingsUrl(targetId));
  if (!response.ok) throw new Error('Could not load the metadata settings for this target.');
  const { settings } = await response.json();
  const steps = Object.fromEntries(
    Object.entries(STORED_STEP_KEYS)
      .filter(([, key]) => typeof settings?.[key] === 'boolean')
      .map(([step, key]) => [step, settings[key]])
  );
  return { steps, skipUrls: Array.isArray(settings?.skipUrls) ? settings.skipUrls : [] };
}

async function saveStoredSettings(targetId, steps, skipUrls) {
  const settings = Object.fromEntries(
    Object.entries(STORED_STEP_KEYS).map(([step, key]) => [key, Boolean(steps[step])])
  );
  settings.skipUrls = skipUrls.length > 0 ? skipUrls : null;
  const response = await fetch(settingsUrl(targetId), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ settings }),
  });
  if (!response.ok) throw new Error('Could not save the metadata settings.');
}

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
  activeTarget,
  loading = false,
  error = null,
}) => {
  const allIds = useMemo(() => targetURLs.map((u) => String(u.id)), [targetURLs]);
  // The server keeps the URLs to leave out, so a URL that httpx finds later is included.
  const skipUrls = useRef([]);
  const wantedIds = () =>
    targetURLs.filter((u) => !skipUrls.current.includes(u.url)).map((u) => String(u.id));

  const draft = useConfigDraft({
    show,
    load: async () => {
      const stored = await loadStoredSettings(activeTarget.id);
      skipUrls.current = stored.skipUrls;
      return {
        values: { steps: { ...DEFAULT_STEPS, ...stored.steps } },
        defaults: { steps: { ...DEFAULT_STEPS } },
        selection: new Set(wantedIds()),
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
      const listed = new Set(targetURLs.map((u) => u.url));
      const next = [
        ...skipUrls.current.filter((url) => !listed.has(url)),
        ...targetURLs.filter((u) => !selection.has(String(u.id))).map((u) => u.url),
      ];
      await saveStoredSettings(activeTarget.id, values.steps || DEFAULT_STEPS, next);
      skipUrls.current = next;
      return { ok: true };
    },
  });

  // The list can arrive after the dialog opened.
  const idsKey = allIds.join();
  useEffect(() => {
    if (!show) return;
    if (!draft.dirty) draft.reload();
    else if (!draft.dirtyTabs.has('targets')) draft.setSelection(wantedIds());
  }, [show, idsKey]); // eslint-disable-line react-hooks/exhaustive-deps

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
        <>
          <p className="af-option-help">
            Both tabs are saved for the target, and Auto scan uses them too. URLs that httpx finds later are included.
          </p>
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
        </>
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
