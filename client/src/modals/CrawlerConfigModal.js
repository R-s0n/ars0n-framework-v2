import React, { useMemo, useState } from 'react';
import { Form } from 'react-bootstrap';
import {
  Button,
  Callout,
  ConfigureToolSheet,
  DataTable,
  FormField,
  PickerTable,
  SegmentedControl,
  SettingsPane,
  useConfigDraft,
} from '../components/ui';
import { countOf } from '../utils/formatters';

const RATE_HELP = {
  katana: 'Zero uses the rate of the target, then the one from Settings.',
  gospider: 'GoSpider has no rate flag. Its offered rate is concurrency divided by delay.',
  linkfinder: 'LinkFinder has no pacing of its own. The framework waits this long between JavaScript files.',
};

const TITLES = {
  katana: 'Katana',
  gospider: 'GoSpider',
  linkfinder: 'LinkFinder',
  waybackurls: 'Waybackurls',
  gau: 'GAU',
};

export const CrawlerConfigModal = ({ show, handleClose, activeTarget, tool, onSaved }) => {
  const [probe, setProbe] = useState(null);
  const [hostTargets, setHostTargets] = useState([]);
  const [hostNote, setHostNote] = useState('');

  const endpoint = `${tool}-url-config`;
  const isArchiveTool = tool === 'waybackurls' || tool === 'gau';
  const hasHostPicker = isArchiveTool || tool === 'katana' || tool === 'gospider';
  const toolTitle = TITLES[tool] || tool || 'Crawler';

  const draft = useConfigDraft({
    show,
    fieldTab: { hostMode: 'targets', selectedHosts: 'targets' },
    load: async () => {
      if (!activeTarget || !tool) return { values: {}, defaults: {} };
      const res = await fetch(`/api/${endpoint}/${activeTarget.id}`);
      if (!res.ok) throw new Error('Failed to load configuration.');
      const cfg = await res.json();

      const [recsRes, hostsRes] = await Promise.all([
        !isArchiveTool ? fetch(`/api/waf-probe/recommendations/${activeTarget.id}`).catch(() => null) : Promise.resolve(null),
        hasHostPicker ? fetch(`/api/scan-hosts/${tool}/${activeTarget.id}`).catch(() => null) : Promise.resolve(null),
      ]);

      if (recsRes?.ok) {
        const data = await recsRes.json();
        const mine = data?.status === 'ok' ? (data.tools || []).find((t) => t.tool === tool) : null;
        setProbe(mine ? { measured: data.measured, settings: mine.settings || [] } : null);
      } else {
        setProbe(null);
      }

      if (hostsRes?.ok) {
        const hostData = await hostsRes.json();
        setHostTargets(Array.isArray(hostData.targets) ? hostData.targets : []);
        setHostNote(hostData.note || '');
      } else {
        setHostTargets([]);
        setHostNote('');
      }

      return {
        values: cfg || {},
        defaults: cfg || {},
        selection: new Set(Array.isArray(cfg?.selectedHosts) ? cfg.selectedHosts : []),
      };
    },
    validate: ({ values, selection }) => {
      if (hasHostPicker && values.hostMode === 'custom' && selection.size === 0) {
        return { blockedReason: 'Select at least one host, or switch back to all in-scope hosts.' };
      }
      return { blockedReason: null };
    },
    save: async ({ values, selection }) => {
      if (!activeTarget || !tool) return { ok: false, error: 'No active target selected.' };
      const payload = hasHostPicker
        ? { ...values, selectedHosts: [...selection] }
        : values;
      const res = await fetch(`/api/${endpoint}/${activeTarget.id}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      if (!res.ok) {
        const msg = await res.text().catch(() => '');
        return { ok: false, error: msg || 'Failed to save configuration.' };
      }
      onSaved?.(payload);
      return { ok: true };
    },
  });

  const config = draft.values || {};
  const set = (key, value) => draft.setValue(key, value);

  const suggestionsByKey = useMemo(() => {
    const map = new Map();
    (probe?.settings || []).forEach((s) => {
      if (String(config[s.setting] ?? '') !== String(s.value)) {
        map.set(s.setting, s);
      }
    });
    return map;
  }, [probe, config]);

  const suggestions = [...suggestionsByKey.values()];

  const applyAllSuggestions = () => {
    suggestions.forEach((s) => set(s.setting, s.value));
  };

  const renderProbeHint = (settingKey) => {
    const s = suggestionsByKey.get(settingKey);
    if (!s) return null;
    return (
      <div className="d-flex align-items-center gap-2 mt-1 flex-wrap">
        <span className="af-a2-badge is-info">
          Suggested by probe: {s.value}{s.unit ? ` ${s.unit}` : ''}
        </span>
        <Button tier="link" size="sm" onClick={() => set(s.setting, s.value)}>
          Apply {s.value}
        </Button>
      </div>
    );
  };

  const numField = (key, label, { min, max, help } = {}) => (
    <FormField key={key} label={label} htmlFor={`${tool}-${key}`} hint={help}>
      <Form.Control
        id={`${tool}-${key}`}
        size="sm"
        type="number"
        min={min}
        max={max}
        className="af-tabular"
        value={config[key] ?? 0}
        onChange={(e) => set(key, Number(e.target.value))}
      />
      {renderProbeHint(key)}
    </FormField>
  );

  const textField = (key, label, { help } = {}) => (
    <FormField key={key} label={label} htmlFor={`${tool}-${key}`} hint={help}>
      <Form.Control
        id={`${tool}-${key}`}
        size="sm"
        value={config[key] || ''}
        onChange={(e) => set(key, e.target.value)}
      />
      {renderProbeHint(key)}
    </FormField>
  );

  const switchField = (key, label) => (
    <Form.Check
      key={key}
      type="switch"
      id={`${tool}-${key}`}
      label={label}
      checked={Boolean(config[key])}
      onChange={(e) => set(key, e.target.checked)}
    />
  );

  const optionGroups = useMemo(() => {
    const groups = [];
    if (tool === 'katana') {
      groups.push(
        {
          key: 'pacing',
          title: 'Pacing',
          content: (
            <>
              {numField('timeoutMinutes', 'Timeout per host (minutes)', { min: 1, max: 240, help: 'Applies to each host separately.' })}
              {numField('rateLimit', 'Rate limit (req/s)', { min: 0, max: 500, help: RATE_HELP.katana })}
              {numField('concurrency', 'Concurrency (-c)', { min: 1, max: 100 })}
              {numField('parallelism', 'Parallelism (-p)', { min: 1, max: 100 })}
            </>
          ),
        },
        {
          key: 'crawl',
          title: 'Crawl',
          content: (
            <>
              {numField('depth', 'Depth', { min: 1, max: 20 })}
              {numField('timeout', 'Timeout (s)', { min: 1, max: 120 })}
              {numField('retry', 'Retries', { min: 0, max: 10 })}
              {numField('crawlDurationSeconds', 'Max duration (s)', { min: 0, max: 7200, help: 'Zero means no limit.' })}
              {numField('maxResponseSize', 'Max response size', { min: 0, max: 50000000 })}
              {textField('knownFiles', 'Known files', { help: 'all, robotstxt, sitemapxml' })}
              {textField('fieldScope', 'Field scope', { help: 'dn, rdn, fqdn, or a regex' })}
              {textField('extensionFilter', 'Extension filter', { help: 'Comma separated, e.g. png,css,woff' })}
            </>
          ),
        },
        {
          key: 'behaviour',
          title: 'Behaviour',
          content: (
            <>
              {switchField('jsCrawl', 'Parse JavaScript (-jc)')}
              {switchField('jsluice', 'jsluice parsing (memory intensive)')}
              {switchField('ignoreQueryParams', 'Ignore duplicate query params')}
              {switchField('automaticFormFill', 'Automatic form fill')}
              {switchField('headless', 'Headless crawling')}
              {switchField('xhrExtraction', 'Extract XHR requests')}
            </>
          ),
        }
      );
    } else if (tool === 'gospider') {
      groups.push(
        {
          key: 'pacing',
          title: 'Pacing',
          content: (
            <>
              {numField('timeoutMinutes', 'Timeout per host (minutes)', { min: 1, max: 240 })}
              {numField('concurrent', 'Concurrent (-c)', { min: 1, max: 100 })}
              {numField('threads', 'Threads (-t)', { min: 1, max: 50 })}
              {numField('delay', 'Delay (s)', { min: 0, max: 60, help: RATE_HELP.gospider })}
              {numField('randomDelay', 'Random extra delay (s)', { min: 0, max: 60 })}
              {numField('depth', 'Depth', { min: 0, max: 20, help: 'Zero means infinite recursion.' })}
              {numField('timeout', 'Timeout (s)', { min: 1, max: 120 })}
            </>
          ),
        },
        {
          key: 'sources',
          title: 'Sources',
          content: (
            <>
              {switchField('sitemap', 'Crawl sitemap.xml')}
              {switchField('robots', 'Crawl robots.txt')}
              {switchField('js', 'Parse JavaScript')}
              {switchField('otherSource', 'Third-party sources (-a)')}
              {switchField('includeSubs', 'Include subdomains from third parties')}
              {switchField('includeOtherSource', 'Crawl third-party URLs too (-r)')}
            </>
          ),
        },
        {
          key: 'scope',
          title: 'Scope',
          content: (
            <>
              {textField('blacklist', 'Blacklist regex')}
              {textField('whitelist', 'Whitelist regex')}
              {textField('whitelistDomain', 'Whitelist domain')}
              {textField('userAgent', 'User-Agent')}
            </>
          ),
        }
      );
    } else if (tool === 'linkfinder') {
      groups.push(
        {
          key: 'input',
          title: 'Input',
          content: (
            <>
              <FormField label="Input source" htmlFor="lf-input-source" hint="Discovered JavaScript comes from Katana, GoSpider, and manual crawl.">
                <Form.Select
                  id="lf-input-source"
                  size="sm"
                  value={config.inputSource || 'both'}
                  onChange={(e) => set('inputSource', e.target.value)}
                >
                  <option value="both">Target page and discovered JavaScript (recommended)</option>
                  <option value="discovered_js">Discovered JavaScript only</option>
                  <option value="target">Target page only</option>
                </Form.Select>
              </FormField>
              {numField('maxJsFiles', 'Max JS files (0 = no limit)', { min: 0, max: 5000 })}
              {numField('requestDelayMs', 'Delay between files (ms)', { min: 0, max: 10000, help: RATE_HELP.linkfinder })}
              {numField('timeout', 'Timeout (s)', { min: 1, max: 120 })}
              {textField('regexFilter', 'Endpoint regex filter', { help: 'Passed to -r, e.g. ^/api/' })}
            </>
          ),
        },
        {
          key: 'behaviour',
          title: 'Behaviour',
          content: (
            <>
              {switchField('domainMode', 'Follow script tags on target page (-d)')}
              {switchField('includeRelative', 'Keep relative endpoints')}
            </>
          ),
        }
      );
    } else if (tool === 'waybackurls') {
      groups.push({
        key: 'query',
        title: 'Query',
        content: (
          <>
            {switchField('includeSubdomains', 'Include subdomains of each host')}
            {numField('timeoutMinutes', 'Timeout per host (minutes)', { min: 1, max: 60 })}
          </>
        ),
      });
    } else if (tool === 'gau') {
      const providers = config.providers || [];
      const toggleProv = (name) => {
        const next = providers.includes(name) ? providers.filter((p) => p !== name) : [...providers, name];
        set('providers', next);
      };
      groups.push(
        {
          key: 'providers',
          title: 'Providers',
          fullWidth: true,
          content: (
            <div className="d-flex flex-column gap-2">
              <div className="d-flex flex-wrap gap-3">
                {['wayback', 'commoncrawl', 'otx', 'urlscan'].map((name) => (
                  <Form.Check
                    key={name}
                    type="checkbox"
                    id={`gau-provider-${name}`}
                    checked={providers.includes(name)}
                    onChange={() => toggleProv(name)}
                    label={name}
                  />
                ))}
              </div>
              <div className="af-option-note">Leaving all four unticked falls back to all four.</div>
            </div>
          ),
        },
        {
          key: 'query',
          title: 'Query',
          content: (
            <>
              {switchField('includeSubdomains', 'Include subdomains of each host (--subs)')}
              {numField('threads', 'Threads', { min: 1, max: 50 })}
              {numField('timeoutSeconds', 'HTTP timeout (seconds)', { min: 1, max: 600 })}
              {numField('retries', 'Retries', { min: 0, max: 10 })}
              {numField('timeoutMinutes', 'Timeout per host (minutes)', { min: 1, max: 60 })}
              <FormField label="Skip extensions" htmlFor="gau-blacklist" hint="Comma separated, e.g. png, jpg, woff2">
                <Form.Control
                  id="gau-blacklist"
                  size="sm"
                  value={(config.blacklist || []).join(', ')}
                  onChange={(e) => set('blacklist', e.target.value.split(',').map((x) => x.trim()).filter(Boolean))}
                />
              </FormField>
              {textField('fromDate', 'From (YYYYMM)')}
              {textField('toDate', 'To (YYYYMM)')}
            </>
          ),
        }
      );
    }

    if (!isArchiveTool) {
      groups.push({
        key: 'auth',
        title: 'Authentication',
        content: (
          <>
            <FormField
              label="Saved session"
              hint={
                tool === 'linkfinder'
                  ? 'LinkFinder accepts cookies but not headers.'
                  : 'Sends saved headers and cookies so the crawler sees authenticated pages.'
              }
            >
              {switchField('useFFUFAuth', "Reuse this target's saved session")}
            </FormField>
            {textField('baseUrl', 'Base URL override', {
              help: 'Set by the probe when the configured URL redirects elsewhere. Empty uses the scope target.',
            })}
          </>
        ),
      });
    }

    return groups;
  }, [tool, config, isArchiveTool, suggestionsByKey]); // eslint-disable-line react-hooks/exhaustive-deps

  const hostColumns = useMemo(
    () => [
      { key: 'host', label: 'Host', type: 'host', accessor: (t) => t.host },
      {
        key: 'scope',
        label: 'Scope',
        type: 'tags',
        accessor: (t) => [t.is_direct ? 'Direct' : 'Adjacent'],
      },
      { key: 'crawl_requests', label: 'Crawl requests', type: 'count', accessor: (t) => t.crawl_requests ?? 0 },
    ],
    []
  );

  const customHosts = config.hostMode === 'custom';

  const tabs = [];
  if (hasHostPicker) {
    tabs.push({
      key: 'targets',
      kind: 'targets',
      label: 'Targets',
      count: customHosts ? draft.selection.size : hostTargets.length,
      render: () => (
        <div className="d-flex flex-column gap-3">
          <SegmentedControl
            ariaLabel="Host selection mode"
            value={customHosts ? 'custom' : 'default'}
            onChange={(modeVal) => {
              if (modeVal === 'custom' && draft.selection.size === 0) {
                draft.setSelection(new Set(hostTargets.map((t) => t.host)));
              }
              set('hostMode', modeVal);
            }}
            options={[
              { value: 'default', label: `All in-scope hosts (${hostTargets.length})` },
              { value: 'custom', label: 'Only hosts I pick' },
            ]}
          />
          <div className="af-option-help">
            {customHosts
              ? 'Frozen to the hosts checked below. Hosts discovered by later crawls will not be added automatically.'
              : 'Read when the scan starts: your target and every host you opened or allowed by then.'}
          </div>
          {hostNote && <Callout tone="info" compact>{hostNote}</Callout>}
          {customHosts ? (
            <PickerTable
              tableId={`crawler-hosts-${tool}`}
              noun={{ one: 'host', many: 'hosts' }}
              rows={hostTargets}
              columns={hostColumns}
              rowKey={(t) => t.host}
              selection={draft.selection}
              onSelectionChange={draft.setSelection}
              empty={{
                title: 'No hosts available yet',
                description: 'Open a page on another host while you record, or allow a host in the results of Manual crawling.',
              }}
            />
          ) : (
            <DataTable
              tableId={`crawler-hosts-readonly-${tool}`}
              noun={{ one: 'host', many: 'hosts' }}
              rows={hostTargets}
              columns={hostColumns}
              rowKey={(t) => t.host}
              columnCap={Infinity}
              columnsMenu={false}
              empty={{
                title: 'No hosts observed yet',
                description: 'Your target is listed here, with the hosts you open while recording or allow in the results of Manual crawling.',
              }}
            />
          )}
        </div>
      ),
    });
  }

  tabs.push({
    key: 'options',
    kind: 'options',
    label: 'Options',
    render: () => (
      <SettingsPane
        groups={optionGroups}
        probeBanner={
          !isArchiveTool && suggestions.length > 0
            ? { count: suggestions.length, onApplyAll: applyAllSuggestions }
            : null
        }
        statusStrip={
          isArchiveTool ? (
            <Callout tone="info" compact>
              This tool queries public archives and never sends requests to the target, so probe rate limits do not apply.
            </Callout>
          ) : probe?.measured?.safe_rps && suggestions.length === 0 ? (
            <Callout tone="success" compact>
              Settings match the Routing and WAF probe ({probe.measured.safe_rps} req/s).
            </Callout>
          ) : null
        }
      />
    ),
  });

  const leadParts = [
    activeTarget?.scope_target,
    isArchiveTool ? 'Archive and JavaScript mining' : 'Live crawling',
  ].filter(Boolean);

  return (
    <ConfigureToolSheet
      show={show}
      onHide={handleClose}
      size="lg"
      title={`Configure ${toolTitle}`}
      lead={leadParts.join(' \u00b7 ')}
      tabs={tabs}
      draft={draft}
      showReset={false}
      metaText={hasHostPicker ? countOf(customHosts ? draft.selection.size : hostTargets.length, 'hosts') : undefined}
    />
  );
};

export default CrawlerConfigModal;
