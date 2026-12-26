import React, { useState } from 'react';
import AttackToolCard from '../../components/AttackToolCard';
import ThreatFlowLinks from '../../components/ThreatFlowLinks';
import ThreatNotes from '../../components/ThreatNotes';
import {
  Button,
  CardGrid,
  OverflowMenu,
  SegmentedControl,
  SeverityBadge,
  StatusPill,
  ToolCard,
} from '../../components/ui';
import { useToolPreferences } from '../../scan/useToolPreferences';
import {
  THREAT_AUTH_FILTERS,
  THREAT_SEVERITY_FILTERS,
  THREAT_STATUS_FILTERS,
  allChecked,
  threatAuthKey,
  threatSeverity,
  threatSeverityKey,
  threatStatusKey,
  threatTestStatus,
  threatTitle,
  visibleThreats,
} from '../shared/threatHelpers';
import { Col, Row } from 'react-bootstrap';

export function URLAttackToolSectionBody({ ws, section }) {
  const {
    activeTarget,
    handleAttackToolAction,
    vectorToolStatus,
  } = ws;
  return (
    <Row className="mb-4 g-3">
      {section.tools.map((tool) => (
        <Col md={section.tools.length >= 3 ? 4 : 6} key={tool.key}>
          <AttackToolCard
            tool={tool}
            status={vectorToolStatus[tool.key]}
            disabled={!activeTarget}
            onConfig={(t) => handleAttackToolAction('Config', t)}
            onScan={(t) => handleAttackToolAction('Scan', t)}
            onResults={(t) => handleAttackToolAction('Results', t)}
          />
        </Col>
      ))}
    </Row>
  );
}

export function URLThreatModelingBody({ ws }) {
  const { isTurnedOff } = useToolPreferences();
  const c = ws.threatModelCounts || {};

  return (
    <CardGrid
      sectionKey="url/threat-modeling"
      cards={[
        {
          cardKey: 'url/threat-modeling/stride',
          toolKey: 'stride',
          turnedOff: isTurnedOff('stride'),
          element: (
            <ToolCard
              cardKey="url/threat-modeling/stride"
              toolKey="stride"
              kind="workspace"
              span="full"
              metrics={[
                { label: 'High-level questions', value: c.questions ?? 0 },
                { label: 'Mechanisms', value: c.mechanisms ?? 0 },
                { label: 'Notable objects', value: c.notableObjects ?? 0 },
                { label: 'Security controls', value: c.securityControls ?? 0 },
                { label: 'Threats', value: ws.threatModelResultCount ?? 0 },
              ]}
              actions={{
                primary: {
                  label: 'Open threat model',
                  onClick: ws.handleOpenThreatModelModal,
                },
                views: [
                  {
                    label: 'High-level questions',
                    onClick: ws.handleOpenApplicationQuestionsModal,
                  },
                  {
                    label: 'Mechanisms',
                    onClick: ws.handleOpenMechanismsModal,
                  },
                ],
                more: [
                  {
                    group: 'views',
                    label: 'Notable objects',
                    onClick: ws.handleOpenNotableObjectsModal,
                  },
                  {
                    group: 'views',
                    label: 'Security controls',
                    onClick: ws.handleOpenSecurityControlsModal,
                  },
                ],
              }}
            />
          ),
        },
      ]}
    />
  );
}

const STRIDE_CATEGORIES = [
  { key: 'spoofing', label: '(S)poofing', desc: 'Impersonation of users, systems, or data' },
  { key: 'tampering', label: '(T)ampering', desc: 'Malicious modification of data or code' },
  { key: 'repudiation', label: '(R)epudiation', desc: 'Denial of actions without proper logging' },
  { key: 'information_disclosure', label: '(I)nformation Disclosure', desc: 'Exposure of sensitive information' },
  { key: 'denial_of_service', label: '(D)enial of Service', desc: 'Preventing legitimate access' },
  { key: 'elevation_of_privilege', label: '(E)levation of Privilege', desc: 'Gaining unauthorized elevated permissions' },
];

const VERDICT_OPTIONS = [
  { value: 'untested', label: 'Untested' },
  { value: 'validated', label: 'Validated' },
  { value: 'rejected', label: 'Rejected' },
  { value: 'not_enough_info', label: 'Not enough info' },
];

function ThreatFilterDropdown({ id, title, options, value, onChange, counts = null }) {
  const narrowed = options.some((o) => value[o.key] === false);
  return (
    <OverflowMenu
      label={`Filter by ${title}`}
      align="right"
      minWidth={220}
      renderTrigger={(triggerProps) => (
        <Button
          {...triggerProps}
          id={id}
          tier="secondary"
          size="sm"
        >
          {title}
          {narrowed ? ' (filtered)' : ''}
        </Button>
      )}
      items={[
        {
          type: 'header',
          content: (
            <div className="af-threat-filter-menu">
              {options.map((o) => (
                <label key={o.key} className="af-threat-filter-opt" htmlFor={`${id}-${o.key}`}>
                  <input
                    id={`${id}-${o.key}`}
                    type="checkbox"
                    checked={value[o.key] !== false}
                    onChange={(e) => onChange((prev) => ({ ...prev, [o.key]: e.target.checked }))}
                  />
                  <span>{counts ? `${o.label} (${counts[o.key] || 0})` : o.label}</span>
                </label>
              ))}
            </div>
          ),
        },
        { type: 'separator' },
        {
          id: `${id}-all`,
          label: 'Select all',
          onClick: () => onChange(allChecked(options)),
        },
      ]}
    />
  );
}

export function URLThreatModelResultsBody({ ws }) {
  const {
    createThreatNote,
    deleteThreatNote,
    fetchThreatNotes,
    handleOpenPossibleAttacksModal,
    handleSetThreatTestStatus,
    setThreatAuthFilter,
    setThreatFlowLink,
    setThreatSeverityFilter,
    setThreatShowAnimation,
    setThreatStatusFilter,
    threatAuthFilter,
    threatFlowActionError,
    threatFlowBusyId,
    threatFlowChoices,
    threatFlowChoicesById,
    threatFlowChoicesError,
    threatFlowChoicesLoading,
    threatFlowChoicesTotal,
    threatFlowLinksByThreat,
    threatFlowLinksError,
    threatModelResults,
    threatNotesActionError,
    threatNotesBusyId,
    threatNotesByThreat,
    threatNotesError,
    threatNotesLoaded,
    threatNotesLoading,
    threatSeverityFilter,
    threatShowAnimation,
    threatStatusCounts,
    threatStatusFilter,
    updateThreatNote,
  } = ws;

  const [openThreats, setOpenThreats] = useState(() => new Set());

  const toggleThreat = (key) => {
    setOpenThreats((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  return (
    <>
      <div className="af-threat-bar">
        <ThreatFilterDropdown
          id="threat-severity-filter"
          title="Severity"
          options={THREAT_SEVERITY_FILTERS}
          value={threatSeverityFilter}
          onChange={setThreatSeverityFilter}
        />
        <ThreatFilterDropdown
          id="threat-auth-filter"
          title="Auth"
          options={THREAT_AUTH_FILTERS}
          value={threatAuthFilter}
          onChange={setThreatAuthFilter}
        />
        <ThreatFilterDropdown
          id="threat-status-filter"
          title="Status"
          options={THREAT_STATUS_FILTERS}
          value={threatStatusFilter}
          onChange={setThreatStatusFilter}
          counts={threatStatusCounts}
        />
        <label className="af-threat-filter-opt" htmlFor="threat-show-animation">
          <input
            id="threat-show-animation"
            type="checkbox"
            checked={Boolean(threatShowAnimation)}
            onChange={(e) => setThreatShowAnimation(e.target.checked)}
          />
          <span>Show animation</span>
        </label>
      </div>

      {STRIDE_CATEGORIES.map((cat) => {
        const all = threatModelResults[cat.key] || [];
        const shown = visibleThreats(all, threatStatusFilter, threatSeverityFilter, threatAuthFilter);
        const passOthers = visibleThreats(all, null, threatSeverityFilter, threatAuthFilter);
        const countParts = [];
        if (shown.length > 0) {
          countParts.push(`${shown.length} documented`);
          if (passOthers.length > shown.length) {
            countParts.push(`${passOthers.length - shown.length} hidden by status`);
          }
          if (all.length > passOthers.length) {
            countParts.push(`${all.length - passOthers.length} hidden by severity or auth`);
          }
        }

        const emptyMessage = (() => {
          if (all.length === 0) {
            return 'No threat model results for this category yet.';
          }
          const causes = [];
          if (all.some((t) => threatStatusFilter[threatStatusKey(t)] === false)) causes.push('the Status filter');
          if (all.some((t) => threatSeverityFilter[threatSeverityKey(t)] === false)) causes.push('the Severity filter');
          if (all.some((t) => threatAuthFilter[threatAuthKey(t)] === false)) causes.push('the Auth filter');
          const n = `${all.length} ${all.length === 1 ? 'result' : 'results'}`;
          return causes.length
            ? `All ${n} in this section are hidden by ${causes.join(' and ')}. Change that to read them.`
            : `All ${n} in this section are hidden by the current filters.`;
        })();

        return (
          <section className="af-threat-panel" key={cat.key}>
            <div className="af-threat-panel-head">
              <h2 className="af-threat-panel-title">
                {cat.label}
                {countParts.length > 0 && (
                  <span className="af-threat-panel-count">{countParts.join(', ')}</span>
                )}
              </h2>
              <Button
                tier="secondary"
                size="sm"
                onClick={() => handleOpenPossibleAttacksModal(cat)}
              >
                Possible attacks
              </Button>
            </div>
            <p className="af-threat-panel-desc">{cat.desc}</p>

            {shown.length === 0 ? (
              <div className="af-threat-empty">{emptyMessage}</div>
            ) : (
              <div className="af-threat-list">
                {shown.map((threat, threatIndex) => {
                  const key = String(threat.id || `${cat.key}-${threatIndex}`);
                  const isOpen = openThreats.has(key);
                  const st = threatTestStatus(threat.test_status);
                  const sev = threatSeverity(threat.severity);
                  const itemClasses = [
                    'af-threat-item',
                    st.itemClass,
                    st.key === 'validated' && !threatShowAnimation ? 'threat-static' : '',
                  ]
                    .filter(Boolean)
                    .join(' ');

                  return (
                    <div key={key} className={itemClasses}>
                      <button
                        type="button"
                        className="af-threat-summary"
                        aria-expanded={isOpen}
                        onClick={() => toggleThreat(key)}
                      >
                        <div>
                          {(threat.threat_code || sev || typeof threat.authenticated === 'boolean') && (
                            <div className="af-threat-meta-row">
                              {threat.threat_code && (
                                <span
                                  className="af-threat-code"
                                  title={`Reference this threat by its code, for example: "validate ${threat.threat_code}"`}
                                >
                                  {threat.threat_code}
                                </span>
                              )}
                              {sev && <SeverityBadge severity={sev.key} />}
                              {typeof threat.authenticated === 'boolean' && (
                                <span
                                  className="af-badge"
                                  title={
                                    threat.authenticated
                                      ? 'The attacker must already hold an authenticated session'
                                      : 'Reachable with no credential at all'
                                  }
                                >
                                  {threat.authenticated ? 'Auth required' : 'Unauthenticated'}
                                </span>
                              )}
                            </div>
                          )}
                          <div className="af-threat-name">{threatTitle(threat)}</div>
                          {threat.url && <div className="af-threat-url">{threat.url}</div>}
                        </div>
                        <StatusPill label={st.label} tone={st.tone} spinner={false} />
                      </button>

                      {isOpen && (
                        <div className="af-threat-body">
                          {threat.one_sentence && (
                            <div>
                              <div className="af-threat-field-label">One-sentence attack</div>
                              <div>{threat.one_sentence}</div>
                            </div>
                          )}
                          {threat.summary && (
                            <div>
                              <div className="af-threat-field-label">Summary</div>
                              <div>{threat.summary}</div>
                            </div>
                          )}
                          {threat.url && (
                            <div>
                              <div className="af-threat-field-label">Where</div>
                              <a
                                href={threat.url}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="af-inline-link af-mono"
                              >
                                {threat.url}
                              </a>
                            </div>
                          )}
                          {Array.isArray(threat.steps) && threat.steps.length > 0 && (
                            <div>
                              <div className="af-threat-field-label">How the attack is carried out</div>
                              <ol className="ps-3 mb-0">
                                {threat.steps.map((step, stepIndex) => (
                                  <li key={stepIndex} className="mb-1">
                                    {step}
                                  </li>
                                ))}
                              </ol>
                            </div>
                          )}
                          {(threat.impact_customer_data || threat.impact_attacker_scope || threat.impact_company_reputation) && (
                            <div>
                              <div className="af-threat-field-label">Impact</div>
                              {[
                                { label: 'Customer data', text: threat.impact_customer_data },
                                { label: 'Attacker scope', text: threat.impact_attacker_scope },
                                { label: 'Company reputation', text: threat.impact_company_reputation },
                              ]
                                .filter((row) => row.text)
                                .map((row) => (
                                  <div key={row.label} className="mb-1">
                                    <strong>{row.label}:</strong> {row.text}
                                  </div>
                                ))}
                            </div>
                          )}
                          {Array.isArray(threat.security_controls) && threat.security_controls.length > 0 && (
                            <div>
                              <div className="af-threat-field-label">Security controls in the way</div>
                              {threat.security_controls.map((sc, scIndex) => (
                                <div key={scIndex} className="mb-1">
                                  <strong>{sc.control || 'Unnamed control'}</strong>
                                  {sc.explanation ? `: ${sc.explanation}` : ''}
                                </div>
                              ))}
                            </div>
                          )}

                          <ThreatFlowLinks
                            threat={threat}
                            links={threatFlowLinksByThreat[String(threat.id)] || []}
                            flows={threatFlowChoices}
                            flowsById={threatFlowChoicesById}
                            flowsTotal={threatFlowChoicesTotal}
                            flowsLoading={threatFlowChoicesLoading}
                            flowsError={threatFlowChoicesError}
                            linksError={threatFlowLinksError}
                            actionError={
                              threatFlowActionError && threatFlowActionError.threat_id === String(threat.id)
                                ? threatFlowActionError.message
                                : ''
                            }
                            busy={threatFlowBusyId === String(threat.id)}
                            onLink={(threatId, flowId) => setThreatFlowLink(threatId, flowId, false)}
                            onUnlink={(threatId, flowId) => setThreatFlowLink(threatId, flowId, true)}
                            onSetNote={(threatId, flowId, note) =>
                              setThreatFlowLink(threatId, flowId, false, note)
                            }
                          />

                          <ThreatNotes
                            threat={threat}
                            notes={threatNotesByThreat[String(threat.id)] || []}
                            loaded={threatNotesLoaded[String(threat.id)] === true}
                            loading={threatNotesLoading[String(threat.id)] === true}
                            error={threatNotesError[String(threat.id)] || ''}
                            actionError={
                              threatNotesActionError && threatNotesActionError.threat_id === String(threat.id)
                                ? threatNotesActionError.message
                                : ''
                            }
                            busy={threatNotesBusyId === String(threat.id)}
                            onOpen={fetchThreatNotes}
                            onCreate={createThreatNote}
                            onUpdate={updateThreatNote}
                            onDelete={deleteThreatNote}
                          />

                          <div className="af-threat-verdict-row">
                            <span className="af-threat-field-label mb-0">Verdict</span>
                            <SegmentedControl
                              label={`Verdict for ${threatTitle(threat)}`}
                              size="sm"
                              value={threatStatusKey(threat)}
                              onChange={(nextStatus) => handleSetThreatTestStatus(threat.id, nextStatus)}
                              options={VERDICT_OPTIONS}
                            />
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        );
      })}
    </>
  );
}
