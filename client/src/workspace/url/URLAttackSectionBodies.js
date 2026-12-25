import React from 'react';
import AttackToolCard from '../../components/AttackToolCard';
import ThreatFlowLinks from '../../components/ThreatFlowLinks';
import ThreatNotes from '../../components/ThreatNotes';
import { formatCount } from '../../utils/formatters';
import { THREAT_AUTH_FILTERS, THREAT_SEVERITY_FILTERS, THREAT_STATUS_FILTERS, allChecked, threatAuthKey, threatSeverity, threatSeverityKey, threatStatusKey, threatTestStatus, threatTitle, visibleThreats } from '../shared/threatHelpers';
import { Accordion, Badge, Button, Card, Col, Dropdown, Form, Row } from 'react-bootstrap';

export function URLAttackToolSectionBody({ ws, section }) {
  const {
    activeTarget,
    handleAttackToolAction,
    vectorToolStatus,
  } = ws;
  return (
    <>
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
    </>
  );
}

export function URLThreatModelingBody({ ws }) {
  const {
    handleOpenApplicationQuestionsModal,
    handleOpenMechanismsModal,
    handleOpenNotableObjectsModal,
    handleOpenSecurityControlsModal,
    handleOpenThreatModelModal,
    threatModelCounts,
    threatModelResultCount,
  } = ws;
  return (
    <>
<Row className="mb-4">
                  <Col md={12}>
                    <Card className="h-100 text-center af-tool-card" style={{ minHeight: '200px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="fs-5 mb-2">STRIDE Threat Model</Card.Title>
                        <Card.Text className="small mb-3" style={{ color: 'var(--af-text-secondary)' }}>
                          Perform comprehensive threat modeling using the STRIDE methodology to identify security threats across six categories. The counts below reflect the threat-model details filled out for this target so far.
                        </Card.Text>
                        <div className="mt-auto">
                          <div className="af-metric-grid mb-3 card-metric">
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${threatModelCounts.questions > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(threatModelCounts.questions)}</div>
                              <div className="af-metric-label card-metric-label">High-Level Questions</div>
                            </div>
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${threatModelCounts.mechanisms > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(threatModelCounts.mechanisms)}</div>
                              <div className="af-metric-label card-metric-label">Mechanisms</div>
                            </div>
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${threatModelCounts.notableObjects > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(threatModelCounts.notableObjects)}</div>
                              <div className="af-metric-label card-metric-label">Notable Objects</div>
                            </div>
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${threatModelCounts.securityControls > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(threatModelCounts.securityControls)}</div>
                              <div className="af-metric-label card-metric-label">Security Controls</div>
                            </div>
                            <div className="af-metric-cell">
                              <div className={`af-metric-val ${threatModelResultCount > 0 ? '' : 'is-zero'}`.trim()}>{formatCount(threatModelResultCount)}</div>
                              <div className="af-metric-label card-metric-label">Results</div>
                            </div>
                          </div>
                          <div className="af-card-actions">
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenApplicationQuestionsModal}>
                              High-Level Questions
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenMechanismsModal}>
                              Mechanisms
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenNotableObjectsModal}>
                              Notable Objects
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-secondary" onClick={handleOpenSecurityControlsModal}>
                              Security Controls
                            </Button>
                            <Button variant="secondary" size="sm" className="af-btn-scan" onClick={handleOpenThreatModelModal}>
                              Threat Model
                            </Button>
                          </div>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                </Row>
    </>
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
  return (
    <>
<div className="d-flex align-items-center flex-wrap justify-content-end mb-3" style={{ gap: '0.75rem' }}>
                  {[
                    { id: 'threat-severity-filter', title: 'Severity', options: THREAT_SEVERITY_FILTERS,
                      value: threatSeverityFilter, set: setThreatSeverityFilter },
                    { id: 'threat-auth-filter', title: 'Auth', options: THREAT_AUTH_FILTERS,
                      value: threatAuthFilter, set: setThreatAuthFilter },
                    { id: 'threat-status-filter', title: 'Status', options: THREAT_STATUS_FILTERS,
                      value: threatStatusFilter, set: setThreatStatusFilter, counts: threatStatusCounts },
                  ].map((f) => {
                    // Grey when everything is on, red when anything is filtered out. The state worth
                    // signalling is binary - "you are looking at a subset" - so the button says that
                    // and nothing else; the boxes themselves say which options are off.
                    const narrowed = f.options.some((o) => f.value[o.key] === false);
                    return (
                      <Dropdown key={f.id} autoClose="outside">
                        <Dropdown.Toggle
                          size="sm"
                          variant={narrowed ? 'outline-danger' : 'outline-secondary'}
                          id={f.id}
                          style={{ fontSize: '0.8rem' }}
                        >
                          {f.title}
                        </Dropdown.Toggle>
                        <Dropdown.Menu variant="dark" style={{ minWidth: '13rem' }}>
                          {f.options.map((o) => (
                            <div key={o.key} className="px-3 py-1">
                              <Form.Check
                                type="checkbox"
                                id={`${f.id}-${o.key}`}
                                // Counted across the WHOLE model rather than per card, because the
                                // filter is section-wide and the question it answers is "how much of
                                // this section is settled". A zero is printed rather than hidden:
                                // "Rejected (0)" is information, while a bare "Rejected" leaves the
                                // operator wondering whether the box does anything at all.
                                label={f.counts ? `${o.label} (${f.counts[o.key] || 0})` : o.label}
                                style={{ fontSize: '0.85rem' }}
                                checked={f.value[o.key] !== false}
                                onChange={(e) => f.set((prev) => ({ ...prev, [o.key]: e.target.checked }))}
                              />
                            </div>
                          ))}
                          <Dropdown.Divider />
                          <div className="px-3 pb-1">
                            <Button
                              variant="link"
                              size="sm"
                              className="p-0 text-info"
                              style={{ fontSize: '0.78rem' }}
                              onClick={() => f.set(allChecked(f.options))}
                            >
                              Select all
                            </Button>
                          </div>
                        </Dropdown.Menu>
                      </Dropdown>
                    );
                  })}
                  {/* Not a fourth entry in the dropdown array above: those all share a
                      {id,title,options,value,set} shape and this has no options to tick. It sits
                      beside them because it belongs to the same "how am I looking at this list"
                      group, even though it filters nothing. */}
                  <Form.Check
                    type="switch"
                    id="threat-show-animation"
                    className="text-white-50"
                    style={{ fontSize: '0.85rem' }}
                    label="Show Animation"
                    title="Validated threats glow. Turn this off to keep the green outline without the motion."
                    checked={threatShowAnimation}
                    onChange={(e) => setThreatShowAnimation(e.target.checked)}
                  />
</div>
                {[
                  { key: 'spoofing', label: '(S)poofing', desc: 'Impersonation of users, systems, or data' },
                  { key: 'tampering', label: '(T)ampering', desc: 'Malicious modification of data or code' },
                  { key: 'repudiation', label: '(R)epudiation', desc: 'Denial of actions without proper logging' },
                  { key: 'information_disclosure', label: '(I)nformation Disclosure', desc: 'Exposure of sensitive information' },
                  { key: 'denial_of_service', label: '(D)enial of Service', desc: 'Preventing legitimate access' },
                  { key: 'elevation_of_privilege', label: '(E)levation of Privilege', desc: 'Gaining unauthorized elevated permissions' }
                ].map((cat) => (
                  <Row className="mb-4" key={cat.key}>
                    <Col md={12}>
                      <Card className="shadow-sm">
                        <Card.Body>
                          <div className="d-flex justify-content-between align-items-start mb-1">
                            <Card.Title className="text-danger mb-0">
                              {cat.label}
                              {/* Naming what is hidden, so a shrunken count cannot be mistaken for
                                  threats having disappeared from the model - and attributing each
                                  hidden row to the filter that ACTUALLY hid it.

                                  MEASURED CORRECTION, AND IT IS WHY THE SPLIT EXISTS. This used to
                                  print `total - visible` under the label "rejected hidden", which is
                                  only true when the rejected toggle is the only narrowed filter. On
                                  the live target, with "Hide rejected" on and the Low severity box
                                  unticked, the Denial of Service card read "1 rejected hidden" and
                                  Repudiation read "2 rejected hidden", and both categories hold zero
                                  rejected threats. Now that status is a four-option filter the label
                                  says "hidden by status" rather than naming one value, which is the
                                  same fix generalised: the number counts what the STATUS filter
                                  removed and nothing else. */}
                              {(() => {
                                const all = threatModelResults[cat.key] || [];
                                const shown = visibleThreats(all, threatStatusFilter, threatSeverityFilter, threatAuthFilter);
                                if (shown.length === 0) return null;
                                // Rows passing severity and auth with the status axis switched OFF.
                                // The gap between this and `shown` is exactly what the status filter
                                // removed; the gap between this and `all` is what the other two took.
                                const passOthers = visibleThreats(all, null, threatSeverityFilter, threatAuthFilter);
                                const parts = [`${shown.length} documented`];
                                if (passOthers.length > shown.length) {
                                  parts.push(`${passOthers.length - shown.length} hidden by status`);
                                }
                                if (all.length > passOthers.length) {
                                  parts.push(`${all.length - passOthers.length} hidden by severity or auth`);
                                }
                                return (
                                  <span className="text-white-50 ms-2" style={{ fontSize: '0.8rem', fontWeight: 400 }}>
                                    {parts.join(', ')}
                                  </span>
                                );
                              })()}
                            </Card.Title>
                            <Button
                              variant="outline-danger"
                              size="sm"
                              onClick={() => handleOpenPossibleAttacksModal(cat)}
                            >
                              Possible Attacks
                            </Button>
                          </div>
                          <Card.Text className="text-white-50 small fst-italic mb-3">
                            {cat.desc}
                          </Card.Text>
                          {visibleThreats(threatModelResults[cat.key], threatStatusFilter, threatSeverityFilter, threatAuthFilter).length === 0 ? (
                            <div className="text-center text-white-50 py-4">
                              {/* A category emptied BY THE FILTER must not claim there are no results:
                                  that sentence would be false, and it is the reading that makes an
                                  operator think the model lost data. */}
                              {(() => {
                                const all = (threatModelResults[cat.key] || []);
                                if (all.length === 0) {
                                  return 'There are currently no Threat Model results for this section.';
                                }
                                // Name the filter that is ACTUALLY responsible. Blaming the status
                                // filter when a severity box did the hiding sends the operator to the
                                // wrong control, and they conclude that control is broken.
                                const causes = [];
                                if (all.some((t) => threatStatusFilter[threatStatusKey(t)] === false)) {
                                  causes.push('the Status filter');
                                }
                                if (all.some((t) => threatSeverityFilter[threatSeverityKey(t)] === false)) {
                                  causes.push('the Severity filter');
                                }
                                if (all.some((t) => threatAuthFilter[threatAuthKey(t)] === false)) {
                                  causes.push('the Auth filter');
                                }
                                const n = `${all.length} result${all.length === 1 ? '' : 's'}`;
                                return causes.length
                                  ? `All ${n} in this section are hidden by ${causes.join(' and ')}. Change that to read them.`
                                  : `All ${n} in this section are hidden by the current filters.`;
                              })()}
                            </div>
                          ) : (
                            <Accordion data-bs-theme="dark" alwaysOpen>
                              {visibleThreats(threatModelResults[cat.key], threatStatusFilter, threatSeverityFilter, threatAuthFilter).map((threat, threatIndex) => (
                                <Accordion.Item
                                  // Keyed on the threat's own id rather than its position. The list is
                                  // now filterable, so an index-based eventKey would move an OPEN panel
                                  // onto a different threat the moment a Status box is unticked.
                                  eventKey={String(threat.id || threatIndex)}
                                  key={threat.id || threatIndex}
                                  // COMPOSED, never emptied. Two other places branch on this class
                                  // being truthy: an inline 1px border for the quiet states, and the
                                  // threat-body-panel wrapper. Clearing it to stop the glow would
                                  // silently thin the border and drop the panel behind the prose.
                                  className={[
                                    threatTestStatus(threat.test_status).className,
                                    threatTestStatus(threat.test_status).className && !threatShowAnimation
                                      ? 'threat-static'
                                      : '',
                                  ].filter(Boolean).join(' ')}
                                  style={{
                                    // The glowing state owns its own border in CSS, so only the two
                                    // quiet states set one here.
                                    ...(threatTestStatus(threat.test_status).className
                                      ? {}
                                      : { border: `1px solid ${threatTestStatus(threat.test_status).border}` }),
                                    marginBottom: '0.5rem',
                                  }}
                                >
                                  <Accordion.Header>
                                    <div className="d-flex justify-content-between align-items-start w-100 pe-2" style={{ gap: '12px' }}>
                                      <div className="d-flex flex-column text-start">
                                        {/* Severity and authentication sit side by side on one row above the
                                            mechanism, so this strip lays out horizontally while the column
                                            around it keeps stacking. It wraps rather than squeezing the
                                            badges when the header is narrow. */}
                                        {/* threat_code widens this guard: it is present on every row, so
                                            without it the strip would still be hidden on threats that have
                                            neither a severity nor a decided authenticated, which is most of
                                            the backfilled ones, and the code is exactly what those rows need
                                            most to be referrable. */}
                                        {(threat.threat_code || threatSeverity(threat.severity) || typeof threat.authenticated === 'boolean') && (
                                          <div className="d-flex flex-wrap align-items-center mb-1" style={{ gap: '0.25rem' }}>
                                            {/* First in the strip and monospaced, because it is an
                                                identifier to be read back out loud or typed into a
                                                prompt, not a label to be skimmed. */}
                                            {threat.threat_code && (
                                              <span
                                                title={'Reference this threat by its code, for example: "validate ' + threat.threat_code + '"'}
                                                style={{
                                                  backgroundColor: '#3a3f44',
                                                  color: '#e9ecef',
                                                  fontSize: '0.68rem',
                                                  fontWeight: 700,
                                                  letterSpacing: '0.08em',
                                                  padding: '0.15rem 0.5rem',
                                                  borderRadius: '0.25rem',
                                                  fontFamily: 'var(--bs-font-monospace, monospace)',
                                                }}
                                              >
                                                {threat.threat_code}
                                              </span>
                                            )}
                                            {threatSeverity(threat.severity) && (
                                              <span
                                                style={{
                                                  backgroundColor: threatSeverity(threat.severity).bg,
                                                  color: threatSeverity(threat.severity).fg,
                                                  fontSize: '0.68rem',
                                                  fontWeight: 700,
                                                  letterSpacing: '0.06em',
                                                  padding: '0.15rem 0.5rem',
                                                  borderRadius: '0.25rem',
                                                  textTransform: 'uppercase',
                                                }}
                                              >
                                                {threatSeverity(threat.severity).label}
                                              </span>
                                            )}
                                            {/* Only a real boolean renders. A null means nobody has decided yet,
                                                and a green "Unauthenticated" badge would assert the attack needs
                                                no credential rather than admit the question is still open. */}
                                            {typeof threat.authenticated === 'boolean' && (
                                              <span
                                                style={{
                                                  backgroundColor: threat.authenticated ? '#7f1d1d' : '#14532d',
                                                  color: threat.authenticated ? '#fecaca' : '#bbf7d0',
                                                  fontSize: '0.68rem',
                                                  fontWeight: 700,
                                                  letterSpacing: '0.06em',
                                                  padding: '0.15rem 0.5rem',
                                                  borderRadius: '0.25rem',
                                                  textTransform: 'uppercase',
                                                }}
                                                title={threat.authenticated
                                                  ? 'The attacker must already hold an authenticated session'
                                                  : 'Reachable with no credential at all'}
                                              >
                                                {threat.authenticated ? 'Auth Required' : 'Unauthenticated'}
                                              </span>
                                            )}
                                          </div>
                                        )}
                                        <span className="text-danger" style={{ fontSize: '0.9rem' }}>
                                          {threatTitle(threat)}
                                        </span>
                                        <span className="text-white-50" style={{ fontSize: '0.75rem', wordBreak: 'break-all' }}>
                                          {threat.url}
                                        </span>
                                      </div>
                                      <Badge
                                        bg={threatTestStatus(threat.test_status).badge}
                                        // Only the amber state carries one, and it has to: Bootstrap
                                        // leaves a .bg-warning badge white, which is white on #ffc107
                                        // and unreadable. Undefined everywhere else, which is the
                                        // default white the other three already rely on.
                                        text={threatTestStatus(threat.test_status).text}
                                        className="flex-shrink-0 d-flex align-items-center gap-1"
                                        style={threat.test_status === 'validated'
                                          ? {
                                              // Explicit colour rather than bg="success": the glow uses the
                                              // brighter #20c997 because #198754 barely reads on the dark
                                              // card, and a badge in a different green to its own halo
                                              // looks like a mistake.
                                              backgroundColor: '#20c997',
                                              color: '#04231a',
                                              fontWeight: 600,
                                              fontSize: '0.8rem',
                                              padding: '0.4em 0.7em',
                                              // Gated on the toggle as well as the status: this
                                              // halo is inline, so no CSS class can reach it and it
                                              // would otherwise keep glowing with animation off.
                                              boxShadow: threatShowAnimation
                                                ? '0 0 12px rgba(32,201,151,0.95)'
                                                : 'none',
                                            }
                                          : undefined}
                                      >
                                        {threat.test_status === 'validated' && (
                                          <i className="bi bi-trophy-fill" />
                                        )}
                                        {threatTestStatus(threat.test_status).label}
                                      </Badge>
                                    </div>
                                  </Accordion.Header>
                                  <Accordion.Body className="bg-dark">
                                    {/* Only the glowing state needs the panel; on a quiet item it would
                                        be a box around nothing. */}
                                    <div className={threatTestStatus(threat.test_status).className ? 'threat-body-panel' : ''}>
                                    {/* Deliberately repeats the accordion header. Once the item is open the
                                        header is easy to lose track of, especially on the long entries, so
                                        the reader gets told again what they are looking at. Rendered on
                                        every item, not just the glowing ones, so the layout does not
                                        change shape depending on test status. */}
                                    <div className="mb-3 pb-2 border-bottom border-secondary">
                                      <div className="text-danger" style={{ fontSize: '0.95rem', fontWeight: 600 }}>
                                        {threatTitle(threat)}
                                      </div>
                                    </div>
                                    {/* The two reader-facing sections come FIRST. Before these, the only
                                        way to learn what a threat actually was involved reading a
                                        numbered attack procedure, which is a lot of work for a
                                        question that deserves one line. */}
                                    {threat.one_sentence && (
                                      <div className="mb-3">
                                        <div className="text-white-50 mb-1" style={{ fontSize: '0.72rem', letterSpacing: '0.04em' }}>
                                          DESCRIBE THE ATTACK IN ONE SENTENCE
                                        </div>
                                        <div className="text-white" style={{ fontSize: '0.95rem', fontWeight: 500, lineHeight: 1.5 }}>
                                          {threat.one_sentence}
                                        </div>
                                      </div>
                                    )}
                                    {threat.summary && (
                                      <div className="mb-3">
                                        <div className="text-white-50 mb-1" style={{ fontSize: '0.72rem', letterSpacing: '0.04em' }}>
                                          SUMMARY
                                        </div>
                                        <div className="text-white" style={{ fontSize: '0.85rem', lineHeight: 1.6 }}>
                                          {threat.summary}
                                        </div>
                                      </div>
                                    )}
                                    {threat.url && (
                                      <div className="mb-3">
                                        <div className="text-white-50 mb-1" style={{ fontSize: '0.72rem', letterSpacing: '0.04em' }}>
                                          WHERE
                                        </div>
                                        <a
                                          href={threat.url}
                                          target="_blank"
                                          rel="noopener noreferrer"
                                          className="text-info"
                                          style={{ fontSize: '0.8rem', wordBreak: 'break-all' }}
                                        >
                                          {threat.url}
                                        </a>
                                      </div>
                                    )}
                                    {threat.steps.length > 0 && (
                                      <div className="mb-3">
                                        <div className="text-white-50 mb-1" style={{ fontSize: '0.72rem', letterSpacing: '0.04em' }}>
                                          HOW THE ATTACK IS CARRIED OUT
                                        </div>
                                        <ol className="text-white ps-3 mb-0" style={{ fontSize: '0.82rem' }}>
                                          {threat.steps.map((step, stepIndex) => (
                                            <li key={stepIndex} className="mb-2">{step}</li>
                                          ))}
                                        </ol>
                                      </div>
                                    )}
                                    {(threat.impact_customer_data || threat.impact_attacker_scope || threat.impact_company_reputation) && (
                                      <div className="mb-3">
                                        <div className="text-white-50 mb-2" style={{ fontSize: '0.72rem', letterSpacing: '0.04em' }}>
                                          IMPACT
                                        </div>
                                        {[
                                          { label: 'Customer data', text: threat.impact_customer_data },
                                          { label: 'Attacker scope', text: threat.impact_attacker_scope },
                                          { label: 'Company reputation', text: threat.impact_company_reputation },
                                        ].filter((row) => row.text).map((row) => (
                                          <div key={row.label} className="mb-2">
                                            <div className="text-warning" style={{ fontSize: '0.74rem' }}>{row.label}</div>
                                            <div className="text-white" style={{ fontSize: '0.82rem' }}>{row.text}</div>
                                          </div>
                                        ))}
                                      </div>
                                    )}
                                    {threat.security_controls.length > 0 && (
                                      <div>
                                        <div className="text-white-50 mb-2" style={{ fontSize: '0.72rem', letterSpacing: '0.04em' }}>
                                          SECURITY CONTROLS IN THE WAY
                                        </div>
                                        {threat.security_controls.map((sc, scIndex) => (
                                          <div key={scIndex} className="mb-2">
                                            <div className="text-warning" style={{ fontSize: '0.74rem' }}>
                                              {sc.control || 'Unnamed control'}
                                            </div>
                                            {sc.explanation && (
                                              <div className="text-white" style={{ fontSize: '0.82rem' }}>{sc.explanation}</div>
                                            )}
                                          </div>
                                        ))}
                                      </div>
                                    )}
                                    {/* Which recorded or built sequence demonstrates this threat.
                                        In the BODY and not the header: the header already carries
                                        severity, auth and test status, and this is a control the
                                        operator uses while reading the threat rather than while
                                        scanning the list. */}
                                    <ThreatFlowLinks
                                      threat={threat}
                                      links={threatFlowLinksByThreat[String(threat.id)] || []}
                                      flows={threatFlowChoices}
                                      flowsById={threatFlowChoicesById}
                                      flowsTotal={threatFlowChoicesTotal}
                                      flowsLoading={threatFlowChoicesLoading}
                                      flowsError={threatFlowChoicesError}
                                      linksError={threatFlowLinksError}
                                      actionError={threatFlowActionError
                                        && threatFlowActionError.threat_id === String(threat.id)
                                        ? threatFlowActionError.message
                                        : ''}
                                      busy={threatFlowBusyId === String(threat.id)}
                                      onLink={(threatId, flowId) => setThreatFlowLink(threatId, flowId, false)}
                                      onUnlink={(threatId, flowId) => setThreatFlowLink(threatId, flowId, true)}
                                      onSetNote={(threatId, flowId, note) =>
                                        setThreatFlowLink(threatId, flowId, false, note)}
                                    />
                                    {/* The operator's own notes on this threat, after the evidence
                                        and before the verdict. Collapsed and unfetched until opened:
                                        the list route is per threat, so anything eager here is one
                                        request per threat on a 193-threat target. */}
                                    <ThreatNotes
                                      threat={threat}
                                      notes={threatNotesByThreat[String(threat.id)] || []}
                                      loaded={threatNotesLoaded[String(threat.id)] === true}
                                      loading={threatNotesLoading[String(threat.id)] === true}
                                      error={threatNotesError[String(threat.id)] || ''}
                                      actionError={threatNotesActionError
                                        && threatNotesActionError.threat_id === String(threat.id)
                                        ? threatNotesActionError.message
                                        : ''}
                                      busy={threatNotesBusyId === String(threat.id)}
                                      onOpen={fetchThreatNotes}
                                      onCreate={createThreatNote}
                                      onUpdate={updateThreatNote}
                                      onDelete={deleteThreatNote}
                                    />
                                    {/* THE VERDICT ROW STAYS LAST. It is the control clicked most and
                                        it has to be findable at the bottom of the body without
                                        reading past anything; that is why the notes block above is
                                        collapsed by default.

                                        flex-wrap because there are now three verdict buttons plus
                                        Clear on one row, and "Not Enough Info" is the widest label
                                        of the set. Un-wrapped, a narrow card pushes Clear off the
                                        end rather than shrinking anything. */}
                                    <div className="d-flex align-items-center flex-wrap gap-2 mt-3 pt-3 border-top border-secondary">
                                      <span className="text-white-50" style={{ fontSize: '0.72rem', letterSpacing: '0.04em' }}>
                                        TESTED?
                                      </span>
                                      <Button
                                        variant={threat.test_status === 'validated' ? 'success' : 'outline-success'}
                                        size="sm"
                                        onClick={() => handleSetThreatTestStatus(threat.id, 'validated')}
                                      >
                                        Validate
                                      </Button>
                                      <Button
                                        variant={threat.test_status === 'rejected' ? 'danger' : 'outline-danger'}
                                        size="sm"
                                        onClick={() => handleSetThreatTestStatus(threat.id, 'rejected')}
                                      >
                                        Reject
                                      </Button>
                                      {/* Labelled with the status rather than an imperative, because
                                          Validate and Reject are things you concluded and this one is
                                          not: there is no verb for "I ran it and still do not know".
                                          It matches the badge word for word so the click and its
                                          result are recognisably the same thing. */}
                                      <Button
                                        variant={threat.test_status === 'not_enough_info' ? 'warning' : 'outline-warning'}
                                        size="sm"
                                        onClick={() => handleSetThreatTestStatus(threat.id, 'not_enough_info')}
                                        title="The test was attempted and could not be settled: a missing precondition, an ambiguous refusal, or a control arm that did not pass. This is not a rejection."
                                      >
                                        Not Enough Info
                                      </Button>
                                      {threat.test_status && threat.test_status !== 'untested' && (
                                        <Button
                                          variant="outline-secondary"
                                          size="sm"
                                          onClick={() => handleSetThreatTestStatus(threat.id, 'untested')}
                                        >
                                          Clear
                                        </Button>
                                      )}
                                    </div>
                                    </div>
                                  </Accordion.Body>
                                </Accordion.Item>
                              ))}
                            </Accordion>
                          )}
                        </Card.Body>
                      </Card>
                    </Col>
                  </Row>
                ))}
    </>
  );
}
