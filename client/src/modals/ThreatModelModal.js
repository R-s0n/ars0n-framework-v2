import { useState, useEffect, useMemo } from 'react';
import { Form } from 'react-bootstrap';
import {
  AppModal,
  Button,
  Callout,
  InlineConfirm,
  LoadingState,
  MasterDetail,
  PanelHead,
  SeverityBadge,
  Tabs,
  useUnsavedGuard,
} from '../components/ui';
import { attacksForCategory, attacks as ATTACK_CATALOG } from '../data/attacks';
import { threatControls, threatSteps } from '../utils/threatLists';

// The form always shows at least one line to fill in.
const orOneEmpty = (list, empty) => (list.length > 0 ? list : [empty]);

const STRIDE_CATEGORIES = [
  {
    key: 'spoofing',
    label: '(S)poofing',
    description: 'Threats involving impersonation of users, systems, or data'
  },
  {
    key: 'tampering',
    label: '(T)ampering',
    description: 'Threats involving malicious modification of data or code'
  },
  {
    key: 'repudiation',
    label: '(R)epudiation',
    description: 'Threats where users deny performing actions without proper logging'
  },
  {
    key: 'information_disclosure',
    label: '(I)nformation Disclosure',
    description: 'Threats involving exposure of sensitive information'
  },
  {
    key: 'denial_of_service',
    label: '(D)enial of Service',
    description: 'Threats that prevent legitimate users from accessing the system'
  },
  {
    key: 'elevation_of_privilege',
    label: '(E)levation of Privilege',
    description: 'Threats where attackers gain unauthorized elevated permissions'
  }
];

// Mirrors THREAT_SEVERITY in App.js so the modal and the accordion badge agree on wording.
// Sentinel for the select. It is never stored: choosing it swaps the control for a text box,
// and what gets saved is attack_custom_name with attack_id left empty.
const CUSTOM_ATTACK = '__custom__';

const ATTACK_NAME_BY_ID = ATTACK_CATALOG.reduce((acc, a) => { acc[a.id] = a.name; return acc; }, {});

// The card title is two halves joined by " - ": the attack name, then what makes this instance of it
// specific. Both halves are capped where they are TYPED rather than truncated where they are read,
// so what the operator approves in the form is exactly what the accordion header shows.
const MAX_ATTACK_CUSTOM_NAME = 65;
const MAX_THREAT_NAME = 125;

// The second half, composed exactly as threatTitle() in App.js composes it. Duplicated rather than
// imported because the cap has to be enforced against the real rendered string, and a cap computed
// from a different formula than the renderer uses is a cap that does not hold.
const threatNameOf = (mechanism, targetObject) =>
  `${mechanism || ''}${targetObject ? ` on ${targetObject}` : ''}`;

const MODAL_SEVERITY_COLORS = {
  critical:      { bg: 'var(--sev-critical-bg)', fg: 'var(--sev-critical-fg)' },
  high:          { bg: 'var(--sev-high-bg)', fg: 'var(--sev-high-fg)' },
  moderate:      { bg: 'var(--sev-medium-bg)', fg: 'var(--sev-medium-fg)' },
  low:           { bg: 'var(--sev-low-bg)', fg: 'var(--sev-low-fg)' },
  informational: { bg: 'var(--sev-info-bg)', fg: 'var(--sev-info-fg)' }
};

const SEVERITY_OPTIONS = [
  { value: '', label: 'Not triaged' },
  { value: 'critical', label: 'Critical' },
  { value: 'high', label: 'High' },
  { value: 'moderate', label: 'Medium' },
  { value: 'low', label: 'Low' },
  { value: 'informational', label: 'Info' }
];

// The select carries strings, so undecided is '' rather than a third boolean-ish value. It converts
// back to a real null on save, which is what tells the API to reset the column.
const AUTHENTICATED_OPTIONS = [
  { value: '', label: 'Not determined' },
  { value: 'true', label: 'Auth Required' },
  { value: 'false', label: 'Unauthenticated' }
];

const LOAD_ERROR = 'Failed to load threat model';

export const ThreatModelModal = ({ 
  show, 
  handleClose, 
  activeTarget,
  mechanisms,
  notableObjects,
  securityControls
}) => {
  const [activeTab, setActiveTab] = useState('spoofing');
  const [threats, setThreats] = useState({});
  const [selectedThreat, setSelectedThreat] = useState(null);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(null);
  
  const [isEditing, setIsEditing] = useState(false);
  const [editedThreat, setEditedThreat] = useState({
    url: '',
    mechanism: '',
    target_object: '',
    steps: [''],
    security_controls: [{control: '', explanation: ''}],
    impact_customer_data: '',
    impact_attacker_scope: '',
    impact_company_reputation: '',
    one_sentence: '',
    summary: '',
    severity: '',
    authenticated: '',
    attack_id: '',
    attack_custom_name: ''
  });

  // Filtered by the open tab: a Spoofing threat may only cite an attack that achieves spoofing.
  // Memoised: it feeds an effect dependency list, and a fresh array each render would
  // re-run that effect on every keystroke in the form.
  const categoryAttacks = useMemo(() => attacksForCategory(activeTab), [activeTab]);

  const [editBaseline, setEditBaseline] = useState(null);
  const [showDeleteConfirm, setShowDeleteConfirm] = useState(false);
  const [threatToDelete, setThreatToDelete] = useState(null);

  useEffect(() => {
    if (show && activeTarget) {
      fetchThreats();
      setActiveTab('spoofing');
      setSelectedThreat(null);
    }
  }, [show, activeTarget]);

  useEffect(() => {
    if (selectedThreat) {
      const threat = threats[activeTab]?.find(t => t.id === selectedThreat);
      if (threat) {
        setEditedThreat({
          url: threat.url || '',
          mechanism: threat.mechanism || '',
          target_object: threat.target_object || '',
          steps: orOneEmpty(threatSteps(threat.steps), ''),
          security_controls: orOneEmpty(threatControls(threat.security_controls), { control: '', explanation: '' }),
          impact_customer_data: threat.impact_customer_data || '',
          impact_attacker_scope: threat.impact_attacker_scope || '',
          impact_company_reputation: threat.impact_company_reputation || '',
          one_sentence: threat.one_sentence || '',
          summary: threat.summary || '',
          severity: threat.severity || '',
          // A stored null has to land on '' rather than 'false': the form must not turn
          // "nobody decided" into "no credential needed" just by being opened.
          authenticated: typeof threat.authenticated === 'boolean' ? String(threat.authenticated) : '',
          attack_id: threat.attack_id || (threat.attack_custom_name ? CUSTOM_ATTACK : ''),
          attack_custom_name: threat.attack_custom_name || ''
        });
        setIsEditing(false);
      }
    }
  }, [selectedThreat, threats, activeTab]);

  const fetchThreats = async () => {
    if (!activeTarget) return;

    setLoading(true);
    setError(null);

    try {
      const response = await fetch(
        `/api/threat-model/${activeTarget.id}`
      );

      if (!response.ok) {
        throw new Error('Failed to fetch threats');
      }

      const data = await response.json();
      const threatsMap = {};
      
      STRIDE_CATEGORIES.forEach(cat => {
        threatsMap[cat.key] = [];
      });

      if (Array.isArray(data)) {
        data.forEach(threat => {
          if (threatsMap[threat.category]) {
            threatsMap[threat.category].push(threat);
          }
        });
      }

      setThreats(threatsMap);
    } catch (error) {
      console.error('Error fetching threats:', error);
      setError(LOAD_ERROR);
    } finally {
      setLoading(false);
    }
  };

  // Switching STRIDE tabs while composing can leave an attack selected that does not achieve the
  // new category. Clearing it forces a deliberate re-pick instead of letting the server reject it.
  useEffect(() => {
    if (!isEditing || !editedThreat.attack_id) return;
    if (editedThreat.attack_id === CUSTOM_ATTACK) return;
    if (!categoryAttacks.some((a) => a.id === editedThreat.attack_id)) {
      setEditedThreat(prev => ({ ...prev, attack_id: '' }));
    }
  }, [activeTab, isEditing, editedThreat.attack_id, categoryAttacks]);

  const handleSaveThreat = async () => {
    if (!activeTarget || !editedThreat.url.trim()) {
      setError('URL is required');
      return false;
    }
    // Checked here as well as server-side so the user is told at the form rather than by a failed
    // request. The list is already filtered to this category, so anything in it is a legal pairing.
    if (!editedThreat.attack_id) {
      setError('Pick the attack this threat is an instance of, or choose Custom attack to name your own');
      return false;
    }
    if (editedThreat.attack_id === CUSTOM_ATTACK && !editedThreat.attack_custom_name.trim()) {
      setError('Enter a name for the custom attack');
      return false;
    }

    setSaving(true);
    setError(null);

    try {
      const stepsFiltered = editedThreat.steps.filter(s => s.trim());
      const securityControlsFiltered = editedThreat.security_controls.filter(sc => sc.control.trim() || sc.explanation.trim());
      
      const payload = {
        category: activeTab,
        url: editedThreat.url.trim(),
        mechanism: editedThreat.mechanism.trim(),
        target_object: editedThreat.target_object.trim(),
        steps: JSON.stringify(stepsFiltered),
        security_controls: JSON.stringify(securityControlsFiltered),
        impact_customer_data: editedThreat.impact_customer_data.trim(),
        impact_attacker_scope: editedThreat.impact_attacker_scope.trim(),
        impact_company_reputation: editedThreat.impact_company_reputation.trim(),
        one_sentence: editedThreat.one_sentence.trim(),
        summary: editedThreat.summary.trim(),
        severity: editedThreat.severity,
        // null, not omitted: this form is a full-record editor, so choosing "Not determined" has to
        // reset the stored value. Omitting the key would mean "leave it alone" and the choice would
        // silently do nothing.
        authenticated: editedThreat.authenticated === '' ? null : editedThreat.authenticated === 'true',
        // Exactly one half is populated. The API refuses both-or-neither, so the sentinel is
        // translated here rather than sent.
        attack_id: editedThreat.attack_id === CUSTOM_ATTACK ? '' : editedThreat.attack_id,
        attack_custom_name: editedThreat.attack_id === CUSTOM_ATTACK
          ? editedThreat.attack_custom_name.trim()
          : ''
      };

      const method = selectedThreat ? 'PUT' : 'POST';
      const url = selectedThreat
        ? `/api/threat-model/${selectedThreat}`
        : `/api/threat-model/${activeTarget.id}`;

      const response = await fetch(url, {
        method: method,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });

      if (!response.ok) {
        throw new Error('Failed to save threat');
      }

      const savedThreat = await response.json();
      
      setThreats(prev => {
        const updated = { ...prev };
        if (selectedThreat) {
          updated[activeTab] = updated[activeTab].map(t => 
            t.id === selectedThreat ? savedThreat : t
          );
        } else {
          updated[activeTab] = [...(updated[activeTab] || []), savedThreat];
        }
        return updated;
      });

      setSelectedThreat(savedThreat.id);
      setIsEditing(false);
      return true;
    } catch (error) {
      console.error('Error saving threat:', error);
      setError('Failed to save threat');
      return false;
    } finally {
      setSaving(false);
    }
  };

  const handleDeleteClick = (threatId) => {
    setThreatToDelete(threatId);
    setShowDeleteConfirm(true);
  };

  const handleConfirmDelete = async () => {
    if (!threatToDelete) return;

    setSaving(true);
    setError(null);
    setShowDeleteConfirm(false);

    try {
      const response = await fetch(
        `/api/threat-model/${threatToDelete}`,
        {
          method: 'DELETE'
        }
      );

      if (!response.ok) {
        throw new Error('Failed to delete threat');
      }

      setThreats(prev => {
        const updated = { ...prev };
        updated[activeTab] = updated[activeTab].filter(t => t.id !== threatToDelete);
        return updated;
      });

      if (selectedThreat === threatToDelete) {
        setSelectedThreat(null);
      }
    } catch (error) {
      console.error('Error deleting threat:', error);
      setError('Failed to delete threat');
    } finally {
      setSaving(false);
      setThreatToDelete(null);
    }
  };

  const handleCancelDelete = () => {
    setShowDeleteConfirm(false);
    setThreatToDelete(null);
  };

  const clearActionError = () => setError((prev) => (prev === LOAD_ERROR ? prev : null));

  const dirty = isEditing && JSON.stringify(editedThreat) !== JSON.stringify(editBaseline);

  const openThreat = (threat) => {
    handleCancelDelete();
    clearActionError();
    setIsEditing(false);
    // The tab may have changed while the unsaved changes question was open.
    if (threat.category) setActiveTab(threat.category);
    setSelectedThreat(threat.id);
  };

  // A new threat moves to the tab that is opened, form and all. An existing one stays in its category.
  const tabGuard = useUnsavedGuard({
    dirty: dirty && Boolean(selectedThreat),
    onSave: () => handleSaveThreat(),
    onDiscard: () => handleCancelEdit(),
    description: 'This threat has edits that have not been saved.',
    saveLabel: 'Save and switch',
  });

  const handleTabChange = (key) => {
    if (key === activeTab) return;
    tabGuard.request(() => {
      handleCancelDelete();
      if (selectedThreat) setIsEditing(false);
      setActiveTab(key);
      setSelectedThreat(null);
    });
  };

  const handleStartEdit = () => {
    handleCancelDelete();
    setEditBaseline(editedThreat);
    setIsEditing(true);
  };

  const handleCancelEdit = () => {
    clearActionError();
    setIsEditing(false);
    if (selectedThreat) {
      const threat = threats[activeTab]?.find(t => t.id === selectedThreat);
      if (threat) {
        setEditedThreat({
          url: threat.url || '',
          mechanism: threat.mechanism || '',
          target_object: threat.target_object || '',
          steps: orOneEmpty(threatSteps(threat.steps), ''),
          security_controls: orOneEmpty(threatControls(threat.security_controls), { control: '', explanation: '' }),
          impact_customer_data: threat.impact_customer_data || '',
          impact_attacker_scope: threat.impact_attacker_scope || '',
          impact_company_reputation: threat.impact_company_reputation || '',
          one_sentence: threat.one_sentence || '',
          summary: threat.summary || '',
          severity: threat.severity || '',
          // A stored null has to land on '' rather than 'false': the form must not turn
          // "nobody decided" into "no credential needed" just by being opened.
          authenticated: typeof threat.authenticated === 'boolean' ? String(threat.authenticated) : '',
          attack_id: threat.attack_id || (threat.attack_custom_name ? CUSTOM_ATTACK : ''),
          attack_custom_name: threat.attack_custom_name || ''
        });
      }
    }
  };

  const handleAddNewThreat = () => {
    handleCancelDelete();
    clearActionError();
    setSelectedThreat(null);
    const blank = {
      url: '',
      mechanism: '',
      target_object: '',
      steps: [''],
      security_controls: [{control: '', explanation: ''}],
      impact_customer_data: '',
      impact_attacker_scope: '',
      impact_company_reputation: '',
      one_sentence: '',
      summary: '',
      severity: '',
      authenticated: '',
      attack_id: '',
      attack_custom_name: ''
    };
    setEditedThreat(blank);
    setEditBaseline(blank);
    setIsEditing(true);
  };

  const handleAddStep = () => {
    setEditedThreat(prev => ({
      ...prev,
      steps: [...prev.steps, '']
    }));
  };

  const handleRemoveStep = (index) => {
    setEditedThreat(prev => ({
      ...prev,
      steps: prev.steps.filter((_, i) => i !== index)
    }));
  };

  const handleStepChange = (index, value) => {
    setEditedThreat(prev => ({
      ...prev,
      steps: prev.steps.map((step, i) => i === index ? value : step)
    }));
  };

  const handleAddSecurityControl = () => {
    setEditedThreat(prev => ({
      ...prev,
      security_controls: [...prev.security_controls, {control: '', explanation: ''}]
    }));
  };

  const handleRemoveSecurityControl = (index) => {
    setEditedThreat(prev => ({
      ...prev,
      security_controls: prev.security_controls.filter((_, i) => i !== index)
    }));
  };

  const handleSecurityControlChange = (index, field, value) => {
    setEditedThreat(prev => ({
      ...prev,
      security_controls: prev.security_controls.map((sc, i) => 
        i === index ? { ...sc, [field]: value } : sc
      )
    }));
  };

  // Mechanism and Target Object share ONE character budget, because they are not two independent
  // fields: they are the two pieces of a single rendered name, and capping them separately would let
  // two in-range values compose an out-of-range title.
  //
  // A change that SHORTENS an already-over-budget name is always accepted. Rows written through the
  // MCP before this cap existed would otherwise be frozen at a value the form itself rejects, with
  // no keystroke able to bring them back into range.
  const setThreatNamePart = (field, value) => {
    setEditedThreat((prev) => {
      const next = { ...prev, [field]: value };
      const after = threatNameOf(next.mechanism, next.target_object).length;
      const before = threatNameOf(prev.mechanism, prev.target_object).length;
      return (after <= MAX_THREAT_NAME || after < before) ? next : prev;
    });
  };
  const threatNameLength = threatNameOf(editedThreat.mechanism, editedThreat.target_object).length;

  const currentThreats = threats[activeTab] || [];
  const [threatSearch, setThreatSearch] = useState('');
  const mechanismsList = mechanisms && Array.isArray(mechanisms) ? mechanisms : [];
  const objectsList = notableObjects && Array.isArray(notableObjects) ? notableObjects : [];
  const securityControlsList = securityControls && Array.isArray(securityControls) ? securityControls : [];

  const filteredThreats = useMemo(() => {
    const q = threatSearch.trim().toLowerCase();
    if (!q) return currentThreats;
    return currentThreats.filter(
      (t) =>
        String(t.mechanism || '').toLowerCase().includes(q) ||
        String(t.target_object || '').toLowerCase().includes(q) ||
        String(t.one_sentence || '').toLowerCase().includes(q) ||
        String(t.url || '').toLowerCase().includes(q)
    );
  }, [currentThreats, threatSearch]);

  const activeCategory = STRIDE_CATEGORIES.find((c) => c.key === activeTab);

  return (
    <AppModal
      show={show}
      onHide={handleClose}
      size="full"
      surface="workspace"
      bodyFlush
      title="STRIDE threat model"
      lead={activeTarget?.scope_target || activeCategory?.description || ''}
      headerActions={
        isEditing ? (
          <>
            <Button
              tier="primary"
              size="sm"
              busy={saving}
              disabled={saving || !editedThreat.url.trim()}
              onClick={handleSaveThreat}
            >
              Save threat
            </Button>
            <Button tier="secondary" size="sm" disabled={saving} onClick={handleCancelEdit}>
              Cancel edit
            </Button>
          </>
        ) : null
      }
      dirty={dirty}
      onSaveFromGuard={handleSaveThreat}
      onDiscardFromGuard={handleCancelEdit}
    >
      <div className="af-a6-body">
        <div className="af-a6-bar" style={{ paddingBottom: 0, paddingTop: 'var(--space-2)' }}>
          <Tabs
            tabs={STRIDE_CATEGORIES.map((cat) => ({
              id: cat.key,
              label: cat.label,
              count: threats[cat.key]?.length || 0,
            }))}
            active={activeTab}
            onChange={handleTabChange}
          />
        </div>
        {tabGuard.node && <div className="af-md-guard-wrap">{tabGuard.node}</div>}

        <MasterDetail
          items={filteredThreats}
          itemKey={(t) => t.id}
          selectedKey={selectedThreat}
          onSelect={(_, t) => openThreat(t)}
          dirty={dirty}
          onSaveBeforeSwitch={handleSaveThreat}
          onDiscardBeforeSwitch={handleCancelEdit}
          listHead={{
            title: `${activeCategory?.label || ''} threats`,
            createLabel: 'New threat',
            onCreate: handleAddNewThreat,
            emptyText: threatSearch.trim() ? 'No threats match this filter.' : 'No threats documented yet.',
          }}
          filter={{
            query: threatSearch,
            onQueryChange: setThreatSearch,
            placeholder: 'Filter threats...',
          }}
          renderItem={(threat) => (
            <div className="af-a5-stack" style={{ gap: '2px' }}>
              <strong style={{ fontSize: 'var(--font-size-13)' }}>
                {threat.mechanism || 'Untitled threat'}
              </strong>
              <span className="af-a5-hint">
                {threat.target_object || 'No target specified'}
              </span>
            </div>
          )}
          detail={
            <div className="af-a6-scroll">
              {loading ? (
                <LoadingState label="Loading threats..." />
              ) : selectedThreat || isEditing ? (
                <div className="af-a5-stack">
                  {error && <Callout tone="danger" compact>{error}</Callout>}

                  <InlineConfirm
                    open={showDeleteConfirm}
                    tone="danger"
                    title="Delete this threat?"
                    body="Its notes and its mapped flows go with it. This action cannot be undone."
                    confirmLabel="Delete threat"
                    pending={saving}
                    pendingLabel="Deleting..."
                    onCancel={handleCancelDelete}
                    onConfirm={handleConfirmDelete}
                  />

                  {isEditing ? (
                    <div className="af-a5-stack">
                      <PanelHead
                        title={selectedThreat ? 'Edit threat' : 'New threat'}
                        lead={activeCategory?.description || ''}
                      />

                      <Form.Group>
                        <Form.Label>Attack *</Form.Label>
                        <Form.Select
                          value={editedThreat.attack_id}
                          onChange={(e) => setEditedThreat((prev) => ({ ...prev, attack_id: e.target.value }))}
                        >
                          <option value="">Select an attack...</option>
                          {categoryAttacks.map((a) => (
                            <option key={a.id} value={a.id}>{a.name}</option>
                          ))}
                          <option value={CUSTOM_ATTACK}>Custom attack (not in the list)...</option>
                        </Form.Select>
                        {editedThreat.attack_id === CUSTOM_ATTACK && (
                          <Form.Control
                            type="text"
                            className="mt-2"
                            value={editedThreat.attack_custom_name}
                            onChange={(e) =>
                              setEditedThreat((prev) => ({ ...prev, attack_custom_name: e.target.value }))
                            }
                            placeholder="Name the attack, e.g. Insufficient Audit Logging"
                            maxLength={MAX_ATTACK_CUSTOM_NAME}
                            autoFocus
                          />
                        )}
                        <div className="af-a5-hint mt-1">
                          {editedThreat.attack_id === CUSTOM_ATTACK
                            ? `Stored on this threat only. ${editedThreat.attack_custom_name.length}/${MAX_ATTACK_CUSTOM_NAME}`
                            : `Attacks mapped to ${activeCategory?.label.replace(/[()]/g, '') || ''} (${categoryAttacks.length} available).`}
                        </div>
                      </Form.Group>

                      <Form.Group>
                        <Form.Label>Describe the attack in one sentence</Form.Label>
                        <Form.Control
                          type="text"
                          value={editedThreat.one_sentence}
                          onChange={(e) => setEditedThreat((prev) => ({ ...prev, one_sentence: e.target.value }))}
                          placeholder="An attacker can ..."
                        />
                      </Form.Group>

                      <Form.Group>
                        <Form.Label>Summary</Form.Label>
                        <Form.Control
                          as="textarea"
                          rows={4}
                          value={editedThreat.summary}
                          onChange={(e) => setEditedThreat((prev) => ({ ...prev, summary: e.target.value }))}
                          placeholder="What the attack is, why it works, and what it gets the attacker..."
                        />
                      </Form.Group>

                      <div className="af-a5-field-grid">
                        <Form.Group>
                          <Form.Label>Severity</Form.Label>
                          <Form.Select
                            value={editedThreat.severity}
                            onChange={(e) => setEditedThreat((prev) => ({ ...prev, severity: e.target.value }))}
                          >
                            {SEVERITY_OPTIONS.map((opt) => (
                              <option key={opt.value} value={opt.value}>{opt.label}</option>
                            ))}
                          </Form.Select>
                        </Form.Group>

                        <Form.Group>
                          <Form.Label>Authenticated</Form.Label>
                          <Form.Select
                            value={editedThreat.authenticated}
                            onChange={(e) => setEditedThreat((prev) => ({ ...prev, authenticated: e.target.value }))}
                          >
                            {AUTHENTICATED_OPTIONS.map((opt) => (
                              <option key={opt.value} value={opt.value}>{opt.label}</option>
                            ))}
                          </Form.Select>
                        </Form.Group>
                      </div>

                      <Form.Group>
                        <Form.Label>URL *</Form.Label>
                        <Form.Control
                          type="text"
                          value={editedThreat.url}
                          onChange={(e) => setEditedThreat((prev) => ({ ...prev, url: e.target.value }))}
                          placeholder="https://example.com/endpoint"
                        />
                      </Form.Group>

                      <div className="af-a5-field-grid">
                        <Form.Group>
                          <Form.Label>Mechanism</Form.Label>
                          <Form.Control
                            type="text"
                            list="threat-mechanism-options"
                            value={editedThreat.mechanism}
                            onChange={(e) => setThreatNamePart('mechanism', e.target.value)}
                            placeholder="Pick or type a mechanism"
                          />
                          <datalist id="threat-mechanism-options">
                            {mechanismsList.map((mech, idx) => (
                              <option key={idx} value={mech} />
                            ))}
                          </datalist>
                          <div className="af-a5-hint mt-1">
                            Threat name: {threatNameLength}/{MAX_THREAT_NAME}
                          </div>
                        </Form.Group>

                        <Form.Group>
                          <Form.Label>Target object</Form.Label>
                          <Form.Control
                            type="text"
                            list="threat-target-object-options"
                            value={editedThreat.target_object}
                            onChange={(e) => setThreatNamePart('target_object', e.target.value)}
                            placeholder="Pick or type a target object"
                          />
                          <datalist id="threat-target-object-options">
                            {objectsList.map((obj, idx) => (
                              <option key={idx} value={obj} />
                            ))}
                          </datalist>
                        </Form.Group>
                      </div>

                      <div className="af-a5-card">
                        <div className="af-a5-split-head">
                          <strong className="af-a5-card-title">Attack steps</strong>
                          <Button tier="secondary" size="sm" onClick={handleAddStep}>
                            Add step
                          </Button>
                        </div>
                        {editedThreat.steps.map((step, index) => (
                          <div key={index} className="af-a5-inline">
                            <Form.Control
                              type="text"
                              value={step}
                              onChange={(e) => handleStepChange(index, e.target.value)}
                              placeholder={`Step ${index + 1}...`}
                            />
                            <Button
                              tier="secondary"
                              size="sm"
                              onClick={() => handleRemoveStep(index)}
                              disabled={editedThreat.steps.length === 1}
                              aria-label={`Remove step ${index + 1}`}
                            >
                              Remove
                            </Button>
                          </div>
                        ))}
                      </div>

                      <div className="af-a5-card">
                        <div className="af-a5-split-head">
                          <strong className="af-a5-card-title">Affected security controls</strong>
                          <Button tier="secondary" size="sm" onClick={handleAddSecurityControl}>
                            Add security control
                          </Button>
                        </div>
                        {editedThreat.security_controls.map((sc, index) => (
                          <div key={index} className="af-a5-stack">
                            <div className="af-a5-inline">
                              <Form.Select
                                value={sc.control}
                                onChange={(e) => handleSecurityControlChange(index, 'control', e.target.value)}
                                size="sm"
                              >
                                <option value="">Select a security control...</option>
                                {securityControlsList.map((ctrl, idx) => (
                                  <option key={idx} value={ctrl}>{ctrl}</option>
                                ))}
                              </Form.Select>
                              <Button
                                tier="secondary"
                                size="sm"
                                onClick={() => handleRemoveSecurityControl(index)}
                                disabled={editedThreat.security_controls.length === 1}
                              >
                                Remove
                              </Button>
                            </div>
                            <Form.Control
                              as="textarea"
                              rows={2}
                              value={sc.explanation}
                              onChange={(e) => handleSecurityControlChange(index, 'explanation', e.target.value)}
                              placeholder="How does this control affect the attack?"
                              size="sm"
                            />
                          </div>
                        ))}
                      </div>

                      <Form.Group>
                        <Form.Label>Impact on customer data</Form.Label>
                        <Form.Control
                          as="textarea"
                          rows={3}
                          value={editedThreat.impact_customer_data}
                          onChange={(e) =>
                            setEditedThreat((prev) => ({ ...prev, impact_customer_data: e.target.value }))
                          }
                        />
                      </Form.Group>

                      <Form.Group>
                        <Form.Label>Impact on attacker scope</Form.Label>
                        <Form.Control
                          as="textarea"
                          rows={3}
                          value={editedThreat.impact_attacker_scope}
                          onChange={(e) =>
                            setEditedThreat((prev) => ({ ...prev, impact_attacker_scope: e.target.value }))
                          }
                        />
                      </Form.Group>

                      <Form.Group>
                        <Form.Label>Impact on company reputation</Form.Label>
                        <Form.Control
                          as="textarea"
                          rows={3}
                          value={editedThreat.impact_company_reputation}
                          onChange={(e) =>
                            setEditedThreat((prev) => ({ ...prev, impact_company_reputation: e.target.value }))
                          }
                        />
                      </Form.Group>

                      <div className="af-a5-inline">
                        <Button
                          tier="primary"
                          size="md"
                          busy={saving}
                          disabled={saving || !editedThreat.url.trim()}
                          onClick={handleSaveThreat}
                        >
                          Save threat
                        </Button>
                        <Button tier="link" size="md" disabled={saving} onClick={handleCancelEdit}>
                          Cancel
                        </Button>
                      </div>
                    </div>
                  ) : (
                    <div className="af-a5-stack">
                      <PanelHead
                        title={
                          ATTACK_NAME_BY_ID[editedThreat.attack_id] ||
                          editedThreat.attack_custom_name ||
                          editedThreat.mechanism ||
                          'Threat details'
                        }
                        lead={editedThreat.one_sentence || editedThreat.url || ''}
                        actions={
                          <div className="af-a5-inline">
                            <Button tier="secondary" size="sm" onClick={handleStartEdit}>
                              Edit
                            </Button>
                            <Button
                              tier="secondary"
                              size="sm"
                              onClick={() => handleDeleteClick(selectedThreat)}
                            >
                              Delete
                            </Button>
                          </div>
                        }
                      />

                      {(editedThreat.severity || editedThreat.authenticated !== '') && (
                        <div className="af-a5-inline">
                          {editedThreat.severity && (
                            <SeverityBadge severity={editedThreat.severity} />
                          )}
                          {editedThreat.authenticated !== '' && (
                            <span className={`af-a5-tag${editedThreat.authenticated === 'true' ? '' : ' is-success'}`}>
                              {editedThreat.authenticated === 'true' ? 'Auth required' : 'Unauthenticated'}
                            </span>
                          )}
                        </div>
                      )}

                      {editedThreat.summary && (
                        <div className="af-a5-card">
                          <strong className="af-a5-card-title">Summary</strong>
                          <p style={{ margin: 0, whiteSpace: 'pre-wrap' }}>{editedThreat.summary}</p>
                        </div>
                      )}

                      <div className="af-a5-card">
                        <strong className="af-a5-card-title">Target</strong>
                        <div>
                          <div className="af-a5-hint">URL</div>
                          <a href={editedThreat.url} target="_blank" rel="noopener noreferrer">
                            {editedThreat.url}
                          </a>
                        </div>
                        {editedThreat.mechanism && (
                          <div>
                            <div className="af-a5-hint">Mechanism</div>
                            <div>{editedThreat.mechanism}</div>
                          </div>
                        )}
                        {editedThreat.target_object && (
                          <div>
                            <div className="af-a5-hint">Target object</div>
                            <div>{editedThreat.target_object}</div>
                          </div>
                        )}
                      </div>

                      {editedThreat.steps && editedThreat.steps.some(Boolean) && (
                        <div className="af-a5-card">
                          <strong className="af-a5-card-title">Attack steps</strong>
                          <ol className="mb-0">
                            {editedThreat.steps.map((step, index) => (step ? <li key={index}>{step}</li> : null))}
                          </ol>
                        </div>
                      )}

                      {editedThreat.security_controls &&
                        editedThreat.security_controls.some((sc) => sc.control || sc.explanation) && (
                          <div className="af-a5-card">
                            <strong className="af-a5-card-title">Affected security controls</strong>
                            {editedThreat.security_controls.map((sc, index) =>
                              sc.control || sc.explanation ? (
                                <div key={index} className="af-a5-stack" style={{ gap: '2px' }}>
                                  {sc.control && <strong>{sc.control}</strong>}
                                  {sc.explanation && <span className="af-a5-hint">{sc.explanation}</span>}
                                </div>
                              ) : null
                            )}
                          </div>
                        )}

                      {(editedThreat.impact_customer_data ||
                        editedThreat.impact_attacker_scope ||
                        editedThreat.impact_company_reputation) && (
                        <div className="af-a5-card">
                          <strong className="af-a5-card-title">Impact assessment</strong>
                          {editedThreat.impact_customer_data && (
                            <div>
                              <div className="af-a5-hint">Customer data</div>
                              <p style={{ margin: 0, whiteSpace: 'pre-wrap' }}>{editedThreat.impact_customer_data}</p>
                            </div>
                          )}
                          {editedThreat.impact_attacker_scope && (
                            <div>
                              <div className="af-a5-hint">Attacker scope</div>
                              <p style={{ margin: 0, whiteSpace: 'pre-wrap' }}>{editedThreat.impact_attacker_scope}</p>
                            </div>
                          )}
                          {editedThreat.impact_company_reputation && (
                            <div>
                              <div className="af-a5-hint">Company reputation</div>
                              <p style={{ margin: 0, whiteSpace: 'pre-wrap' }}>{editedThreat.impact_company_reputation}</p>
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              ) : (
                <div className="af-a10-prose">
                  {error && <Callout tone="danger" compact>{error}</Callout>}
                  <h3>STRIDE threat modeling</h3>
                  <p>
                    Categorize threats across Spoofing, Tampering, Repudiation, Information disclosure,
                    Denial of service, and Elevation of privilege, linked to documented mechanisms and objects.
                  </p>
                  <Callout tone="info" compact>
                    Select a threat on the left or click New threat to document a scenario in {activeCategory?.label || 'this category'}.
                  </Callout>
                </div>
              )}
            </div>
          }
        />
      </div>
    </AppModal>
  );
};

