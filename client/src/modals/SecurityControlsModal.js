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
} from '../components/ui';
import { formatTimestamp } from '../utils/formatters';

const SECURITY_CONTROLS = [
  {
    category: 'Network & Transport Security',
    controls: [
      'HTTPS Enforcement',
      'HTTP Strict Transport Security (HSTS)',
      'TLS Version Support',
      'Certificate Pinning',
      'Mixed Content Prevention',
      'Secure Cookie Flag',
      'HttpOnly Cookie Flag',
      'SameSite Cookie Attribute'
    ]
  },
  {
    category: 'Content Security',
    controls: [
      'Content Security Policy (CSP)',
      'X-Content-Type-Options',
      'X-Frame-Options',
      'Cross-Origin Resource Policy (CORP)',
      'Cross-Origin Embedder Policy (COEP)',
      'Cross-Origin Opener Policy (COOP)',
      'Referrer-Policy',
      'Permissions-Policy'
    ]
  },
  {
    category: 'Application Layer Protection',
    controls: [
      'Web Application Firewall (WAF)',
      'DDoS Protection',
      'Bot Detection',
      'Rate Limiting',
      'IP Whitelisting/Blacklisting',
      'Geo-blocking',
      'Request Size Limits',
      'File Upload Restrictions'
    ]
  },
  {
    category: 'Authentication Controls',
    controls: [
      'Password Complexity Requirements',
      'Multi-Factor Authentication (MFA)',
      'Account Lockout Policy',
      'Session Timeout',
      'Concurrent Session Limits',
      'Password Reset Security',
      'Brute Force Protection',
      'OAuth/OIDC Implementation'
    ]
  },
  {
    category: 'Input Validation & Sanitization',
    controls: [
      'Server-Side Input Validation',
      'SQL Injection Prevention',
      'XSS Prevention',
      'Command Injection Prevention',
      'Path Traversal Prevention',
      'XML External Entity (XXE) Prevention',
      'Server-Side Request Forgery (SSRF) Prevention',
      'Template Injection Prevention'
    ]
  },
  {
    category: 'Access Control',
    controls: [
      'Authorization Checks',
      'Role-Based Access Control (RBAC)',
      'Attribute-Based Access Control (ABAC)',
      'Principle of Least Privilege',
      'Object-Level Authorization',
      'Function-Level Authorization',
      'Insecure Direct Object Reference (IDOR) Prevention',
      'Privilege Escalation Prevention'
    ]
  },
  {
    category: 'Data Protection',
    controls: [
      'Data Encryption at Rest',
      'Data Encryption in Transit',
      'Sensitive Data Masking',
      'PII Protection',
      'Credit Card Data Protection (PCI DSS)',
      'Database Encryption',
      'Secure Key Management',
      'Data Loss Prevention (DLP)'
    ]
  },
  {
    category: 'API Security',
    controls: [
      'API Authentication',
      'API Rate Limiting',
      'API Input Validation',
      'API Versioning',
      'CORS Configuration',
      'API Key Rotation',
      'GraphQL Query Depth Limiting',
      'REST API Security Headers'
    ]
  },
  {
    category: 'Session Management',
    controls: [
      'Secure Session Generation',
      'Session Fixation Prevention',
      'Session Token Entropy',
      'Session Invalidation on Logout',
      'Absolute Session Timeout',
      'Idle Session Timeout',
      'Token Refresh Mechanism',
      'Concurrent Session Management'
    ]
  },
  {
    category: 'Error Handling & Logging',
    controls: [
      'Generic Error Messages',
      'Stack Trace Suppression',
      'Security Event Logging',
      'Audit Trail',
      'Log Integrity Protection',
      'Sensitive Data Redaction in Logs',
      'Centralized Logging',
      'Real-time Security Monitoring'
    ]
  },
  {
    category: 'File & Upload Security',
    controls: [
      'File Type Validation',
      'File Size Limits',
      'Malware Scanning',
      'Content-Type Verification',
      'Safe File Storage Location',
      'Executable Upload Prevention',
      'Image Processing Sanitization',
      'PDF Security Checks'
    ]
  },
  {
    category: 'Business Logic Security',
    controls: [
      'Race Condition Prevention',
      'Transaction Integrity',
      'Price Manipulation Prevention',
      'Workflow Bypass Prevention',
      'Business Rule Enforcement',
      'State Transition Validation',
      'Quantity/Amount Limits',
      'Duplicate Transaction Prevention'
    ]
  },
  {
    category: 'Third-Party & Integration Security',
    controls: [
      'Third-Party Script Validation',
      'Subresource Integrity (SRI)',
      'Supply Chain Security',
      'Webhook Signature Verification',
      'API Partner Authentication',
      'OAuth Scope Restrictions',
      'Dependency Vulnerability Scanning',
      'CDN Security Configuration'
    ]
  },
  {
    category: 'Cryptography',
    controls: [
      'Strong Encryption Algorithms',
      'Secure Random Number Generation',
      'Salt for Password Hashing',
      'Password Hashing (bcrypt/Argon2)',
      'JWT Signature Verification',
      'Asymmetric Encryption for Sensitive Data',
      'Cryptographic Protocol Security',
      'Deprecated Algorithm Prevention'
    ]
  },
  {
    category: 'Compliance & Privacy',
    controls: [
      'GDPR Compliance',
      'CCPA Compliance',
      'Data Retention Policies',
      'Right to be Forgotten',
      'Consent Management',
      'Privacy Policy Enforcement',
      'Data Minimization',
      'Cross-Border Data Transfer Controls'
    ]
  },
  {
    category: 'Cloud Security',
    controls: [
      'Cloud Storage Bucket Access Controls',
      'S3 Bucket Public Access Block',
      'Cloud IAM Least Privilege',
      'Cloud Resource Tagging',
      'Cloud Security Groups/Firewalls',
      'VPC/Network Segmentation',
      'Cloud Audit Logging',
      'Cloud Secrets Manager Integration',
      'Serverless Function Permissions',
      'Cloud Storage Encryption',
      'Cloud Database Security',
      'Cloud API Gateway Security'
    ]
  },
  {
    category: 'Container & Orchestration Security',
    controls: [
      'Container Image Scanning',
      'Container Runtime Security',
      'Pod Security Policies',
      'Network Policies (Kubernetes)',
      'Service Mesh Security',
      'Container Registry Access Control',
      'Secrets Management for Containers',
      'Container Resource Limits'
    ]
  },
  {
    category: 'Secrets & Credential Management',
    controls: [
      'Secrets Rotation',
      'No Hardcoded Credentials',
      'Environment Variable Protection',
      'Secrets Vault Integration',
      'API Key Rotation',
      'Certificate Management',
      'Service Account Key Management',
      'Database Credential Rotation'
    ]
  },
  {
    category: 'OSINT & Information Disclosure Prevention',
    controls: [
      'GitHub/GitLab Secret Scanning',
      'Source Code Access Control',
      'Build Artifact Protection',
      'Debug Endpoint Protection',
      'Error Message Sanitization',
      'Internal Path Disclosure Prevention',
      'Server Header Suppression',
      'Version Information Hiding',
      'Backup File Protection',
      'Configuration File Protection',
      'Source Map Protection'
    ]
  },
  {
    category: 'GraphQL Security',
    controls: [
      'GraphQL Query Depth Limiting',
      'GraphQL Query Complexity Analysis',
      'GraphQL Introspection Disabling (Production)',
      'GraphQL Rate Limiting',
      'GraphQL Authorization per Field',
      'GraphQL Batching Limits',
      'GraphQL Persisted Queries'
    ]
  },
  {
    category: 'CI/CD Security',
    controls: [
      'Pipeline Secret Management',
      'Code Signing',
      'Build Environment Isolation',
      'Artifact Integrity Verification',
      'Dependency Scanning in Pipeline',
      'Branch Protection Rules',
      'Merge Approval Requirements',
      'Automated Security Testing in Pipeline'
    ]
  },
  {
    category: 'Monitoring & Incident Response',
    controls: [
      'Security Information and Event Management (SIEM)',
      'Intrusion Detection System (IDS)',
      'Intrusion Prevention System (IPS)',
      'Anomaly Detection',
      'Threat Intelligence Integration',
      'Automated Incident Response',
      'Security Playbooks',
      'Forensic Logging'
    ]
  }
];

const LOAD_ERROR = 'Failed to load notes';

export const SecurityControlsModal = ({ 
  show, 
  handleClose, 
  activeTarget 
}) => {
  const [selectedControl, setSelectedControl] = useState(null);
  const [notes, setNotes] = useState({});
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [editingNoteId, setEditingNoteId] = useState(null);
  const [newNoteText, setNewNoteText] = useState('');
  const [editNoteText, setEditNoteText] = useState('');
  const [error, setError] = useState(null);
  const [showDeleteConfirm, setShowDeleteConfirm] = useState(false);
  const [noteToDelete, setNoteToDelete] = useState(null);
  const [showAddControl, setShowAddControl] = useState(false);
  const [newControlName, setNewControlName] = useState('');
  const [searchTerm, setSearchTerm] = useState('');

  useEffect(() => {
    if (show && activeTarget) {
      fetchNotes();
    }
  }, [show, activeTarget]);

  const fetchNotes = async () => {
    if (!activeTarget) return;

    setLoading(true);
    setError(null);

    try {
      const response = await fetch(
        `/api/security-controls/${activeTarget.id}/notes`
      );

      if (!response.ok) {
        throw new Error('Failed to fetch notes');
      }

      const data = await response.json();
      const notesMap = {};
      
      if (Array.isArray(data)) {
        data.forEach(note => {
          if (!notesMap[note.control_name]) {
            notesMap[note.control_name] = [];
          }
          notesMap[note.control_name].push(note);
        });
      }

      setNotes(notesMap);
    } catch (error) {
      console.error('Error fetching notes:', error);
      setError(LOAD_ERROR);
    } finally {
      setLoading(false);
    }
  };

  const handleSaveNote = async () => {
    if (!selectedControl || !newNoteText.trim() || !activeTarget) return false;

    setSaving(true);
    setError(null);

    try {
      const response = await fetch(
        `/api/security-controls/${activeTarget.id}/notes`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            control_name: selectedControl,
            note: newNoteText.trim()
          })
        }
      );

      if (!response.ok) {
        throw new Error('Failed to save note');
      }

      const savedNote = await response.json();
      
      setNotes(prev => {
        const updated = { ...prev };
        if (!updated[selectedControl]) {
          updated[selectedControl] = [];
        }
        updated[selectedControl].push(savedNote);
        return updated;
      });

      setNewNoteText('');
      return true;
    } catch (error) {
      console.error('Error saving note:', error);
      setError('Failed to save note');
      return false;
    } finally {
      setSaving(false);
    }
  };

  const handleUpdateNote = async (noteId) => {
    if (!editNoteText.trim()) return false;

    setSaving(true);
    setError(null);

    try {
      const response = await fetch(
        `/api/security-controls/notes/${noteId}`,
        {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            note: editNoteText.trim()
          })
        }
      );

      if (!response.ok) {
        throw new Error('Failed to update note');
      }

      const updatedNote = await response.json();
      
      setNotes(prev => {
        const updated = { ...prev };
        if (updated[selectedControl]) {
          updated[selectedControl] = updated[selectedControl].map(n => 
            n.id === noteId ? updatedNote : n
          );
        }
        return updated;
      });

      setEditingNoteId(null);
      setEditNoteText('');
      return true;
    } catch (error) {
      console.error('Error updating note:', error);
      setError('Failed to update note');
      return false;
    } finally {
      setSaving(false);
    }
  };

  const handleDeleteClick = (noteId) => {
    setNoteToDelete(noteId);
    setShowDeleteConfirm(true);
  };

  const handleConfirmDelete = async () => {
    if (!noteToDelete) return;

    setSaving(true);
    setError(null);
    setShowDeleteConfirm(false);

    try {
      const response = await fetch(
        `/api/security-controls/notes/${noteToDelete}`,
        {
          method: 'DELETE'
        }
      );

      if (!response.ok) {
        throw new Error('Failed to delete note');
      }

      setNotes(prev => {
        const updated = { ...prev };
        if (updated[selectedControl]) {
          updated[selectedControl] = updated[selectedControl].filter(n => n.id !== noteToDelete);
        }
        return updated;
      });
    } catch (error) {
      console.error('Error deleting note:', error);
      setError('Failed to delete note');
    } finally {
      setSaving(false);
      setNoteToDelete(null);
    }
  };

  const handleCancelDelete = () => {
    setShowDeleteConfirm(false);
    setNoteToDelete(null);
  };

  const handleStartEdit = (note) => {
    setEditingNoteId(note.id);
    setEditNoteText(note.note);
  };

  const handleCancelEdit = () => {
    setEditingNoteId(null);
    setEditNoteText('');
  };

  const editingNote = (notes[selectedControl] || []).find((n) => n.id === editingNoteId);
  const editDirty = Boolean(editingNote) && editNoteText !== editingNote.note;
  const newDirty = Boolean(newNoteText.trim());
  const blockedReason = editDirty && !editNoteText.trim() ? 'A note cannot be empty.' : null;

  const discardDrafts = () => {
    handleCancelEdit();
    setNewNoteText('');
  };

  const saveDrafts = async () =>
    (!newDirty || (await handleSaveNote())) &&
    (!editDirty || (await handleUpdateNote(editingNoteId)));

  const openControl = (control) => {
    handleCancelDelete();
    discardDrafts();
    setError((prev) => (prev === LOAD_ERROR ? prev : null));
    setSelectedControl(control);
  };

  const handleAddCustomControl = () => {
    if (!newControlName.trim()) return;
    openControl(newControlName.trim());
    setShowAddControl(false);
    setNewControlName('');
  };

  const getControlCategory = (control) => {
    for (const category of SECURITY_CONTROLS) {
      if (category.controls.includes(control)) {
        return category.category;
      }
    }
    return 'Unknown';
  };

  const controlGroups = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    const builtIn = SECURITY_CONTROLS.map((category, catIndex) => {
      const items = category.controls
        .filter((c) => !q || c.toLowerCase().includes(q))
        .map((c) => ({ name: c, category: category.category }));
      return { key: String(catIndex), label: category.category, items };
    }).filter((g) => g.items.length > 0);

    const allBuiltIn = new Set(SECURITY_CONTROLS.flatMap((cat) => cat.controls));
    const customNames = Object.keys(notes)
      .filter((c) => !allBuiltIn.has(c))
      .sort()
      .filter((c) => !q || c.toLowerCase().includes(q));
    if (customNames.length > 0) {
      builtIn.push({
        key: 'custom',
        label: 'Custom controls',
        items: customNames.map((c) => ({ name: c, category: 'Custom controls' })),
      });
    }
    return builtIn;
  }, [searchTerm, notes]);

  return (
    <>
      <AppModal
        show={show}
        onHide={handleClose}
        size="full"
        surface="workspace"
        bodyFlush
        title="Security controls"
        lead={activeTarget?.scope_target || 'Assess defensive controls, gaps, and bypasses'}
        dirty={editDirty || newDirty}
        onSaveFromGuard={saveDrafts}
        onDiscardFromGuard={discardDrafts}
        guardBlockedReason={blockedReason}
      >
        <MasterDetail
          groups={controlGroups}
          itemKey={(item) => item.name}
          selectedKey={selectedControl}
          onSelect={(_, item) => openControl(item.name)}
          dirty={editDirty || newDirty}
          onSaveBeforeSwitch={saveDrafts}
          onDiscardBeforeSwitch={discardDrafts}
          guardBlockedReason={blockedReason}
          listHead={{
            title: 'Controls by category',
            createLabel: 'New control',
            onCreate: () => setShowAddControl(true),
            emptyText: 'No controls match this search.',
          }}
          filter={{
            query: searchTerm,
            onQueryChange: setSearchTerm,
            placeholder: 'Search controls...',
          }}
          renderItem={(item) => {
            const count = notes[item.name]?.length || 0;
            return (
              <div className="af-a5-split-head" style={{ alignItems: 'flex-start' }}>
                <span style={{ fontSize: 'var(--font-size-13)' }}>{item.name}</span>
                {count > 0 && <span className="af-a5-tag is-success">{count}</span>}
              </div>
            );
          }}
          detail={
            <div className="af-a6-scroll">
              {loading ? (
                <LoadingState label="Loading security control notes..." />
              ) : selectedControl ? (
                <div className="af-a5-stack">
                  {error && <Callout tone="danger" compact>{error}</Callout>}

                  <PanelHead
                    title={selectedControl}
                    lead={getControlCategory(selectedControl)}
                  />

                  <InlineConfirm
                    open={showDeleteConfirm}
                    tone="danger"
                    title="Delete this note?"
                    body="This action cannot be undone."
                    confirmLabel="Delete note"
                    pending={saving}
                    pendingLabel="Deleting..."
                    onCancel={handleCancelDelete}
                    onConfirm={handleConfirmDelete}
                  />

                  <div className="af-a5-stack">
                    <strong className="af-a5-card-title">Notes and findings</strong>
                    {notes[selectedControl] && notes[selectedControl].length > 0 ? (
                      notes[selectedControl].map((note) => (
                        <div key={note.id} className="af-a5-card">
                          {editingNoteId === note.id ? (
                            <div className="af-a5-stack">
                              <Form.Control
                                as="textarea"
                                rows={4}
                                value={editNoteText}
                                onChange={(e) => setEditNoteText(e.target.value)}
                              />
                              <div className="af-a5-inline">
                                <Button
                                  tier="primary"
                                  size="sm"
                                  busy={saving}
                                  disabled={saving || !editNoteText.trim()}
                                  onClick={() => handleUpdateNote(note.id)}
                                >
                                  Save
                                </Button>
                                <Button
                                  tier="link"
                                  size="sm"
                                  disabled={saving}
                                  onClick={handleCancelEdit}
                                >
                                  Cancel
                                </Button>
                              </div>
                            </div>
                          ) : (
                            <div className="af-a5-stack">
                              <p style={{ margin: 0, whiteSpace: 'pre-wrap' }}>{note.note}</p>
                              <div className="af-a5-split-head">
                                <div className="af-a5-inline">
                                  <Button
                                    tier="secondary"
                                    size="sm"
                                    onClick={() => handleStartEdit(note)}
                                  >
                                    Edit
                                  </Button>
                                  <Button
                                    tier="secondary"
                                    size="sm"
                                    onClick={() => handleDeleteClick(note.id)}
                                  >
                                    Delete
                                  </Button>
                                </div>
                                {note.created_at && (
                                  <span className="af-a5-hint">{formatTimestamp(note.created_at)}</span>
                                )}
                              </div>
                            </div>
                          )}
                        </div>
                      ))
                    ) : (
                      <span className="af-a5-hint">No notes yet. Add your first note below.</span>
                    )}
                  </div>

                  <div className="af-a5-card">
                    <strong className="af-a5-card-title">Add new note</strong>
                    <Form.Control
                      as="textarea"
                      rows={5}
                      value={newNoteText}
                      onChange={(e) => setNewNoteText(e.target.value)}
                      placeholder="Document configuration, gaps, bypasses, and observations..."
                    />
                    <div>
                      <Button
                        tier="primary"
                        size="md"
                        busy={saving}
                        disabled={saving || !newNoteText.trim()}
                        onClick={handleSaveNote}
                      >
                        Save note
                      </Button>
                    </div>
                  </div>
                </div>
              ) : (
                <div className="af-a10-prose">
                  <h3>Defensive posture assessment</h3>
                  <p>
                    Security controls represent the defensive layer that mitigates STRIDE threats.
                    Missing or weak controls directly indicate exploitable paths.
                  </p>
                  <Callout tone="info" compact>
                    Select a security control on the left to record findings, or click New control to add a custom entry.
                  </Callout>
                </div>
              )}
            </div>
          }
        />
      </AppModal>

      <AppModal
        show={showAddControl}
        onHide={() => setShowAddControl(false)}
        size="sm"
        surface="dialog"
        title="Add custom security control"
        lead="Create a custom security control entry for this target."
        footer={
          <>
            <Button
              tier="primary"
              size="lg"
              disabled={!newControlName.trim()}
              onClick={handleAddCustomControl}
            >
              Add control
            </Button>
            <Button tier="link" size="lg" onClick={() => setShowAddControl(false)}>
              Cancel
            </Button>
          </>
        }
      >
        <Form.Group>
          <Form.Label htmlFor="af-new-control-name">Control name</Form.Label>
          <Form.Control
            id="af-new-control-name"
            type="text"
            autoFocus
            value={newControlName}
            onChange={(e) => setNewControlName(e.target.value)}
            placeholder="Custom validation rule or protection"
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                e.preventDefault();
                handleAddCustomControl();
              }
            }}
          />
        </Form.Group>
      </AppModal>
    </>
  );
};

