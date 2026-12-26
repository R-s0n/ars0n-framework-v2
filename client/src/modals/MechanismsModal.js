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

const MECHANISMS = [
  {
    category: 'Authentication & Session Management',
    mechanisms: [
      'Login',
      'Logout',
      'Registration/Signup',
      'Password Reset',
      'Forgot Password',
      'Email Verification',
      'Two-Factor Authentication (2FA) Setup',
      'Two-Factor Authentication (2FA) Verification',
      'Social Login (OAuth)',
      'Single Sign-On (SSO)',
      'Remember Me',
      'Session Timeout',
      'Force Logout (All Devices)',
      'Login with Magic Link',
      'Biometric Authentication'
    ]
  },
  {
    category: 'User Profile & Account Management',
    mechanisms: [
      'Change Username',
      'Change Email Address',
      'Change Password',
      'Update Profile Picture',
      'Update Profile Information',
      'Change Phone Number',
      'Add/Remove Linked Accounts',
      'Delete Account',
      'Deactivate Account',
      'Export User Data',
      'Account Recovery',
      'Privacy Settings',
      'Notification Preferences',
      'Language/Locale Settings'
    ]
  },
  {
    category: 'Authorization & Access Control',
    mechanisms: [
      'Role Assignment',
      'Permission Grant/Revoke',
      'Access Token Generation',
      'API Key Management',
      'Invitation System',
      'Join Organization/Workspace',
      'Leave Organization/Workspace',
      'Transfer Ownership',
      'Delegate Access',
      'Impersonation (Admin)',
      'Temporary Access Grant',
      'Access Request Approval'
    ]
  },
  {
    category: 'Data Operations',
    mechanisms: [
      'Create Record',
      'Read/View Record',
      'Update Record',
      'Delete Record',
      'Bulk Create',
      'Bulk Update',
      'Bulk Delete',
      'Import Data',
      'Export Data',
      'Search/Filter',
      'Sort Records',
      'Archive Record',
      'Restore Archived Record',
      'Duplicate Record',
      'Share Record',
      'Version History/Audit Trail'
    ]
  },
  {
    category: 'File & Media Operations',
    mechanisms: [
      'Upload File',
      'Download File',
      'Delete File',
      'Share File',
      'File Preview',
      'Generate File URL',
      'Upload Avatar/Image',
      'Image Resize/Crop',
      'File Conversion',
      'Bulk Upload',
      'Folder Management',
      'File Permissions',
      'Generate Shareable Link',
      'Revoke File Access'
    ]
  },
  {
    category: 'Communication',
    mechanisms: [
      'Send Message',
      'Delete Message',
      'Edit Message',
      'Reply to Message',
      'Send Email',
      'Send SMS',
      'Send Push Notification',
      'Subscribe to Notifications',
      'Unsubscribe from Notifications',
      'Create Comment',
      'Delete Comment',
      'Report Content',
      'Block User',
      'Unblock User',
      'Mark as Read/Unread'
    ]
  },
  {
    category: 'Payment & Billing',
    mechanisms: [
      'Add Payment Method',
      'Remove Payment Method',
      'Process Payment',
      'Apply Discount Code',
      'Subscribe to Plan',
      'Cancel Subscription',
      'Update Subscription',
      'Refund Payment',
      'View Invoice',
      'Download Receipt',
      'Update Billing Address',
      'Add Credits',
      'Transfer Funds',
      'Payout Request',
      'Recurring Payment Setup'
    ]
  },
  {
    category: 'E-commerce & Shopping',
    mechanisms: [
      'Add to Cart',
      'Remove from Cart',
      'Update Cart Quantity',
      'Apply Coupon',
      'Checkout',
      'Place Order',
      'Cancel Order',
      'Return Order',
      'Track Order',
      'Add to Wishlist',
      'Remove from Wishlist',
      'Write Review',
      'Vote on Review',
      'Save for Later',
      'Compare Products'
    ]
  },
  {
    category: 'Admin & Moderation',
    mechanisms: [
      'User Suspension',
      'User Ban',
      'Content Moderation',
      'Feature Flag Toggle',
      'System Configuration',
      'Backup Creation',
      'Data Migration',
      'Bulk User Actions',
      'Log Viewing',
      'Analytics Dashboard Access',
      'Impersonate User',
      'Override Settings',
      'Manual Verification',
      'Force Password Reset',
      'Clear Cache'
    ]
  },
  {
    category: 'Social & Collaboration',
    mechanisms: [
      'Follow User',
      'Unfollow User',
      'Send Friend Request',
      'Accept/Reject Friend Request',
      'Share Post',
      'Like/React to Content',
      'Repost/Retweet',
      'Create Group',
      'Join Group',
      'Leave Group',
      'Invite to Group',
      'Tag User',
      'Mention User',
      'Create Poll',
      'Vote in Poll'
    ]
  },
  {
    category: 'Search & Discovery',
    mechanisms: [
      'Global Search',
      'Filtered Search',
      'Autocomplete/Suggestions',
      'Advanced Search',
      'Save Search',
      'Search History',
      'Trending/Popular',
      'Recommendations',
      'Category Browsing',
      'Tag-based Discovery'
    ]
  },
  {
    category: 'Webhooks & Integrations',
    mechanisms: [
      'Create Webhook',
      'Update Webhook',
      'Delete Webhook',
      'Test Webhook',
      'View Webhook Logs',
      'OAuth Authorization',
      'OAuth Token Refresh',
      'Revoke OAuth Access',
      'API Rate Limiting',
      'Generate API Documentation'
    ]
  },
  {
    category: 'Workflow & Automation',
    mechanisms: [
      'Create Automation Rule',
      'Trigger Workflow',
      'Schedule Task',
      'Cancel Scheduled Task',
      'Approve Request',
      'Reject Request',
      'Multi-step Form Submission',
      'Save Draft',
      'Resume Draft',
      'Template Creation',
      'Apply Template'
    ]
  },
  {
    category: 'Real-time Features',
    mechanisms: [
      'WebSocket Connection',
      'Live Chat',
      'Presence Status Update',
      'Real-time Notifications',
      'Live Collaboration/Co-editing',
      'Video Call Initiation',
      'Screen Sharing',
      'Live Streaming',
      'Real-time Data Sync'
    ]
  },
  {
    category: 'Security Features',
    mechanisms: [
      'CAPTCHA Verification',
      'Rate Limit Enforcement',
      'Suspicious Activity Detection',
      'Security Questions Setup',
      'Trusted Device Management',
      'Login History',
      'Active Sessions Management',
      'IP Whitelist/Blacklist',
      'Download Security Logs',
      'Report Security Issue'
    ]
  },
  {
    category: 'Cloud & Storage Operations',
    mechanisms: [
      'S3/Blob Storage Upload',
      'S3/Blob Storage Download',
      'Generate Pre-signed URL',
      'Bucket/Container Listing',
      'Cloud Function Invocation',
      'Lambda/Function Trigger',
      'Queue Message Publishing',
      'Event Bus Publishing',
      'CDN Cache Purge',
      'Object Versioning',
      'Bucket Policy Update',
      'CORS Configuration Update'
    ]
  },
  {
    category: 'GraphQL Operations',
    mechanisms: [
      'GraphQL Query',
      'GraphQL Mutation',
      'GraphQL Subscription',
      'Introspection Query',
      'Batch Query Execution',
      'Field Aliasing',
      'Fragment Usage',
      'Variable Binding',
      'Directive Application',
      'Schema Stitching Request'
    ]
  },
  {
    category: 'CI/CD & Development',
    mechanisms: [
      'Trigger Build/Deployment',
      'View Build Logs',
      'Rollback Deployment',
      'Environment Variable Update',
      'Secret Management',
      'Feature Flag Management',
      'A/B Test Configuration',
      'Debug Mode Toggle',
      'Performance Profiling',
      'Error Tracking Configuration'
    ]
  },
  {
    category: 'Infrastructure & Monitoring',
    mechanisms: [
      'Health Check Endpoint',
      'Metrics Export',
      'Log Aggregation Query',
      'Trace Viewing',
      'Alert Configuration',
      'Dashboard Creation',
      'Resource Scaling',
      'Configuration Reload',
      'Service Discovery Query',
      'Status Page Update'
    ]
  }
];

const LOAD_ERROR = 'Failed to load examples';

export const MechanismsModal = ({ 
  show, 
  handleClose, 
  activeTarget 
}) => {
  const [selectedMechanism, setSelectedMechanism] = useState(null);
  const [examples, setExamples] = useState({});
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [editingExampleId, setEditingExampleId] = useState(null);
  const [newExampleUrl, setNewExampleUrl] = useState('');
  const [newExampleNotes, setNewExampleNotes] = useState('');
  const [editExampleUrl, setEditExampleUrl] = useState('');
  const [editExampleNotes, setEditExampleNotes] = useState('');
  const [error, setError] = useState(null);
  const [showDeleteConfirm, setShowDeleteConfirm] = useState(false);
  const [exampleToDelete, setExampleToDelete] = useState(null);
  const [showAddMechanism, setShowAddMechanism] = useState(false);
  const [newMechanismName, setNewMechanismName] = useState('');
  const [searchTerm, setSearchTerm] = useState('');

  useEffect(() => {
    if (show && activeTarget) {
      fetchExamples();
    }
  }, [show, activeTarget]);

  const fetchExamples = async () => {
    if (!activeTarget) return;

    setLoading(true);
    setError(null);

    try {
      const response = await fetch(
        `/api/mechanisms/${activeTarget.id}/examples`
      );

      if (!response.ok) {
        throw new Error('Failed to fetch examples');
      }

      const data = await response.json();
      const examplesMap = {};
      
      if (Array.isArray(data)) {
        data.forEach(example => {
          if (!examplesMap[example.mechanism]) {
            examplesMap[example.mechanism] = [];
          }
          examplesMap[example.mechanism].push(example);
        });
      }

      setExamples(examplesMap);
    } catch (error) {
      console.error('Error fetching examples:', error);
      setError(LOAD_ERROR);
    } finally {
      setLoading(false);
    }
  };

  const handleSaveExample = async () => {
    if (!selectedMechanism || !newExampleUrl.trim() || !activeTarget) return false;

    setSaving(true);
    setError(null);

    try {
      const response = await fetch(
        `/api/mechanisms/${activeTarget.id}/examples`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            mechanism: selectedMechanism,
            url: newExampleUrl.trim(),
            notes: newExampleNotes.trim()
          })
        }
      );

      if (!response.ok) {
        throw new Error('Failed to save example');
      }

      const savedExample = await response.json();
      
      setExamples(prev => {
        const updated = { ...prev };
        if (!updated[selectedMechanism]) {
          updated[selectedMechanism] = [];
        }
        updated[selectedMechanism].push(savedExample);
        return updated;
      });

      setNewExampleUrl('');
      setNewExampleNotes('');
      return true;
    } catch (error) {
      console.error('Error saving example:', error);
      setError('Failed to save example');
      return false;
    } finally {
      setSaving(false);
    }
  };

  const handleUpdateExample = async (exampleId) => {
    if (!editExampleUrl.trim()) return false;

    setSaving(true);
    setError(null);

    try {
      const response = await fetch(
        `/api/mechanisms/examples/${exampleId}`,
        {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            url: editExampleUrl.trim(),
            notes: editExampleNotes.trim()
          })
        }
      );

      if (!response.ok) {
        throw new Error('Failed to update example');
      }

      const updatedExample = await response.json();
      
      setExamples(prev => {
        const updated = { ...prev };
        if (updated[selectedMechanism]) {
          updated[selectedMechanism] = updated[selectedMechanism].map(e => 
            e.id === exampleId ? updatedExample : e
          );
        }
        return updated;
      });

      setEditingExampleId(null);
      setEditExampleUrl('');
      setEditExampleNotes('');
      return true;
    } catch (error) {
      console.error('Error updating example:', error);
      setError('Failed to update example');
      return false;
    } finally {
      setSaving(false);
    }
  };

  const handleDeleteClick = (exampleId) => {
    setExampleToDelete(exampleId);
    setShowDeleteConfirm(true);
  };

  const handleConfirmDelete = async () => {
    if (!exampleToDelete) return;

    setSaving(true);
    setError(null);
    setShowDeleteConfirm(false);

    try {
      const response = await fetch(
        `/api/mechanisms/examples/${exampleToDelete}`,
        {
          method: 'DELETE'
        }
      );

      if (!response.ok) {
        throw new Error('Failed to delete example');
      }

      setExamples(prev => {
        const updated = { ...prev };
        if (updated[selectedMechanism]) {
          updated[selectedMechanism] = updated[selectedMechanism].filter(e => e.id !== exampleToDelete);
        }
        return updated;
      });
    } catch (error) {
      console.error('Error deleting example:', error);
      setError('Failed to delete example');
    } finally {
      setSaving(false);
      setExampleToDelete(null);
    }
  };

  const handleCancelDelete = () => {
    setShowDeleteConfirm(false);
    setExampleToDelete(null);
  };

  const handleStartEdit = (example) => {
    setEditingExampleId(example.id);
    setEditExampleUrl(example.url);
    setEditExampleNotes(example.notes || '');
  };

  const handleCancelEdit = () => {
    setEditingExampleId(null);
    setEditExampleUrl('');
    setEditExampleNotes('');
  };

  const editingExample = (examples[selectedMechanism] || []).find((e) => e.id === editingExampleId);
  const editDirty = Boolean(editingExample) &&
    (editExampleUrl !== editingExample.url || editExampleNotes !== (editingExample.notes || ''));
  const newDirty = Boolean(newExampleUrl.trim() || newExampleNotes.trim());
  const blockedReason = (editDirty && !editExampleUrl.trim()) || (newDirty && !newExampleUrl.trim())
    ? 'Enter a URL to save this example.'
    : null;

  const discardDrafts = () => {
    handleCancelEdit();
    setNewExampleUrl('');
    setNewExampleNotes('');
  };

  const saveDrafts = async () =>
    (!newDirty || (await handleSaveExample())) &&
    (!editDirty || (await handleUpdateExample(editingExampleId)));

  const openMechanism = (mechanism) => {
    handleCancelDelete();
    discardDrafts();
    setError((prev) => (prev === LOAD_ERROR ? prev : null));
    setSelectedMechanism(mechanism);
  };

  const handleAddCustomMechanism = () => {
    if (!newMechanismName.trim()) return;
    openMechanism(newMechanismName.trim());
    setShowAddMechanism(false);
    setNewMechanismName('');
  };

  const getMechanismCategory = (mechanism) => {
    for (const category of MECHANISMS) {
      if (category.mechanisms.includes(mechanism)) {
        return category.category;
      }
    }
    return 'Unknown';
  };

  const mechanismGroups = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    const builtIn = MECHANISMS.map((category, catIndex) => {
      const items = category.mechanisms
        .filter((m) => !q || m.toLowerCase().includes(q))
        .map((m) => ({ name: m, category: category.category }));
      return { key: String(catIndex), label: category.category, items };
    }).filter((g) => g.items.length > 0);

    const allBuiltIn = new Set(MECHANISMS.flatMap((cat) => cat.mechanisms));
    const customNames = Object.keys(examples)
      .filter((m) => !allBuiltIn.has(m))
      .sort()
      .filter((m) => !q || m.toLowerCase().includes(q));
    if (customNames.length > 0) {
      builtIn.push({
        key: 'custom',
        label: 'Custom mechanisms',
        items: customNames.map((m) => ({ name: m, category: 'Custom mechanisms' })),
      });
    }
    return builtIn;
  }, [searchTerm, examples]);

  return (
    <>
      <AppModal
        show={show}
        onHide={handleClose}
        size="full"
        surface="workspace"
        bodyFlush
        title="Mechanisms"
        lead={activeTarget?.scope_target || 'Catalog application operations and attack vectors'}
        dirty={editDirty || newDirty}
        onSaveFromGuard={saveDrafts}
        onDiscardFromGuard={discardDrafts}
        guardBlockedReason={blockedReason}
      >
        <MasterDetail
          groups={mechanismGroups}
          itemKey={(item) => item.name}
          selectedKey={selectedMechanism}
          onSelect={(_, item) => openMechanism(item.name)}
          dirty={editDirty || newDirty}
          onSaveBeforeSwitch={saveDrafts}
          onDiscardBeforeSwitch={discardDrafts}
          guardBlockedReason={blockedReason}
          listHead={{
            title: 'Mechanisms by category',
            createLabel: 'New mechanism',
            onCreate: () => setShowAddMechanism(true),
            emptyText: 'No mechanisms match this search.',
          }}
          filter={{
            query: searchTerm,
            onQueryChange: setSearchTerm,
            placeholder: 'Search mechanisms...',
          }}
          renderItem={(item) => {
            const count = examples[item.name]?.length || 0;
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
                <LoadingState label="Loading mechanism examples..." />
              ) : selectedMechanism ? (
                <div className="af-a5-stack">
                  {error && <Callout tone="danger" compact>{error}</Callout>}

                  <PanelHead
                    title={selectedMechanism}
                    lead={getMechanismCategory(selectedMechanism)}
                  />

                  <InlineConfirm
                    open={showDeleteConfirm}
                    tone="danger"
                    title="Delete this example?"
                    body="This action cannot be undone."
                    confirmLabel="Delete example"
                    pending={saving}
                    pendingLabel="Deleting..."
                    onCancel={handleCancelDelete}
                    onConfirm={handleConfirmDelete}
                  />

                  <div className="af-a5-stack">
                    <strong className="af-a5-card-title">Examples</strong>
                    {examples[selectedMechanism] && examples[selectedMechanism].length > 0 ? (
                      examples[selectedMechanism].map((example) => (
                        <div key={example.id} className="af-a5-card">
                          {editingExampleId === example.id ? (
                            <div className="af-a5-stack">
                              <Form.Group>
                                <Form.Label>URL</Form.Label>
                                <Form.Control
                                  type="text"
                                  value={editExampleUrl}
                                  onChange={(e) => setEditExampleUrl(e.target.value)}
                                  placeholder="https://example.com/mechanism"
                                />
                              </Form.Group>
                              <Form.Group>
                                <Form.Label>Notes</Form.Label>
                                <Form.Control
                                  as="textarea"
                                  rows={3}
                                  value={editExampleNotes}
                                  onChange={(e) => setEditExampleNotes(e.target.value)}
                                  placeholder="Add any relevant notes about this mechanism..."
                                />
                              </Form.Group>
                              <div className="af-a5-inline">
                                <Button
                                  tier="primary"
                                  size="sm"
                                  busy={saving}
                                  disabled={saving || !editExampleUrl.trim()}
                                  onClick={() => handleUpdateExample(example.id)}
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
                              <div>
                                <div className="af-a5-hint">URL</div>
                                <a href={example.url} target="_blank" rel="noopener noreferrer">
                                  {example.url}
                                </a>
                              </div>
                              {example.notes && (
                                <div>
                                  <div className="af-a5-hint">Notes</div>
                                  <p style={{ margin: 0, whiteSpace: 'pre-wrap' }}>{example.notes}</p>
                                </div>
                              )}
                              <div className="af-a5-split-head">
                                <div className="af-a5-inline">
                                  <Button
                                    tier="secondary"
                                    size="sm"
                                    onClick={() => handleStartEdit(example)}
                                  >
                                    Edit
                                  </Button>
                                  <Button
                                    tier="secondary"
                                    size="sm"
                                    onClick={() => handleDeleteClick(example.id)}
                                  >
                                    Delete
                                  </Button>
                                </div>
                                {example.created_at && (
                                  <span className="af-a5-hint">{formatTimestamp(example.created_at)}</span>
                                )}
                              </div>
                            </div>
                          )}
                        </div>
                      ))
                    ) : (
                      <span className="af-a5-hint">No examples yet. Add your first example below.</span>
                    )}
                  </div>

                  <div className="af-a5-card">
                    <strong className="af-a5-card-title">Add new example</strong>
                    <Form.Group>
                      <Form.Label>URL</Form.Label>
                      <Form.Control
                        type="text"
                        value={newExampleUrl}
                        onChange={(e) => setNewExampleUrl(e.target.value)}
                        placeholder="https://example.com/mechanism"
                      />
                    </Form.Group>
                    <Form.Group>
                      <Form.Label>Notes</Form.Label>
                      <Form.Control
                        as="textarea"
                        rows={4}
                        value={newExampleNotes}
                        onChange={(e) => setNewExampleNotes(e.target.value)}
                        placeholder="Parameters observed, behaviors, and notes..."
                      />
                    </Form.Group>
                    <div>
                      <Button
                        tier="primary"
                        size="md"
                        busy={saving}
                        disabled={saving || !newExampleUrl.trim()}
                        onClick={handleSaveExample}
                      >
                        Save example
                      </Button>
                    </div>
                  </div>
                </div>
              ) : (
                <div className="af-a10-prose">
                  <h3>Attack surface mapping</h3>
                  <p>
                    Mechanisms are concrete operations users can perform in the application. Documenting
                    their URLs and behavior feeds directly into STRIDE threat identification.
                  </p>
                  <Callout tone="info" compact>
                    Select a mechanism on the left to record URLs and notes, or click New mechanism to add a custom entry.
                  </Callout>
                </div>
              )}
            </div>
          }
        />
      </AppModal>

      <AppModal
        show={showAddMechanism}
        onHide={() => setShowAddMechanism(false)}
        size="sm"
        surface="dialog"
        title="Add custom mechanism"
        lead="Create a custom mechanism entry for this target."
        footer={
          <>
            <Button
              tier="primary"
              size="lg"
              disabled={!newMechanismName.trim()}
              onClick={handleAddCustomMechanism}
            >
              Add mechanism
            </Button>
            <Button tier="link" size="lg" onClick={() => setShowAddMechanism(false)}>
              Cancel
            </Button>
          </>
        }
      >
        <Form.Group>
          <Form.Label htmlFor="af-new-mechanism-name">Mechanism name</Form.Label>
          <Form.Control
            id="af-new-mechanism-name"
            type="text"
            autoFocus
            value={newMechanismName}
            onChange={(e) => setNewMechanismName(e.target.value)}
            placeholder="Custom API operation or feature"
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                e.preventDefault();
                handleAddCustomMechanism();
              }
            }}
          />
        </Form.Group>
      </AppModal>
    </>
  );
};

