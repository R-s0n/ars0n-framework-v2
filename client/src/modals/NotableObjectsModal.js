import { useState, useEffect } from 'react';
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

const DEFAULT_OBJECTS = [
  'User Object',
  'Session Object',
  'Authentication Token (JWT)',
  'API Response',
  'API Error Response',
  'Profile Object',
  'Settings Object',
  'Permissions/Roles Object',
  'Organization/Workspace Object',
  'Team/Group Object',
  'Notification Object',
  'Message Object',
  'Payment Object',
  'Subscription Object',
  'Invoice Object',
  'Product Object',
  'Cart Object',
  'Order Object',
  'Transaction Object',
  'File/Document Object',
  'Comment Object',
  'Post/Content Object',
  'Analytics Event Object',
  'Webhook Payload',
  'Configuration Object',
  'Cloud Metadata Object',
  'S3 Bucket Policy',
  'IAM Role/Policy',
  'Cloud Function Config',
  'Container/Pod Spec',
  'Secret/Credential Object',
  'Environment Variables',
  'GraphQL Schema',
  'GraphQL Query Response',
  'GraphQL Error Object',
  'Build/Deployment Config',
  'CI/CD Pipeline Object',
  'Debug/Trace Object',
  'Metrics/Monitoring Data',
  'Log Entry Object',
  'Health Check Response',
  'Feature Flag Object',
  'A/B Test Configuration',
  'Rate Limit Object',
  'Queue Message',
  'Event/Stream Object',
  'Webhook Delivery Object',
  'OAuth Token Response',
  'SAML Assertion',
  'Certificate Object',
  'DNS Record Object'
];

const LOAD_ERROR = 'Failed to load objects';

export const NotableObjectsModal = ({ 
  show, 
  handleClose, 
  activeTarget 
}) => {
  const [selectedObject, setSelectedObject] = useState(null);
  const [objects, setObjects] = useState({});
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [isEditing, setIsEditing] = useState(false);
  const [editedJson, setEditedJson] = useState('');
  const [error, setError] = useState(null);
  const [showDeleteConfirm, setShowDeleteConfirm] = useState(false);
  const [objectToDelete, setObjectToDelete] = useState(null);
  const [showAddObject, setShowAddObject] = useState(false);
  const [newObjectName, setNewObjectName] = useState('');
  const [searchTerm, setSearchTerm] = useState('');

  useEffect(() => {
    if (show && activeTarget) {
      fetchObjects();
    }
  }, [show, activeTarget]);

  useEffect(() => {
    if (selectedObject && objects[selectedObject]) {
      setEditedJson(objects[selectedObject].object_json || '');
      setIsEditing(false);
    }
  }, [selectedObject, objects]);

  const fetchObjects = async () => {
    if (!activeTarget) return;

    setLoading(true);
    setError(null);

    try {
      const response = await fetch(
        `/api/notable-objects/${activeTarget.id}`
      );

      if (!response.ok) {
        throw new Error('Failed to fetch objects');
      }

      const data = await response.json();
      const objectsMap = {};
      
      if (Array.isArray(data)) {
        data.forEach(obj => {
          objectsMap[obj.object_name] = obj;
        });
      }

      setObjects(objectsMap);
    } catch (error) {
      console.error('Error fetching objects:', error);
      setError(LOAD_ERROR);
    } finally {
      setLoading(false);
    }
  };

  const handleSaveObject = async () => {
    if (!selectedObject || !activeTarget) return false;

    let jsonToSave = editedJson.trim();
    
    if (jsonToSave) {
      try {
        JSON.parse(jsonToSave);
      } catch (e) {
        setError('Invalid JSON format. Please check your syntax.');
        return false;
      }
    }

    setSaving(true);
    setError(null);

    try {
      const method = objects[selectedObject] ? 'PUT' : 'POST';
      const url = objects[selectedObject]
        ? `/api/notable-objects/${objects[selectedObject].id}`
        : `/api/notable-objects/${activeTarget.id}`;

      const response = await fetch(url, {
        method: method,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          object_name: selectedObject,
          object_json: jsonToSave
        })
      });

      if (!response.ok) {
        throw new Error('Failed to save object');
      }

      const savedObject = await response.json();
      
      setObjects(prev => ({
        ...prev,
        [selectedObject]: savedObject
      }));

      setIsEditing(false);
      return true;
    } catch (error) {
      console.error('Error saving object:', error);
      setError('Failed to save object');
      return false;
    } finally {
      setSaving(false);
    }
  };

  const handleAddNewObject = async () => {
    if (!newObjectName.trim() || !activeTarget) return;

    const objectName = newObjectName.trim();

    if (objects[objectName]) {
      setError('An object with this name already exists');
      return;
    }

    setSaving(true);
    setError(null);

    try {
      const response = await fetch(
        `/api/notable-objects/${activeTarget.id}`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            object_name: objectName,
            object_json: ''
          })
        }
      );

      if (!response.ok) {
        throw new Error('Failed to create object');
      }

      const savedObject = await response.json();
      
      setObjects(prev => ({
        ...prev,
        [objectName]: savedObject
      }));

      setSelectedObject(objectName);
      setShowAddObject(false);
      setNewObjectName('');
      setIsEditing(true);
    } catch (error) {
      console.error('Error creating object:', error);
      setError('Failed to create object');
    } finally {
      setSaving(false);
    }
  };

  const handleDeleteClick = (objectName) => {
    setObjectToDelete(objectName);
    setShowDeleteConfirm(true);
  };

  const handleConfirmDelete = async () => {
    if (!objectToDelete || !objects[objectToDelete]) return;

    setSaving(true);
    setError(null);
    setShowDeleteConfirm(false);

    try {
      const response = await fetch(
        `/api/notable-objects/${objects[objectToDelete].id}`,
        {
          method: 'DELETE'
        }
      );

      if (!response.ok) {
        throw new Error('Failed to delete object');
      }

      setObjects(prev => {
        const updated = { ...prev };
        delete updated[objectToDelete];
        return updated;
      });

      if (selectedObject === objectToDelete) {
        setSelectedObject(null);
        setIsEditing(false);
      }
    } catch (error) {
      console.error('Error deleting object:', error);
      setError('Failed to delete object');
    } finally {
      setSaving(false);
      setObjectToDelete(null);
    }
  };

  const handleCancelDelete = () => {
    setShowDeleteConfirm(false);
    setObjectToDelete(null);
  };

  const handleStartEdit = () => {
    setIsEditing(true);
    setEditedJson(objects[selectedObject]?.object_json || '');
  };

  const handleCancelEdit = () => {
    clearActionError();
    setIsEditing(false);
    setEditedJson(objects[selectedObject]?.object_json || '');
  };

  const dirty = isEditing && editedJson !== (objects[selectedObject]?.object_json || '');

  const clearActionError = () => setError((prev) => (prev === LOAD_ERROR ? prev : null));

  const openObject = (name) => {
    handleCancelDelete();
    clearActionError();
    setIsEditing(false);
    setEditedJson(objects[name]?.object_json || '');
    setSelectedObject(name);
  };

  const allObjectNames = [...new Set([...DEFAULT_OBJECTS, ...Object.keys(objects)])].sort();
  const filteredObjectNames = allObjectNames.filter(name => 
    name.toLowerCase().includes(searchTerm.toLowerCase())
  );

  const formatJson = (jsonString) => {
    try {
      if (!jsonString || !jsonString.trim()) return '';
      const parsed = JSON.parse(jsonString);
      return JSON.stringify(parsed, null, 2);
    } catch (e) {
      return jsonString;
    }
  };

  return (
    <>
      <AppModal
        show={show}
        onHide={handleClose}
        size="full"
        surface="workspace"
        bodyFlush
        title="Notable objects"
        lead={activeTarget?.scope_target || 'Capture real JSON object shapes for threat modeling'}
        dirty={dirty}
        onSaveFromGuard={handleSaveObject}
        onDiscardFromGuard={handleCancelEdit}
      >
        <MasterDetail
          items={filteredObjectNames.map((name) => ({ name }))}
          itemKey={(item) => item.name}
          selectedKey={selectedObject}
          onSelect={(_, item) => openObject(item.name)}
          dirty={dirty}
          onSaveBeforeSwitch={handleSaveObject}
          onDiscardBeforeSwitch={handleCancelEdit}
          listHead={{
            title: 'Object types',
            createLabel: 'New object type',
            onCreate: () => {
              handleCancelDelete();
              clearActionError();
              setShowAddObject(true);
            },
            emptyText: 'No object types match this search.',
          }}
          filter={{
            query: searchTerm,
            onQueryChange: setSearchTerm,
            placeholder: 'Search objects...',
          }}
          renderItem={(item) => {
            const hasData = Boolean(objects[item.name] && objects[item.name].object_json);
            return (
              <div className="af-a5-split-head">
                <span style={{ fontSize: 'var(--font-size-13)' }}>{item.name}</span>
                {hasData && <span className="af-a5-tag is-success">Saved</span>}
              </div>
            );
          }}
          detail={
            <div className="af-a6-scroll">
              {loading ? (
                <LoadingState label="Loading notable objects..." />
              ) : selectedObject ? (
                <div className="af-a5-stack">
                  {error && <Callout tone="danger" compact>{error}</Callout>}

                  <PanelHead
                    title={selectedObject}
                    lead="Example JSON object structure"
                    actions={
                      objects[selectedObject] ? (
                        <Button
                          tier="secondary"
                          size="sm"
                          onClick={() => handleDeleteClick(selectedObject)}
                        >
                          Delete object type
                        </Button>
                      ) : null
                    }
                  />

                  <InlineConfirm
                    open={showDeleteConfirm}
                    tone="danger"
                    title={objectToDelete ? `Delete "${objectToDelete}"?` : 'Delete object type?'}
                    body="This removes the object type and its saved JSON structure. This action cannot be undone."
                    confirmLabel="Delete object type"
                    pending={saving}
                    pendingLabel="Deleting..."
                    onCancel={handleCancelDelete}
                    onConfirm={handleConfirmDelete}
                  />

                  {isEditing ? (
                    <div className="af-a5-stack">
                      <Form.Group>
                        <Form.Label htmlFor="af-notable-object-json">JSON object structure</Form.Label>
                        <Form.Control
                          id="af-notable-object-json"
                          as="textarea"
                          rows={18}
                          className="af-mono"
                          value={editedJson}
                          onChange={(e) => setEditedJson(e.target.value)}
                          placeholder={'{\n  "id": "12345",\n  "username": "example_user",\n  "email": "user@example.com"\n}'}
                        />
                        <div className="af-a5-hint mt-1">
                          Paste an example of this object from API responses or network traffic.
                        </div>
                      </Form.Group>
                      <div className="af-a5-inline">
                        <Button
                          tier="primary"
                          size="md"
                          busy={saving}
                          disabled={saving}
                          onClick={handleSaveObject}
                        >
                          Save
                        </Button>
                        {editedJson && (
                          <Button
                            tier="secondary"
                            size="md"
                            onClick={() => setEditedJson(formatJson(editedJson))}
                          >
                            Format JSON
                          </Button>
                        )}
                        <Button
                          tier="link"
                          size="md"
                          disabled={saving}
                          onClick={handleCancelEdit}
                        >
                          Cancel
                        </Button>
                      </div>
                    </div>
                  ) : objects[selectedObject] && objects[selectedObject].object_json ? (
                    <div className="af-a5-stack">
                      <div className="af-a5-split-head">
                        <strong className="af-a5-card-title">Object structure</strong>
                        <Button tier="secondary" size="sm" onClick={handleStartEdit}>
                          Edit
                        </Button>
                      </div>
                      <pre className="af-a5-well" style={{ maxHeight: '36rem', overflowY: 'auto' }}>
                        {formatJson(objects[selectedObject].object_json)}
                      </pre>
                      {objects[selectedObject].updated_at && (
                        <span className="af-a5-hint">
                          Last updated {formatTimestamp(objects[selectedObject].updated_at)}
                        </span>
                      )}
                    </div>
                  ) : (
                    <div className="af-a5-stack">
                      <Callout tone="info" compact>
                        No JSON structure documented yet for this object type.
                      </Callout>
                      <div>
                        <Button tier="primary" size="md" onClick={handleStartEdit}>
                          Add object structure
                        </Button>
                      </div>
                    </div>
                  )}
                </div>
              ) : (
                <div className="af-a10-prose">
                  <h3>Threat target identification</h3>
                  <p>
                    Notable objects define what attackers can target in your threat model. Capturing
                    real JSON shapes exposes sensitive fields, privilege flags, and object relationships.
                  </p>
                  <Callout tone="info" compact>
                    Select an object type on the left or click New object type to document a JSON payload.
                  </Callout>
                </div>
              )}
            </div>
          }
        />
      </AppModal>

      <AppModal
        show={showAddObject}
        onHide={() => setShowAddObject(false)}
        size="sm"
        surface="dialog"
        title="Add new object type"
        lead="Create a custom object type for this target."
        footer={
          <>
            <Button
              tier="primary"
              size="lg"
              busy={saving}
              disabled={saving || !newObjectName.trim()}
              onClick={handleAddNewObject}
            >
              Add object type
            </Button>
            <Button tier="link" size="lg" onClick={() => setShowAddObject(false)}>
              Cancel
            </Button>
          </>
        }
      >
        {error && <Callout tone="danger" compact className="mb-3">{error}</Callout>}
        <Form.Group>
          <Form.Label htmlFor="af-new-object-name">Object name</Form.Label>
          <Form.Control
            id="af-new-object-name"
            type="text"
            autoFocus
            value={newObjectName}
            onChange={(e) => setNewObjectName(e.target.value)}
            placeholder="Custom API response or object name"
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                e.preventDefault();
                handleAddNewObject();
              }
            }}
          />
        </Form.Group>
      </AppModal>
    </>
  );
};

