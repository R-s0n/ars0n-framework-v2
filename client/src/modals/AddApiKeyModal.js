import React, { useEffect, useMemo, useState } from 'react';
import { Form } from 'react-bootstrap';
import { AppModal, Button, Callout } from '../components/ui';
import {
  KEY_PROVIDERS,
  KEY_PROVIDER_CATEGORIES,
  docsHost,
  formatUsedBySummary,
  keyProviderById,
  keyProviderByToolName,
} from '../data/keyProviders';
import { matchesQuery } from '../utils/formatters';

/**
 * AddApiKeyModal (BUILD-SPEC 3.15.1 row 122a, 3.20.3).
 * A7 form dialog drawing providers and fields from KEY_PROVIDERS.
 * With replaceKey, a row of the key list, it stores new values in that key instead of adding one.
 */
export default function AddApiKeyModal({
  show,
  onHide,
  initialProvider = null,
  replaceKey = null,
  onSaved = null,
}) {
  const resolvedInitial = useMemo(() => {
    if (!initialProvider) return KEY_PROVIDERS[0].id;
    const byId = keyProviderById(initialProvider);
    if (byId) return byId.id;
    const byName = keyProviderByToolName(initialProvider);
    return byName ? byName.id : KEY_PROVIDERS[0].id;
  }, [initialProvider]);

  const [providerId, setProviderId] = useState(resolvedInitial);
  const [providerSearch, setProviderSearch] = useState('');
  const [keyName, setKeyName] = useState('');
  const [fieldValues, setFieldValues] = useState({});
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (show) {
      setProviderId(resolvedInitial);
      setProviderSearch('');
      setKeyName(replaceKey?.name || '');
      setFieldValues({});
      setError('');
    }
  }, [show, resolvedInitial, replaceKey]);

  const provider = useMemo(
    () => keyProviderById(providerId) || KEY_PROVIDERS[0],
    [providerId]
  );

  const groupedProviders = useMemo(() => {
    const q = providerSearch.trim();
    const list = q
      ? KEY_PROVIDERS.filter((p) => {
          const used = formatUsedBySummary(p.id).all.join(' ');
          return matchesQuery(`${p.name} ${p.category} ${used}`, q);
        })
      : KEY_PROVIDERS;
    return KEY_PROVIDER_CATEGORIES.map((cat) => ({
      category: cat,
      items: list.filter((p) => p.category === cat),
    })).filter((g) => g.items.length > 0);
  }, [providerSearch]);

  const missingRequired = useMemo(() => {
    if (!keyName.trim()) return true;
    return provider.fields.some(
      (f) => f.required && !String(fieldValues[f.name] || '').trim()
    );
  }, [keyName, provider, fieldValues]);

  const handleSubmit = async (e) => {
    if (e) e.preventDefault();
    if (missingRequired || saving) return;

    setSaving(true);
    setError('');
    try {
      const keyValues = {};
      for (const f of provider.fields) {
        const val = String(fieldValues[f.name] || '').trim();
        if (val) keyValues[f.name] = val;
      }

      const isReconStore = provider.store === 'api-keys';
      const endpoint = `/api/api/${provider.store}${replaceKey ? `/${replaceKey.rawId}` : ''}`;
      let payload = isReconStore
        ? {
            tool_name: provider.toolName,
            api_key_name: keyName.trim(),
            key_values: keyValues,
          }
        : {
            provider: provider.toolName,
            api_key_name: keyName.trim(),
            key_values: keyValues,
          };
      if (replaceKey && isReconStore) {
        payload = { api_key_name: keyName.trim(), api_key_value: JSON.stringify(keyValues) };
      }

      const res = await fetch(endpoint, {
        method: replaceKey ? 'PUT' : 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        throw new Error(data.message || `Could not save API key (HTTP ${res.status})`);
      }

      await onSaved?.(provider, keyName.trim());
      onHide?.();
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  };

  const host = docsHost(provider.docsUrl);

  return (
    <AppModal
      show={show}
      onHide={onHide}
      size="md"
      centered
      title={replaceKey ? `Replace ${provider.name} key` : 'Add API key'}
      lead={
        replaceKey
          ? 'The saved values cannot be read with the current encryption key. The new ones take their place.'
          : 'The provider decides which fields you fill in.'
      }
      dirty={keyName !== (replaceKey?.name || '')
        || Object.values(fieldValues).some((text) => String(text).trim() !== '')}
      footerActions={({ requestClose }) => (
        <>
          <Button
            tier="primary"
            size="lg"
            busy={saving}
            busyLabel="Saving…"
            disabled={missingRequired || saving}
            onClick={handleSubmit}
          >
            {replaceKey ? 'Replace key' : 'Add API key'}
          </Button>
          <Button tier="link" size="lg" disabled={saving} onClick={requestClose}>
            Cancel
          </Button>
        </>
      )}
    >
      <Form className="af-form-stack" onSubmit={handleSubmit}>
        {!replaceKey && (
        <div className="af-a5-stack">
          <div className="af-a5-split-head">
            <Form.Label htmlFor="af-addkey-search" className="af-a5-muted mb-0">
              Provider
            </Form.Label>
            <span className="af-a5-hint">{KEY_PROVIDERS.length} providers</span>
          </div>

          {KEY_PROVIDERS.length > 8 && (
            <Form.Control
              id="af-addkey-search"
              type="search"
              size="sm"
              placeholder="Search providers…"
              value={providerSearch}
              onChange={(e) => setProviderSearch(e.target.value)}
            />
          )}

          <div
            role="radiogroup"
            aria-label="Key provider"
            style={{ maxHeight: '14rem', overflowY: 'auto' }}
            className="af-a5-stack"
          >
            {groupedProviders.map((group) => (
              <div key={group.category} className="af-a5-stack">
                <div className="af-a5-hint">{group.category}</div>
                <div className="af-radio-cards">
                  {group.items.map((p) => {
                    const selected = p.id === provider.id;
                    const used = formatUsedBySummary(p.id);
                    return (
                      <button
                        key={p.id}
                        type="button"
                        role="radio"
                        aria-checked={selected}
                        className="af-radio-card"
                        onClick={() => {
                          setProviderId(p.id);
                          setFieldValues({});
                          setError('');
                        }}
                      >
                        <span className="af-radio-dot" aria-hidden="true" />
                        <span className="af-radio-card-copy">
                          <span className="af-radio-card-title">{p.name}</span>
                          <span className="af-radio-card-unlocks">
                            {used.empty ? 'No tool uses it yet' : `Used by ${used.text}`}
                          </span>
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>
            ))}
          </div>
        </div>
        )}

        <Form.Group controlId="af-addkey-name">
          <Form.Label className="af-a5-muted mb-1">Key name</Form.Label>
          <Form.Control
            type="text"
            placeholder={`e.g. Personal ${provider.name} key`}
            value={keyName}
            onChange={(e) => setKeyName(e.target.value)}
          />
          <div className="af-a5-hint mt-1">Only the name shows after you save.</div>
        </Form.Group>

        <div className="af-a5-stack">
          {provider.note && <Callout tone="info" compact>{provider.note}</Callout>}
          {provider.fields.map((field) => (
            <Form.Group key={field.name} controlId={`af-addkey-field-${field.name}`}>
              <Form.Label className="af-a5-muted mb-1">
                {field.label}
                {!field.required && <span className="af-a5-hint"> (optional)</span>}
              </Form.Label>
              <Form.Control
                type={field.secret ? 'password' : 'text'}
                autoComplete="off"
                placeholder={`Enter ${field.label.toLowerCase()}`}
                value={fieldValues[field.name] || ''}
                onChange={(e) =>
                  setFieldValues((prev) => ({ ...prev, [field.name]: e.target.value }))
                }
              />
            </Form.Group>
          ))}

          {provider.docsUrl && (
            <div>
              <a
                href={provider.docsUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="af-ui-btn af-ui-btn--link af-ui-btn--sm"
              >
                Get a key{host ? ` (${host})` : ''}
                <i className="bi bi-box-arrow-up-right ms-1" aria-hidden="true" />
              </a>
            </div>
          )}
        </div>

        {error && <Callout tone="danger" compact>{error}</Callout>}
      </Form>
    </AppModal>
  );
}
