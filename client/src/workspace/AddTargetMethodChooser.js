import React, { useEffect, useMemo, useRef, useState } from 'react';
import { AppModal, Button } from '../components/ui';
import { ADD_TARGET_METHODS } from '../data/addTargetMethods';
import { useAuth } from '../contexts/AuthContext';

const INTENTS = [
  { id: 'file', heading: 'Import a file' },
  { id: 'platform', heading: 'Connect a platform' },
];

/**
 * Shared method chooser opened by EmptyWorkspace and TargetsPage Import (BUILD-SPEC 1.13.4).
 */
export default function AddTargetMethodChooser({
  show,
  initialIntent = 'file',
  onClose,
  ws,
  methods = ADD_TARGET_METHODS,
}) {
  const { user, isAdmin } = useAuth();
  const canAdminOps = !user || isAdmin;
  const [query, setQuery] = useState('');
  const headingRefs = useRef({});

  const visibleMethods = useMemo(
    () => methods.filter((m) => !m.adminOnly || canAdminOps),
    [methods, canAdminOps]
  );

  const filteredMethods = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return visibleMethods;
    return visibleMethods.filter(
      (m) =>
        m.name.toLowerCase().includes(q) ||
        m.oneLine.toLowerCase().includes(q) ||
        (m.formats || []).some((f) => f.toLowerCase().includes(q))
    );
  }, [visibleMethods, query]);

  useEffect(() => {
    if (!show) {
      setQuery('');
      return;
    }
    const target = headingRefs.current[initialIntent];
    if (target) {
      requestAnimationFrame(() => {
        target.scrollIntoView?.({ block: 'nearest' });
        target.focus?.({ preventScroll: true });
      });
    }
  }, [show, initialIntent]);

  const showSearch = visibleMethods.length > 6;

  return (
    <AppModal
      show={show}
      onHide={onClose}
      title="Add scope targets"
      subtitle="Choose how to bring targets in."
      size="md"
      footer={
        <Button tier="link" size="lg" onClick={onClose}>
          Cancel
        </Button>
      }
    >
      <div className="af-method-chooser">
        {showSearch && (
          <div className="af-method-search">
            <label htmlFor="af-method-search-input" className="visually-hidden">
              Find a method
            </label>
            <input
              id="af-method-search-input"
              type="search"
              className="af-input"
              placeholder="Find a method"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
        )}

        {INTENTS.map((intent) => {
          const rows = filteredMethods.filter((m) => m.intent === intent.id);
          if (rows.length === 0) return null;
          return (
            <section key={intent.id} className="af-method-group">
              <h3
                id={`af-method-intent-${intent.id}`}
                ref={(el) => {
                  headingRefs.current[intent.id] = el;
                }}
                tabIndex={-1}
                className="af-method-group-title"
              >
                {intent.heading}
              </h3>
              <div className="af-method-rows">
                {rows.map((method) => {
                  const isComingSoon = method.status === 'coming-soon';
                  return (
                    <div
                      key={method.id}
                      className={`af-method-row ${isComingSoon ? 'is-muted' : ''}`.trim()}
                    >
                      <div className="af-method-row-main">
                        <div className="af-method-row-name">
                          <span>{method.name}</span>
                          {isComingSoon && (
                            <span className="af-method-coming-soon">(coming soon)</span>
                          )}
                        </div>
                        <div className="af-method-row-desc">{method.oneLine}</div>
                        {method.formats && method.formats.length > 0 && (
                          <div className="af-method-row-formats">
                            {method.formats.join(', ')}
                          </div>
                        )}
                      </div>
                      {!isComingSoon && (
                        <Button
                          tier="secondary"
                          size="md"
                          onClick={() => {
                            onClose?.();
                            method.open?.(ws);
                          }}
                        >
                          {method.actionLabel || method.name}
                        </Button>
                      )}
                    </div>
                  );
                })}
              </div>
            </section>
          );
        })}

        {filteredMethods.length === 0 && (
          <div className="af-method-empty">No methods match "{query.trim()}".</div>
        )}
      </div>
    </AppModal>
  );
}
