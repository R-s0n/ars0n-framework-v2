import React, { useState, useEffect, useMemo } from 'react';
import { AppModal, Callout, EmptyState, MasterDetail } from '../components/ui';
import { attacksForCategory, STRIDE_LABELS } from '../data/attacks';
import { formatCount } from '../utils/formatters';

export default function PossibleAttacksModal({ show, handleClose, onHide, category }) {
  const closeFn = onHide || handleClose;
  const categoryLabel = STRIDE_LABELS[category] || category || '';
  const list = useMemo(() => (category ? attacksForCategory(category) : []), [category]);
  const [selectedId, setSelectedId] = useState(null);
  const [search, setSearch] = useState('');

  useEffect(() => {
    if (show) {
      setSearch('');
      setSelectedId(list.length ? list[0].id : null);
    }
  }, [show, category, list]);

  const filteredList = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return list;
    return list.filter(
      (a) =>
        String(a.name || '').toLowerCase().includes(q) ||
        String(a.summary || '').toLowerCase().includes(q) ||
        (a.tags || []).some((t) => String(t).toLowerCase().includes(q))
    );
  }, [list, search]);

  const attack = list.find((a) => a.id === selectedId) || filteredList[0] || null;
  const mapping = attack && attack.stride ? attack.stride[category] : null;
  const otherCategories = attack
    ? Object.keys(attack.stride || {}).filter((k) => k !== category)
    : [];

  return (
    <AppModal
      show={show}
      onHide={closeFn}
      size="full"
      surface="workspace"
      bodyFlush
      title={`Possible attacks: ${categoryLabel}`}
      lead={`${formatCount(list.length)} ${list.length === 1 ? 'attack' : 'attacks'} mapped to ${categoryLabel}`}
    >
      {list.length === 0 ? (
        <div className="af-a6-scroll">
          <EmptyState
            icon="bi-shield-exclamation"
            title="No attacks documented yet"
            body="No attacks are mapped to this STRIDE category yet."
          />
        </div>
      ) : (
        <MasterDetail
          items={filteredList}
          itemKey={(a) => a.id}
          selectedKey={attack?.id || null}
          onSelect={(_, a) => setSelectedId(a.id)}
          listHead={{ title: 'Attacks', emptyText: 'No attacks match this search.' }}
          filter={{
            query: search,
            onQueryChange: setSearch,
            placeholder: 'Search attacks...',
          }}
          renderItem={(a) => (
            <div className="af-a5-stack" style={{ gap: '2px' }}>
              <strong>{a.name}</strong>
              {a.tags && a.tags.length > 0 && (
                <span className="af-a5-hint">{a.tags.join(', ')}</span>
              )}
            </div>
          )}
          detail={
            attack ? (
              <div className="af-a6-scroll">
                <div className="af-a10-prose">
                  <div>
                    <h3 style={{ marginBottom: 'var(--space-1)' }}>{attack.name}</h3>
                    <p>{attack.summary}</p>
                  </div>

                  {attack.executionContext && (
                    <Callout tone="info" title={`Where it executes: ${attack.executionContext.where}`}>
                      {attack.executionContext.detail}
                    </Callout>
                  )}

                  {(attack.howTo || []).map((section, i) => (
                    <section key={i} className="af-a5-stack">
                      <h4>{section.heading}</h4>
                      {(section.body || []).map((p, j) => (
                        <p key={j}>{p}</p>
                      ))}
                      {(section.examples || []).map((ex, k) => (
                        <div key={k} className="af-a5-stack" style={{ gap: 'var(--space-1)' }}>
                          <pre className="af-a5-well">
                            <code>{ex.code}</code>
                          </pre>
                          {ex.note && <span className="af-a5-hint">{ex.note}</span>}
                        </div>
                      ))}
                    </section>
                  ))}
                </div>
              </div>
            ) : (
              <div className="af-a6-scroll">
                <EmptyState icon="bi-cursor" title="Select an attack" body="Choose an attack from the list." />
              </div>
            )
          }
          third={
            attack ? (
              <div className="af-a6-scroll">
                <div className="af-a5-stack">
                  <strong className="af-a5-card-title">Weaponized for {categoryLabel}</strong>
                  {Array.isArray(mapping?.weaponization) ? (
                    <ul className="mb-0" style={{ paddingLeft: '1.25rem', fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
                      {mapping.weaponization.map((w, i) => (
                        <li key={i} className="mb-2">{w}</li>
                      ))}
                    </ul>
                  ) : (
                    <p className="af-a5-hint mb-0">{mapping?.weaponization || ''}</p>
                  )}

                  <strong className="af-a5-card-title mt-2">Why</strong>
                  <p className="af-a5-hint mb-0">{mapping?.why || ''}</p>

                  {otherCategories.length > 0 && (
                    <div className="af-a5-stack mt-2">
                      <strong className="af-a5-card-title">Also weaponized as</strong>
                      <div className="af-a5-inline">
                        {otherCategories.map((k) => (
                          <span key={k} className="af-a5-tag">
                            {STRIDE_LABELS[k] || k}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              </div>
            ) : null
          }
        />
      )}
    </AppModal>
  );
}
