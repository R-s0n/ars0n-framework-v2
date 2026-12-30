import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Button, SegmentedBar, SegmentedControl } from '../../components/ui';
import { countOf, formatCount } from '../../utils/formatters';
import '../../styles/serverPicker.css';
import {
  addressesOf,
  cluesOf,
  countLabels,
  ipOf,
  pictureSrc,
  portOf,
  SORTS,
  splitIp,
  titleOf,
  topTags,
} from './serverPickerHelpers';

const PANEL_NEEDS_PX = 900;

// Next to the list, or right under the selected row when there is no room for two columns.
function useNarrow(ref) {
  const [narrow, setNarrow] = useState(false);
  useEffect(() => {
    if (!ref.current || typeof ResizeObserver === 'undefined') return undefined;
    const observer = new ResizeObserver(([entry]) => setNarrow(entry.contentRect.width < PANEL_NEEDS_PX));
    observer.observe(ref.current);
    return () => observer.disconnect();
  }, [ref]);
  return narrow;
}

function Picture({ src, size, alt = '' }) {
  const [broken, setBroken] = useState('');
  const shows = src && broken !== src;
  return (
    <span className={`af-pick-pic af-pick-pic--${size}${shows ? '' : ' is-empty'}`}>
      {shows ? (
        <img src={src} alt={alt} loading="lazy" onError={() => setBroken(src)} />
      ) : (
        <span className="af-pick-nopic">No picture</span>
      )}
    </span>
  );
}

function Address({ row }) {
  const [start, last] = splitIp(ipOf(row));
  const port = portOf(row);
  return (
    <span className="af-pick-ip">
      {start}
      <b>{last}</b>
      {port && `:${port}`}
    </span>
  );
}

function Title({ row }) {
  if (row.server?.name || !ipOf(row)) return titleOf(row);
  return <Address row={row} />;
}

function Tags({ row, labelCounts, total }) {
  const tags = topTags(row, labelCounts, total);
  if (tags.length === 0) return null;
  return (
    <span className="af-pick-tags">
      {tags.map((t) => (
        <span key={`${t.id}-${t.label}`} className={`af-pick-tag${t.strong ? ' is-strong' : ''}`} title={t.text}>
          {t.label}
        </span>
      ))}
    </span>
  );
}

function Progress({ state }) {
  return (
    <span className="af-pick-progress">
      <SegmentedBar size="sm" percent={state.isLeftOut ? 0 : state.pct} />
      {!state.isLeftOut && <span className="af-nested-row-pct">{`${state.pct}%`}</span>}
      <span className={state.nowClass}>{state.nowText}</span>
    </span>
  );
}

function openable(address) {
  return /^https?:\/\//i.test(address || '') ? address : '';
}

function ServerPanel({ row, state, busy, disabled, onOpen, onLeaveOut, panelRef }) {
  const s = row.server;
  const clues = cluesOf(row);
  const other = Number(s?.other_points) || 0;
  const goesTo = s?.test_url || row.name;
  const link = openable(goesTo);
  return (
    <section className="af-pick-panel" aria-label="Selected server" ref={panelRef} tabIndex={-1}>
      <Picture src={pictureSrc(s)} size="lg" alt={`The page on ${titleOf(row)}`} />
      <div>
        <h2 className="af-pick-panel-title">
          {(row.tag === 'new' || row.tag === 'back' || row.gone) && (
            <>
              <span className={`af-fresh-tag af-fresh-tag--${row.gone ? 'gone' : row.tag}`}>
                {row.gone ? 'Gone' : row.tag === 'new' ? 'New' : 'Back'}
              </span>{' '}
            </>
          )}
          <Title row={row} />
        </h2>
        <p className="af-pick-panel-sub">
          <Address row={row} />
          {ipOf(row) ? ', ' : ''}
          {s?.status ? `${ipOf(row) ? 'answers' : 'Answers'} ${s.status}` : `${ipOf(row) ? 'no' : 'No'} answer recorded`}
          {s?.by_name?.status ? `, ${s.by_name.status} when asked for ${s.by_name.name}` : ''}
        </p>
        {(s?.by_name?.title || s?.title) && <p className="af-pick-panel-page">{s.by_name?.title || s.title}</p>}
        {row.gone && (
          <p className="af-nested-note">
            Your URL workflow, notes and results are kept. It no longer counts toward your percentage.
          </p>
        )}
      </div>

      <div className="af-pick-panel-actions">
        {row.gone ? (
          row.target_id ? (
            <Button
              tier="secondary"
              size="lg"
              busy={busy}
              busyLabel="Opening…"
              onClick={() => onOpen(row)}
            >
              Open workflow
            </Button>
          ) : null
        ) : state.isLeftOut ? (
          <Button tier="primary" size="lg" disabled={disabled} onClick={() => onLeaveOut(row, false)}>
            Bring back
          </Button>
        ) : (
          <Button
            tier="primary"
            size="lg"
            busy={busy}
            busyLabel="Opening…"
            onClick={() => onOpen(row)}
          >
            {row.target_id ? state.actionLabel : 'Test this server'}
          </Button>
        )}
        <div className="af-pick-panel-links">
          {link && !row.gone && (
            <a className="af-pick-link" href={link} target="_blank" rel="noopener noreferrer">
              Open it in the browser
            </a>
          )}
          {!state.isLeftOut && !row.gone && (
            <Button tier="link" size="lg" disabled={disabled} onClick={() => onLeaveOut(row, true)}>
              Leave out
            </Button>
          )}
        </div>
        {row.target_id && <Progress state={state} />}
      </div>

      {s ? (
        <>
          <div className="af-pick-why">
            <div className="af-pick-why-head">
              <h3>Why look here</h3>
              <span>{countOf(Number(s.points) || 0, 'points')}</span>
            </div>
            <ul>
              {clues.map((c) => (
                <li key={`${c.id}-${c.label}`}>
                  <span>
                    <b>{c.label}</b>
                    <span>{c.text}</span>
                  </span>
                  <span className="af-pick-pts">{`+${formatCount(c.points)}`}</span>
                </li>
              ))}
              {other !== 0 && (
                <li>
                  <span>
                    <b>{other > 0 ? 'Smaller signs' : 'Sign-in service in front'}</b>
                    <span>
                      {other > 0
                        ? 'Cookies, headers, pages and technology that add up.'
                        : 'There is little to test before you sign in.'}
                    </span>
                  </span>
                  <span className="af-pick-pts">{other > 0 ? `+${formatCount(other)}` : formatCount(other)}</span>
                </li>
              )}
            </ul>
            {clues.length === 0 && other === 0 && <p>Nothing stands out here.</p>}
          </div>

          <div className="af-pick-names">
            <h3>Name and IP stay together</h3>
            <ul>
              {addressesOf(row).map((a, i) => (
                <li key={`${a.value}-${i}`}>
                  <span className="af-pick-mono">{a.value}</span>
                  <span>{a.note}</span>
                </li>
              ))}
              {s.sign_in_host && (
                <li>
                  <span className="af-pick-mono">{s.sign_in_host}</span>
                  <span>Another host. It sends you there to sign in.</span>
                </li>
              )}
            </ul>
            <p className="af-pick-goes">
              <span>Tests go to </span>
              {goesTo}
              {s.ask_for ? `, asking for ${s.ask_for}` : ''}
            </p>
          </div>
        </>
      ) : (
        <p className="af-nested-note">Nothing is known about this server yet. Run Capture metadata to look at it.</p>
      )}
    </section>
  );
}

// Sort and the small list or pictures switch.
export function ServerPickerTools({ sort, onSort, view, onView }) {
  const icon = (name, label) => (
    <span title={label}>
      <i className={`bi ${name}`} aria-hidden="true" />
      <span className="visually-hidden">{label}</span>
    </span>
  );
  return (
    <div className="af-pick-tools">
      <label className="af-pick-sort">
        <span>Sort</span>
        <select className="af-input" value={sort} onChange={(e) => onSort(e.target.value)}>
          {SORTS.map((s) => (
            <option key={s.value} value={s.value}>{s.label}</option>
          ))}
        </select>
      </label>
      <SegmentedControl
        className="af-pick-switch"
        ariaLabel="View"
        value={view}
        onChange={onView}
        options={[
          { value: 'list', label: icon('bi-list-ul', 'List view') },
          { value: 'pictures', label: icon('bi-grid', 'Picture view') },
        ]}
      />
    </div>
  );
}

/**
 * The servers a scan found, as a list with a panel that explains the selected one, or as pictures.
 * rows are the ones to show, in order. allRows are all of them, to tell which tags are rare.
 */
export default function ServerPicker({
  rows,
  allRows,
  view,
  onView,
  keyOf,
  stateOf,
  checkedKeys,
  onToggleCheck,
  busyKey,
  disabled,
  onOpen,
  onLeaveOut,
}) {
  const boxRef = useRef(null);
  const panelRef = useRef(null);
  const focusPanel = useRef(false);
  const narrow = useNarrow(boxRef);
  const [pickedKey, setPickedKey] = useState(null);
  const labelCounts = useMemo(() => countLabels(allRows), [allRows]);

  // Beside the list there is always one selected. Under a row it only opens when asked for.
  const current = rows.find((r) => keyOf(r) === pickedKey) || (narrow ? null : rows[0]) || null;

  useEffect(() => {
    if (!focusPanel.current || !panelRef.current) return;
    focusPanel.current = false;
    panelRef.current.focus();
  }, [view, pickedKey]);

  const check = (row) => (
    <input
      type="checkbox"
      className="af-pick-check"
      aria-label={`Select ${row.name}`}
      checked={checkedKeys.has(keyOf(row))}
      onChange={() => onToggleCheck(keyOf(row))}
    />
  );

  const action = (row, state) => (row.gone ? (
    row.target_id ? (
      <Button
        size="lg"
        busy={busyKey === keyOf(row)}
        busyLabel="Opening…"
        aria-label={`Open ${row.name}`}
        onClick={() => onOpen(row)}
      >
        Open
      </Button>
    ) : null
  ) : state.isLeftOut ? (
    <Button size="lg" disabled={disabled} aria-label={`Bring back ${row.name}`} onClick={() => onLeaveOut(row, false)}>
      Bring back
    </Button>
  ) : (
    <Button
      size="lg"
      busy={busyKey === keyOf(row)}
      busyLabel="Opening…"
      aria-label={`${row.target_id ? state.actionLabel : 'Test'} ${row.name}`}
      onClick={() => onOpen(row)}
    >
      {row.target_id ? state.actionLabel : 'Test'}
    </Button>
  ));

  const panel = (row) => (
    <ServerPanel
      row={row}
      state={stateOf(row)}
      busy={busyKey === keyOf(row)}
      disabled={disabled}
      onOpen={onOpen}
      onLeaveOut={onLeaveOut}
      panelRef={panelRef}
    />
  );

  if (view === 'pictures') {
    return (
      <div className="af-pick-cards" role="list" aria-label="Servers">
        {rows.map((row) => {
          const state = stateOf(row);
          return (
            <div key={keyOf(row)} role="listitem" className={`af-pick-card${state.isLeftOut ? ' is-left-out' : ''}`}>
              <Picture src={pictureSrc(row.server)} size="md" />
              <div className="af-pick-card-body">
                <div className="af-pick-card-head">
                  <div>
                    <h2>
                      {(row.tag === 'new' || row.tag === 'back' || row.gone) && (
                        <>
                          <span className={`af-fresh-tag af-fresh-tag--${row.gone ? 'gone' : row.tag}`}>
                            {row.gone ? 'Gone' : row.tag === 'new' ? 'New' : 'Back'}
                          </span>{' '}
                        </>
                      )}
                      <Title row={row} />
                    </h2>
                    <span className="af-pick-panel-sub">
                      {row.server?.name && <Address row={row} />}
                      {row.server?.status ? `${row.server.name ? ', answers' : 'Answers'} ${row.server.status}` : ''}
                    </span>
                  </div>
                  {check(row)}
                </div>
                <Tags row={row} labelCounts={labelCounts} total={allRows.length} />
                {row.target_id && <Progress state={state} />}
                <div className="af-pick-card-foot">
                  <Button
                    tier="link"
                    size="lg"
                    aria-label={`Details of ${row.name}`}
                    onClick={() => {
                      focusPanel.current = true;
                      setPickedKey(keyOf(row));
                      onView('list', { remember: false });
                    }}
                  >
                    Details
                  </Button>
                  {action(row, state)}
                </div>
              </div>
            </div>
          );
        })}
      </div>
    );
  }

  return (
    <div ref={boxRef} className={`af-pick${narrow ? ' is-narrow' : ''}`}>
      <div className="af-pick-list" role="list" aria-label="Servers">
        {rows.map((row) => {
          const key = keyOf(row);
          const state = stateOf(row);
          const on = current ? keyOf(current) === key : false;
          const clues = cluesOf(row).length;
          return (
            <div
              key={key}
              role="listitem"
              className={`af-pick-row${on ? ' is-on' : ''}${state.isLeftOut ? ' is-left-out' : ''}`}
            >
              <div className="af-pick-line">
                {check(row)}
                <button
                  type="button"
                  className="af-pick-main"
                  aria-pressed={on}
                  onClick={() => setPickedKey(narrow && on ? null : key)}
                >
                  <Picture src={pictureSrc(row.server)} size="sm" />
                  <span className="af-pick-id">
                    <span className="af-pick-name">
                      {(row.tag === 'new' || row.tag === 'back' || row.gone) && (
                        <span className={`af-fresh-tag af-fresh-tag--${row.gone ? 'gone' : row.tag}`}>
                          {row.gone ? 'Gone' : row.tag === 'new' ? 'New' : 'Back'}
                        </span>
                      )}
                      <b><Title row={row} /></b>
                      {row.server?.name && <Address row={row} />}
                      {row.server?.status > 0 && <span>{`answers ${row.server.status}`}</span>}
                      {row.server?.name && !row.server.own_name && <span>from its certificate</span>}
                    </span>
                    {row.server ? (
                      <Tags row={row} labelCounts={labelCounts} total={allRows.length} />
                    ) : (
                      <span className="af-pick-quiet">Nothing captured yet</span>
                    )}
                    {row.target_id && <Progress state={state} />}
                    {row.linked_to && <span className="af-pick-quiet">{`Linked to ${row.linked_to}`}</span>}
                  </span>
                  <span className="af-pick-score">
                    <b>{row.server ? countOf(Number(row.server.points) || 0, 'points') : '-'}</b>
                    {clues > 0 && <span>{countOf(clues, 'clues')}</span>}
                  </span>
                </button>
                {action(row, state)}
              </div>
              {narrow && on && panel(row)}
            </div>
          );
        })}
      </div>
      {!narrow && current && panel(current)}
    </div>
  );
}
