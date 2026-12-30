import React, { useEffect, useMemo, useState } from 'react';
import { formatCount } from '../../utils/formatters';
import {
  assetKindNoun,
  assetKindsForTargetType,
  duplicateDayKeys,
  formatFreshDate,
  localDayKey,
} from '../../utils/freshDates';

const MAX_BAR_HEIGHT = 148;
const MAX_GONE_HEIGHT = 20;

/**
 * "What changed over time" interactive bar chart for the Overview pane (BUILD.md section 6).
 * Every bar is a button showing total, new/back top cap, and dashed gone drop below the baseline,
 * with the selected scan's names beside it and a link to open AssetListModal.
 */
export default function AssetHistoryChart({
  targetId,
  targetType,
  onOpenAssetList = null,
  refreshKey = 0,
}) {
  const kindChoices = useMemo(() => assetKindsForTargetType(targetType), [targetType]);
  const [kind, setKind] = useState(() => kindChoices[0]?.key || '');
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(false);
  const [selectedIdx, setSelectedIdx] = useState(-1);

  useEffect(() => {
    setKind(kindChoices[0]?.key || '');
  }, [targetId, targetType, kindChoices]);

  useEffect(() => {
    if (!targetId || !kind) {
      setScans([]);
      return undefined;
    }
    let cancelled = false;
    setLoading(true);
    fetch(
      `/api/scopetarget/${encodeURIComponent(targetId)}/asset-scans?kind=${encodeURIComponent(kind)}`
    )
      .then((res) => (res && res.ok ? res.json() : null))
      .then((json) => {
        if (cancelled) return;
        const list = Array.isArray(json?.scans) ? json.scans : [];
        setScans(list);
        setSelectedIdx(list.length > 0 ? list.length - 1 : -1);
      })
      .catch(() => {
        if (!cancelled) setScans([]);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [targetId, kind, refreshKey]);

  const now = useMemo(() => new Date(), [scans]);
  const dupDays = useMemo(() => duplicateDayKeys(scans.map((s) => s.taken_at)), [scans]);

  if (kindChoices.length === 0) return null;
  if (!loading && scans.length === 0) return null;

  const maxTotal = Math.max(1, ...scans.map((s) => s.total || 0));
  const maxGone = Math.max(1, ...scans.map((s) => s.gone || 0));
  const activeIdx = selectedIdx >= 0 && selectedIdx < scans.length ? selectedIdx : scans.length - 1;
  const activeScan = scans[activeIdx] || null;
  const isFirstScan = activeIdx === 0;

  const formatScanLabel = (ts, short = true) =>
    formatFreshDate(ts, {
      now,
      short,
      capitalize: true,
      includeTime: dupDays.has(localDayKey(ts)),
    });

  return (
    <section className="af-history-card" aria-label="What changed over time">
      <div className="af-history-head">
        <div>
          <h2 className="af-fresh-gone-title" style={{ margin: 0 }}>
            What changed over time
          </h2>
          <p className="af-fresh-gone-sub" style={{ margin: '4px 0 0' }}>
            {scans.length === 1
              ? `First scan on ${formatFreshDate(scans[0].taken_at, { now })}. From the next one on, you'll see here what changed.`
              : `Each bar is a scan of ${assetKindNoun(kind)}. Pick one to see what arrived or left.`}
          </p>
        </div>

        {kindChoices.length > 1 && (
          <div className="af-asset-kind-switch" role="group" aria-label="History asset list">
            {kindChoices.map((c) => (
              <button
                key={c.key}
                type="button"
                className={`af-asset-kind-btn${kind === c.key ? ' is-active' : ''}`}
                aria-pressed={kind === c.key}
                onClick={() => setKind(c.key)}
              >
                {c.label}
              </button>
            ))}
          </div>
        )}
      </div>

      {scans.length > 1 && (
        <>
          <div className="af-history-legend" aria-hidden="true">
            <span>
              <span className="af-history-swatch af-history-swatch--new" />
              New or back
            </span>
            <span>
              <span className="af-history-swatch af-history-swatch--same" />
              Still there
            </span>
            <span>
              <span className="af-history-swatch af-history-swatch--gone" />
              Gone
            </span>
          </div>

          <div className="af-history-body">
            <div className="af-history-bars" role="group" aria-label="Scans over time">
              {scans.map((scan, idx) => {
                const isSelected = idx === activeIdx;
                const added = (scan.new || 0) + (scan.back || 0);
                const totalH = Math.max(8, Math.round(((scan.total || 0) / maxTotal) * MAX_BAR_HEIGHT));
                const newH =
                  idx > 0 && added > 0
                    ? Math.max(4, Math.round((added / Math.max(1, scan.total || 1)) * totalH))
                    : 0;
                const oldH = Math.max(0, totalH - newH);
                const goneH =
                  idx > 0 && (scan.gone || 0) > 0
                    ? Math.max(4, Math.round((scan.gone / maxGone) * MAX_GONE_HEIGHT))
                    : 0;
                const dateShort = formatScanLabel(scan.taken_at, true);
                const diffText =
                  idx === 0
                    ? 'First'
                    : added === 0 && (scan.gone || 0) === 0
                      ? 'No change'
                      : `+${added} / -${scan.gone || 0}`;

                return (
                  <button
                    key={`${scan.taken_at}-${idx}`}
                    type="button"
                    className={`af-history-bar-btn${isSelected ? ' is-selected' : ''}`}
                    aria-pressed={isSelected}
                    aria-label={`${dateShort}, ${formatCount(scan.total || 0)} ${assetKindNoun(kind, scan.total || 0)}${idx > 0 ? `, ${added} new or back, ${scan.gone || 0} gone` : ', first scan'}`}
                    onClick={() => setSelectedIdx(idx)}
                  >
                    <div className="af-history-bar-stack">
                      <span className="af-history-bar-total">{formatCount(scan.total || 0)}</span>
                      {newH > 0 && (
                        <span className="af-history-seg-new" style={{ height: `${newH}px` }} />
                      )}
                      {oldH > 0 && (
                        <span
                          className="af-history-seg-old"
                          style={{
                            height: `${oldH}px`,
                            borderRadius: newH === 0 ? '4px 4px 0 0' : '0',
                          }}
                        />
                      )}
                    </div>
                    <span className="af-history-baseline" aria-hidden="true" />
                    <div className="af-history-gone-slot">
                      {goneH > 0 && (
                        <span className="af-history-seg-gone" style={{ height: `${goneH}px` }} />
                      )}
                    </div>
                    <span className="af-history-bar-date">{dateShort}</span>
                    <span className="af-history-bar-diff">{diffText}</span>
                  </button>
                );
              })}
            </div>

            {activeScan && (
              <div className="af-history-detail" aria-live="polite">
                <h3 className="af-history-detail-title">
                  {formatScanLabel(activeScan.taken_at, false)}
                </h3>
                <p className="af-history-detail-sub">
                  {isFirstScan
                    ? `${formatCount(activeScan.total || 0)} ${assetKindNoun(kind, activeScan.total || 0)} in the first scan.`
                    : `${formatCount(activeScan.total || 0)} ${assetKindNoun(kind, activeScan.total || 0)} total`}
                </p>

                {!isFirstScan && (activeScan.new || 0) > 0 && (
                  <div className="af-history-detail-group">
                    <span className="af-fresh-tag af-fresh-tag--new">New</span>
                    <ul className="af-history-detail-names">
                      {(activeScan.new_items || []).map((name) => (
                        <li key={name}>{name}</li>
                      ))}
                      {(activeScan.new || 0) > (activeScan.new_items?.length || 0) && (
                        <li className="af-history-detail-more">
                          {`and ${formatCount(activeScan.new - (activeScan.new_items?.length || 0))} more`}
                        </li>
                      )}
                    </ul>
                  </div>
                )}

                {!isFirstScan && (activeScan.back || 0) > 0 && (
                  <div className="af-history-detail-group">
                    <span className="af-fresh-tag af-fresh-tag--back">Back</span>
                    <ul className="af-history-detail-names">
                      {(activeScan.back_items || []).map((name) => (
                        <li key={name}>{name}</li>
                      ))}
                      {(activeScan.back || 0) > (activeScan.back_items?.length || 0) && (
                        <li className="af-history-detail-more">
                          {`and ${formatCount(activeScan.back - (activeScan.back_items?.length || 0))} more`}
                        </li>
                      )}
                    </ul>
                  </div>
                )}

                {!isFirstScan && (activeScan.gone || 0) > 0 && (
                  <div className="af-history-detail-group">
                    <span className="af-fresh-tag af-fresh-tag--gone">Gone</span>
                    <ul className="af-history-detail-names">
                      {(activeScan.gone_items || []).map((name) => (
                        <li key={name}>{name}</li>
                      ))}
                      {(activeScan.gone || 0) > (activeScan.gone_items?.length || 0) && (
                        <li className="af-history-detail-more">
                          {`and ${formatCount(activeScan.gone - (activeScan.gone_items?.length || 0))} more`}
                        </li>
                      )}
                    </ul>
                  </div>
                )}

                {!isFirstScan &&
                  (activeScan.new || 0) === 0 &&
                  (activeScan.back || 0) === 0 &&
                  (activeScan.gone || 0) === 0 && (
                    <p className="af-fresh-gone-sub">Nothing arrived or left in this scan.</p>
                  )}

                {typeof onOpenAssetList === 'function' && (
                  <button
                    type="button"
                    className="af-fresh-inline-link"
                    onClick={() => onOpenAssetList({ kind, view: 'now' })}
                  >
                    Open the full list
                  </button>
                )}
              </div>
            )}
          </div>
        </>
      )}

      {scans.length === 1 && typeof onOpenAssetList === 'function' && (
        <div>
          <button
            type="button"
            className="af-fresh-inline-link"
            onClick={() => onOpenAssetList({ kind, view: 'now' })}
          >
            Open the full list
          </button>
        </div>
      )}
    </section>
  );
}
