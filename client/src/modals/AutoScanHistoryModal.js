import React, { useMemo } from 'react';
import { RunHistorySheet } from '../components/ui';
import {
  AUTO_SCAN_SECTIONS,
  AUTO_SCAN_STEP_CONFIG_KEY,
  AUTO_SCAN_STEP_ORDER,
  AUTO_SCAN_STEP_SECTION,
  AUTO_SCAN_STEP_TOOL,
} from '../utils/autoScanConstants';
import { formatCount } from '../utils/formatters';

function getSessionStepGroups(session) {
  const cfg = session?.config || {};
  return AUTO_SCAN_SECTIONS.map((sec) => {
    const stepKeys = AUTO_SCAN_STEP_ORDER.filter(
      (stepKey) => AUTO_SCAN_STEP_SECTION[stepKey] === sec.id
    );
    const steps = stepKeys.map((stepKey) => {
      const toolName = AUTO_SCAN_STEP_TOOL[stepKey] || stepKey;
      const cfgKey = AUTO_SCAN_STEP_CONFIG_KEY[stepKey] || stepKey;
      let enabled = Boolean(cfg[cfgKey] ?? cfg[stepKey]);
      if (stepKey === 'httpx' || stepKey === 'consolidate') {
        enabled = Boolean(cfg.httpx_round1 ?? cfg.consolidate_httpx_round1 ?? cfg[stepKey]);
      } else if (stepKey === 'httpx_round2' || stepKey === 'consolidate_round2') {
        enabled = Boolean(cfg.httpx_round2 ?? cfg.consolidate_httpx_round2 ?? cfg[stepKey]);
      } else if (stepKey === 'httpx_round3' || stepKey === 'consolidate_round3') {
        enabled = Boolean(cfg.httpx_round3 ?? cfg.consolidate_httpx_round3 ?? cfg[stepKey]);
      } else if (stepKey === 'metadata') {
        enabled = Boolean(cfg.metadata || cfg.nuclei_screenshot);
      }
      return { stepKey, toolName, enabled };
    });
    const enabledCount = steps.filter((s) => s.enabled).length;
    return {
      sectionId: sec.id,
      title: sec.title,
      steps,
      enabledCount,
      totalCount: steps.length,
    };
  });
}

function countEnabledSteps(session) {
  return getSessionStepGroups(session).reduce((sum, g) => sum + g.enabledCount, 0);
}

/**
 * Auto scan session history (moved out of App.js inline modal; BUILD-SPEC 3.11, 3.15.2 I4).
 * Uses full tool and section names instead of abbreviations (AM, SL3, AF, etc.).
 */
export default function AutoScanHistoryModal({
  show,
  handleClose,
  sessions = [],
  scopeTarget = '',
}) {
  const runs = useMemo(
    () =>
      (Array.isArray(sessions) ? sessions : []).map((s) => ({
        ...s,
        scan_id: s.session_id || s.id,
        created_at: s.start_time || s.started_at || s.created_at,
        execution_time: s.duration || s.execution_time,
      })),
    [sessions]
  );

  const extraColumns = useMemo(
    () => [
      {
        key: 'subdomains',
        label: 'Consolidated subdomains',
        type: 'count',
        accessor: (r) => Number(r.raw?.final_consolidated_subdomains ?? 0),
      },
      {
        key: 'liveServers',
        label: 'Live web servers',
        type: 'count',
        accessor: (r) => Number(r.raw?.final_live_web_servers ?? 0),
      },
      {
        key: 'stepsEnabled',
        label: 'Steps included',
        type: 'count',
        accessor: (r) => countEnabledSteps(r.raw),
      },
    ],
    []
  );

  const targetPrefix = scopeTarget ? `${scopeTarget} \u00b7 ` : '';

  return (
    <RunHistorySheet
      show={show}
      onHide={handleClose}
      size="xl"
      title="Auto scan history"
      lead={`${targetPrefix}Wildcard overview \u00b7 select a run to see its steps`}
      runs={runs}
      extraColumns={extraColumns}
      tableId="auto-scan-history"
      emptyTitle="No Auto scan sessions yet"
      emptyDescription="Run Auto scan on this Wildcard target to see sessions here."
      expandable={{
        label: () => 'Show included steps by section',
        render: (session) => {
          const groups = getSessionStepGroups(session);
          return (
            <div className="af-autoscan-history-groups">
              {groups.map((grp) => (
                <div key={grp.sectionId} className="af-autoscan-history-group">
                  <div className="af-autoscan-history-group-head">
                    <span>{grp.title}</span>
                    <span className="af-cell-muted">
                      {formatCount(grp.enabledCount)} of {formatCount(grp.totalCount)} included
                    </span>
                  </div>
                  <div className="af-autoscan-history-steps">
                    {grp.steps.map((st) => (
                      <span
                        key={st.stepKey}
                        className={`af-badge${st.enabled ? '' : ' af-cell-muted'}`}
                      >
                        <i
                          className={`bi ${st.enabled ? 'bi-check2' : 'bi-dash'}`}
                          aria-hidden="true"
                        />{' '}
                        {st.toolName}
                      </span>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          );
        },
      }}
    />
  );
}
