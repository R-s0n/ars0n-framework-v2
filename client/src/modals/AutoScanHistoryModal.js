import React, { useMemo } from 'react';
import { RunHistorySheet } from '../components/ui';
import { computeAutoScanProgress } from '../utils/autoScanProgress';
import { formatCount } from '../utils/formatters';
import AutoScanSubsteps from '../workspace/overview/AutoScanSubsteps';

const hasRun = (step) => step.state === 'done' || step.state === 'failed' || step.state === 'included';

/**
 * The sections of a run with what each step did. Sessions from before the server recorded steps only
 * have their configuration, so for those a step is "Included" and nothing says that it ran.
 */
function getSessionSections(session) {
  const recorded = Array.isArray(session?.steps_run)
    && (session.steps_run.length > 0 || session.status !== 'completed');
  const { sections } = computeAutoScanProgress({
    config: session?.config || {},
    currentStep: 'completed',
    session: recorded ? session : null,
    finished: recorded,
  });
  return sections.map((sec) => {
    const steps = recorded
      ? sec.steps
      : sec.steps.map((step) => (step.state === 'done' ? { ...step, state: 'included' } : step));
    const ran = steps.filter(hasRun).length;
    return {
      ...sec,
      steps,
      ran,
      summary: `${formatCount(ran)} of ${formatCount(steps.length)} ${recorded ? 'ran' : 'included'}`
        + (sec.failedCount > 0 ? `, ${formatCount(sec.failedCount)} failed` : ''),
    };
  });
}

function countStepsRun(session) {
  return getSessionSections(session).reduce((sum, sec) => sum + sec.ran, 0);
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
        key: 'stepsRun',
        label: 'Steps run',
        type: 'count',
        accessor: (r) => countStepsRun(r.raw),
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
        label: () => 'Show steps by section',
        render: (session) => {
          return (
            <div className="af-autoscan-history-groups">
              {getSessionSections(session).map((sec) => (
                <div key={sec.sectionId} className="af-autoscan-history-group">
                  <div className="af-autoscan-history-group-head">
                    <span>{sec.title}</span>
                    <span className="af-cell-muted">{sec.summary}</span>
                  </div>
                  <AutoScanSubsteps steps={sec.steps} />
                </div>
              ))}
            </div>
          );
        },
      }}
    />
  );
}
