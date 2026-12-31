import { useEffect, useState } from 'react';
import { rowsOfRun } from '../../utils/scanMonitors';
import { targetFetch } from '../../utils/scanPolling';
import { countedRun } from '../sections/metricHelpers';

/**
 * The rows of the run whose results count, for a tool that has its rows in a list of their own. `rows` is what the
 * monitor loaded, see rowsOfRun(). It is a step behind: a run is over a moment before its rows are here, and until
 * then the rows of the run before it stay. Null until there are any.
 */
export default function useLastRunRows(latest, runs, rows, urlFor) {
  const areNewest = Boolean(latest) && rows?.runId === latest.scan_id;
  const run = countedRun(latest, runs, () => (areNewest ? rows.length : 0));
  const countNewest = areNewest && run?.scan_id === latest.scan_id;
  const [kept, setKept] = useState(null);

  useEffect(() => {
    if (countNewest) setKept(rows);
  }, [countNewest, rows]);

  // A page that was opened while the newer run is on has never seen them.
  const missing = run && run.scan_id !== latest.scan_id && kept?.runId !== run.scan_id ? run : null;
  useEffect(() => {
    if (!missing) return undefined;
    let dropped = false;
    targetFetch(urlFor(missing.scan_id))
      .then((res) => (res.ok ? res.json() : undefined))
      .then((list) => {
        if (!dropped && list !== undefined) setKept(rowsOfRun(missing, list));
      })
      .catch(() => {});
    return () => {
      dropped = true;
    };
  }, [missing?.scan_id]); // eslint-disable-line react-hooks/exhaustive-deps

  if (!run || countNewest) return rows;
  if (kept && runs.some(({ scan_id: id }) => id === kept.runId)) return kept;
  // What the very first run had found when it ended.
  return !missing && rows?.length ? rows : null;
}
