const num = (v) => (Number.isFinite(Number(v)) ? Number(v) : 0);

export const normalizeTriageStatus = (data) => {
  const d = data || {};
  const run = d.run || null;
  const cov = d.coverage || null;
  return {
    hasRun: !!run,
    runId: run ? String(run.run_id || '') : '',
    markerRunId: run ? String(run.marker_run_id || '') : '',
    status: run ? String(run.status || '') : '',
    phase: run ? String(run.phase || '') : '',
    planned: run ? num(run.planned_pairs) : 0,
    completed: run ? num(run.completed_pairs) : 0,
    probesSent: run ? num(run.probes_sent) : 0,
    cancelling: !!(run && run.cancel_requested),
    running: !!run && String(run.status) === 'running',
    error: run && run.error ? String(run.error) : null,
    createdAt: run ? String(run.created_at || '') : '',
    coverage: cov,
    rendersAsClean: !!d.renders_as_clean && !!cov,
    sessionRenewal: d.session_renewal || null,
    rate: d.rate && num(d.rate.requests_per_second) > 0
      ? { perSecond: num(d.rate.requests_per_second), from: String(d.rate.from || '') }
      : null,
    note: d.note ? String(d.note) : '',
  };
};

export const triageCardLine = (status) => {
  if (!status) return null;
  if (!status.hasRun) {
    return {
      unknown: true,
      running: false,
      text: 'Investigate has not run its classifier pass on this target yet: a gap in coverage, '
        + 'not a clean result.',
    };
  }
  if (status.running) {
    return {
      unknown: true,
      running: true,
      text: `Investigate, classifier pass ${status.cancelling ? 'cancelling' : (status.phase || 'running')}: `
        + `${status.completed} of ${status.planned} questions reached, ${status.probesSent} probes sent.`,
    };
  }
  const c = status.coverage;
  if (!c) {
    return {
      unknown: true,
      running: false,
      text: `Investigate, classifier pass ${status.status || 'finished'}: the coverage could not `
        + 'be read, so how much of it was asked is unknown.',
    };
  }
  const notKnown = num(c.Unknown);
  const head = `Investigate, classifier pass ${status.status || 'finished'}: `
    + `${num(c.Positive)} worth scanning, `
    + `${num(c.Clean)} ruled out, ${notKnown} with no answer, over ${num(c.EligiblePairs)} questions.`;
  return {
    unknown: notKnown > 0 || !status.rendersAsClean,
    running: false,
    text: notKnown > 0 ? `${head} Not knowing is not clean.` : head,
  };
};
