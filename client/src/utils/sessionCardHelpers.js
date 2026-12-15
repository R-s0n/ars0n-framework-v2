export const TTL_UNKNOWN = 'UNKNOWN';

const READS_AS_NO_EXPIRY = new Set(['', '-', '0', '0s', 'null', 'undefined', 'n/a']);

export function summariseSessionTtl(report) {
  const metric = report && report.ttl_metric;
  const unmeasured = (detail) => ({
    value: TTL_UNKNOWN,
    known: false,
    state: (metric && metric.state) || 'not_loaded',
    detail: detail || 'not characterised yet',
    explain: (metric && metric.explain)
      || 'Nothing has measured how long this application\'s credentials live. Open Investigate to characterise them.',
  });

  if (!metric) return unmeasured();

  const value = String(metric.value == null ? '' : metric.value).trim();
  if (!value || READS_AS_NO_EXPIRY.has(value.toLowerCase())) {
    return unmeasured(metric.detail);
  }
  return {
    value,
    known: !!metric.known,
    state: metric.state || (metric.known ? 'measured' : 'unknown'),
    detail: metric.detail || '',
    explain: metric.explain || '',
  };
}
