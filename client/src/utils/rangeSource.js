const NAMES = { amass_intel: 'Amass Intel', metabigor: 'Metabigor', ripestat: 'RIPEstat' };

// The tools store the ranges RIPEstat listed for their networks with this scan type.
export const isAnnouncedRange = (range) => range?.scan_type === 'ripestat';

export const rangeSourceNames = (source) =>
  String(source || '').split(',').map((s) => NAMES[s.trim()] || s.trim()).filter(Boolean).join(', ');

// How many different addresses the ranges cover. A range inside another one adds nothing.
export const countAddresses = (spans) => {
  let total = 0;
  let end = -1;
  [...spans].sort((a, b) => a.first - b.first).forEach(({ first, count }) => {
    const last = first + count - 1;
    if (last > end) {
      total += last - Math.max(first - 1, end);
      end = last;
    }
  });
  return total;
};
