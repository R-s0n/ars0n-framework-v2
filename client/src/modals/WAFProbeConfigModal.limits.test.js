import { probeLimits } from './WAFProbeConfigModal';

const settings = (more) => ({ global: { request_budget: 900, wall_clock_seconds: 660, trip_budget: 4, ...more } });
const needs = { requests: 667, seconds: 500, trips_required: 7 };

test('the default limits are enough for every endpoint', () => {
  expect(probeLimits(settings(), needs, 2)).toEqual({ notes: [], totalRequests: 1334, totalSeconds: 1000 });
});

test('a limit that is too low says what it leaves out', () => {
  const { notes, totalRequests } = probeLimits(settings({ request_budget: 450, wall_clock_seconds: 300 }), needs, 2);
  expect(notes).toHaveLength(2);
  expect(notes[0]).toMatch(/stops at 450 requests per endpoint.*need about 667/);
  expect(notes[1]).toMatch(/stops after .* per endpoint/);
  expect(totalRequests).toBe(900);
});

test('too few deliberate blocks', () => {
  expect(probeLimits(settings(), needs, 6).notes[0]).toMatch(/first 4 of the 6 endpoints only/);
  expect(probeLimits(settings({ trip_budget: 0 }), needs, 1).notes[0]).toMatch(/^7 of the selected tests .* left out/);
  expect(probeLimits(settings({ trip_budget: 0 }), { ...needs, trips_required: 0 }, 3).notes).toEqual([]);
});
