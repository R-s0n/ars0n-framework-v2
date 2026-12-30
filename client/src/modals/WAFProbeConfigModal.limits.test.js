import { probeLimits } from './WAFProbeConfigModal';

const settings = (more) => ({ global: { request_budget: 900, wall_clock_seconds: 660, trip_budget: 40, ...more } });
const needs = { requests: 667, seconds: 500, trips_max: 28 };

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
  expect(probeLimits(settings({ trip_budget: 4 }), needs, 6).notes).toEqual([expect.stringMatching(/up to 28 times per endpoint\. They stop after 4/)]);
  expect(probeLimits(settings({ trip_budget: 0 }), needs, 1).notes).toEqual([expect.stringMatching(/firewall tests are left out/)]);
  expect(probeLimits(settings({ trip_budget: 0 }), { ...needs, trips_max: 0 }, 3).notes).toEqual([]);
});
