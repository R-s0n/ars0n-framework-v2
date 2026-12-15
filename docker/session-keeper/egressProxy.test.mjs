import assert from 'node:assert/strict';
import test from 'node:test';
import { isCloudMetadataIP, isBlockedEgressIP, resolveAndValidateHost } from './egressProxy.mjs';

test('blocks cloud IMDS IPs unconditionally even when allowPrivate is true', () => {
  for (const ip of ['169.254.169.254', '169.254.170.2', 'fd00:ec2::254', '::ffff:169.254.169.254']) {
    assert.equal(isCloudMetadataIP(ip), true, `expected ${ip} flagged as IMDS`);
    assert.equal(isBlockedEgressIP(ip, { allowPrivate: true }), true, `expected ${ip} blocked even with allowPrivate`);
  }
});

test('blocks loopback, RFC1918, CGNAT, and IPv6 ULA by default, allows public IPs', () => {
  for (const ip of ['127.0.0.1', '10.0.0.5', '172.16.4.2', '192.168.1.10', '100.64.0.1', '::1', 'fc00::1', 'fe80::1']) {
    assert.equal(isBlockedEgressIP(ip, { allowPrivate: false }), true, `expected ${ip} blocked`);
  }
  assert.equal(isBlockedEgressIP('93.184.216.34', { allowPrivate: false }), false);
  assert.equal(isBlockedEgressIP('2606:2800:220:1:248:1893:25c8:1946', { allowPrivate: false }), false);
  assert.equal(isBlockedEgressIP('10.0.0.5', { allowPrivate: true }), false);
});

test('resolveAndValidateHost pins DNS and rejects rebinding to IMDS or non-allowlisted host', async () => {
  const pinned = await resolveAndValidateHost('app.example.com', {
    allowPrivate: false,
    isHostAllowed: (h) => h === 'app.example.com',
    lookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
  });
  assert.equal(pinned, '93.184.216.34');

  await assert.rejects(
    () => resolveAndValidateHost('rebind.example.com', {
      allowPrivate: false,
      isHostAllowed: () => true,
      lookupFn: async () => [{ address: '169.254.169.254', family: 4 }],
    }),
    /blocked IP/
  );

  await assert.rejects(
    () => resolveAndValidateHost('evil.example.com', {
      allowPrivate: false,
      isHostAllowed: (h) => h === 'app.example.com',
      lookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
    }),
    /allowlist/
  );

  await assert.rejects(
    () => resolveAndValidateHost('metadata.google.internal', {
      allowPrivate: true,
      isHostAllowed: () => true,
    }),
    /metadata/
  );
});
