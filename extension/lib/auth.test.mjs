import assert from 'node:assert/strict';
import test from 'node:test';
import {
  isLoopbackHost,
  validateFrameworkUrl,
  isTrustedExtensionSender,
  requiresTrustedSender,
  buildBearerHeaders,
  isFrameworkPageSender,
  uploadRefusal,
} from './auth.js';

test('loopback hosts allow http and https', () => {
  assert.equal(isLoopbackHost('localhost'), true);
  assert.equal(isLoopbackHost('127.0.0.1'), true);
  assert.equal(isLoopbackHost('::1'), true);
  assert.equal(isLoopbackHost('ars0n.example.com'), false);

  const local = validateFrameworkUrl('localhost:80', false);
  assert.equal(local.ok, true);
  assert.equal(local.url, 'http://localhost');

  const localIP = validateFrameworkUrl('http://127.0.0.1:8080/', false);
  assert.equal(localIP.ok, true);
  assert.equal(localIP.url, 'http://127.0.0.1:8080');
});

test('remote hosts default to https and reject plain http unless explicitly overridden', () => {
  const bare = validateFrameworkUrl('ars0n.example.com', false);
  assert.equal(bare.ok, true);
  assert.equal(bare.url, 'https://ars0n.example.com');

  const blocked = validateFrameworkUrl('http://ars0n.example.com', false);
  assert.equal(blocked.ok, false);
  assert.match(blocked.error, /https:\/\//i);

  const allowedLan = validateFrameworkUrl('http://10.0.0.5:8080', true);
  assert.equal(allowedLan.ok, true);
  assert.equal(allowedLan.url, 'http://10.0.0.5:8080');
  assert.equal(allowedLan.insecureRemote, true);
});

test('privileged control actions reject content script senders carrying sender.tab', () => {
  assert.equal(requiresTrustedSender('startCapture'), true);
  assert.equal(requiresTrustedSender('updateFrameworkUrl'), true);
  assert.equal(requiresTrustedSender('pairExtension'), true);
  assert.equal(requiresTrustedSender('pairFromPage'), true);
  assert.equal(requiresTrustedSender('getTargetScope'), true);
  assert.equal(requiresTrustedSender('decideHost'), true);
  assert.equal(requiresTrustedSender('hookCapture'), false);
  assert.equal(requiresTrustedSender('getHookConfig'), false);

  assert.equal(isTrustedExtensionSender({ id: 'ext123' }, 'ext123'), true);
  assert.equal(isTrustedExtensionSender({ id: 'ext123', tab: { id: 42 } }, 'ext123'), false);
  assert.equal(isTrustedExtensionSender({ id: 'evil999' }, 'ext123'), false);
  assert.equal(isTrustedExtensionSender(null, 'ext123'), false);
});

test('only the top page of the paired framework may ask to join a recording', () => {
  const sender = { id: 'ext123', tab: { id: 1 }, frameId: 0, url: 'https://ars0n.example.com/workspace' };
  const paired = 'https://ars0n.example.com';
  assert.equal(isFrameworkPageSender(sender, 'ext123', paired), true);
  assert.equal(isFrameworkPageSender({ ...sender, url: 'https://ars0n.example.com.evil.test/' }, 'ext123', paired), false);
  assert.equal(isFrameworkPageSender({ ...sender, url: 'http://ars0n.example.com/' }, 'ext123', paired), false);
  assert.equal(isFrameworkPageSender({ ...sender, frameId: 3 }, 'ext123', paired), false);
  assert.equal(isFrameworkPageSender({ ...sender, id: 'evil999' }, 'ext123', paired), false);
  assert.equal(isFrameworkPageSender({ ...sender, url: 'about:blank' }, 'ext123', ''), false);
});

test('an upload refused for its sender or its rate keeps the batch', () => {
  assert.equal(uploadRefusal(401).pairAgain, true);
  assert.equal(uploadRefusal(403).pairAgain, true);
  assert.equal(uploadRefusal(429).pairAgain, false);
  assert.equal(uploadRefusal(400), null);
  assert.equal(uploadRefusal(500), null);
});

test('buildBearerHeaders attaches Authorization Bearer token cleanly', () => {
  const h = buildBearerHeaders('ars0n_ext_abc123', { 'Content-Type': 'application/json' });
  assert.equal(h['Content-Type'], 'application/json');
  assert.equal(h.Authorization, 'Bearer ars0n_ext_abc123');

  const empty = buildBearerHeaders('', { 'Content-Type': 'application/json' });
  assert.equal(empty.Authorization, undefined);
});
