// Loopback-only HTTP + HTTPS CONNECT IP-pinning egress proxy for session-keeper Chromium.
//
// Chromium runs with --proxy-server=http://127.0.0.1:<port> and
// --host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1", forcing every outbound connection
// through this proxy. Before opening any upstream socket, the proxy:
//   1. Checks hostname against the live allowlist predicate (isHostAllowed).
//   2. Resolves DNS once and validates EVERY returned IP address against cloud IMDS, loopback,
//      RFC1918 private, link-local, CGNAT, and IPv6 ULA/link-local ranges.
//   3. Connects directly to the validated IP (pinning DNS so rebinding cannot pivot to IMDS).

import http from 'http';
import net from 'net';
import dns from 'dns/promises';

const IMDS_HOSTS = new Set([
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'instance-data',
]);

function ipv4ToInt(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
}

function inCidr4(ipInt, baseStr, prefixLen) {
  const base = ipv4ToInt(baseStr);
  if (base === null) return false;
  const mask = prefixLen === 0 ? 0 : ((0xffffffff << (32 - prefixLen)) >>> 0);
  return (ipInt & mask) === (base & mask);
}

export function isCloudMetadataIP(rawIP) {
  const ip = String(rawIP || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!ip) return true;
  if (ip === '169.254.169.254' || ip === '169.254.170.2' || ip === 'fd00:ec2::254') return true;
  if (ip.startsWith('::ffff:')) return isCloudMetadataIP(ip.slice(7));
  return false;
}

export function isBlockedEgressIP(rawIP, { allowPrivate = false } = {}) {
  const ip = String(rawIP || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!ip) return true;

  // IPv4-mapped IPv6 (e.g. ::ffff:169.254.169.254)
  if (ip.startsWith('::ffff:')) {
    return isBlockedEgressIP(ip.slice(7), { allowPrivate });
  }

  if (isCloudMetadataIP(ip)) return true;

  if (net.isIPv4(ip)) {
    const n = ipv4ToInt(ip);
    if (n === null) return true;
    // Always block unspecified, link-local (includes IMDS 169.254.0.0/16), multicast, reserved.
    if (inCidr4(n, '0.0.0.0', 8)) return true;
    if (inCidr4(n, '169.254.0.0', 16)) return true;
    if (inCidr4(n, '224.0.0.0', 4)) return true;
    if (inCidr4(n, '240.0.0.0', 4)) return true;
    if (allowPrivate) return false;
    // Block loopback, RFC1918 private, and CGNAT.
    if (inCidr4(n, '127.0.0.0', 8)) return true;
    if (inCidr4(n, '10.0.0.0', 8)) return true;
    if (inCidr4(n, '100.64.0.0', 10)) return true;
    if (inCidr4(n, '172.16.0.0', 12)) return true;
    if (inCidr4(n, '192.168.0.0', 16)) return true;
    return false;
  }

  if (net.isIPv6(ip)) {
    if (ip === '::' || ip === '0:0:0:0:0:0:0:0') return true;
    if (ip.startsWith('fe8') || ip.startsWith('fe9') || ip.startsWith('fea') || ip.startsWith('feb')) return true; // fe80::/10
    if (ip.startsWith('ff')) return true; // multicast
    if (allowPrivate) return false;
    if (ip === '::1' || ip === '0:0:0:0:0:0:0:1') return true;
    if (ip.startsWith('fc') || ip.startsWith('fd')) return true; // fc00::/7 ULA
    return false;
  }

  return true;
}

export async function resolveAndValidateHost(hostname, { allowPrivate = false, isHostAllowed = null, lookupFn = null } = {}) {
  const clean = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!clean) throw new Error('empty hostname');
  if (IMDS_HOSTS.has(clean)) throw new Error(`blocked cloud metadata host ${clean}`);
  if (typeof isHostAllowed === 'function' && !isHostAllowed(clean)) {
    throw new Error(`host ${clean} is not on active keeper allowlist`);
  }

  if (net.isIP(clean)) {
    if (isBlockedEgressIP(clean, { allowPrivate })) {
      throw new Error(`blocked destination IP ${clean}`);
    }
    return clean;
  }

  const doLookup = lookupFn || ((h) => dns.lookup(h, { all: true }));
  const records = await doLookup(clean);
  if (!Array.isArray(records) || records.length === 0) {
    throw new Error(`no DNS records for ${clean}`);
  }
  for (const rec of records) {
    if (isBlockedEgressIP(rec.address, { allowPrivate })) {
      throw new Error(`host ${clean} resolved to blocked IP ${rec.address}`);
    }
  }
  return records[0].address;
}

export async function startEgressProxy({ isHostAllowed, allowPrivate = false, log = () => {} } = {}) {
  const server = http.createServer(async (req, res) => {
    try {
      const targetUrl = new URL(req.url);
      const port = Number(targetUrl.port) || (targetUrl.protocol === 'https:' ? 443 : 80);
      const pinnedIP = await resolveAndValidateHost(targetUrl.hostname, { allowPrivate, isHostAllowed });

      const headers = { ...req.headers };
      delete headers['proxy-connection'];
      const upstream = http.request(
        {
          host: pinnedIP,
          port,
          method: req.method,
          path: targetUrl.pathname + targetUrl.search,
          headers: { ...headers, host: targetUrl.host },
          timeout: 30_000,
        },
        (upRes) => {
          res.writeHead(upRes.statusCode || 502, upRes.headers);
          upRes.pipe(res);
        }
      );
      upstream.on('error', () => {
        if (!res.headersSent) res.writeHead(502);
        res.end('Upstream error');
      });
      req.pipe(upstream);
    } catch (err) {
      log('proxy HTTP blocked', req.url, err.message);
      if (!res.headersSent) res.writeHead(403, { 'Content-Type': 'text/plain' });
      res.end('Blocked by session-keeper egress policy');
    }
  });

  server.on('connect', async (req, clientSocket, head) => {
    const rawTarget = String(req.url || '');
    const lastColon = rawTarget.lastIndexOf(':');
    const host = lastColon > 0 ? rawTarget.slice(0, lastColon) : rawTarget;
    const port = lastColon > 0 ? Number(rawTarget.slice(lastColon + 1)) : 443;
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      clientSocket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
      clientSocket.destroy();
      return;
    }

    try {
      const pinnedIP = await resolveAndValidateHost(host, { allowPrivate, isHostAllowed });
      const upstream = net.connect({ host: pinnedIP, port }, () => {
        clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (head && head.length) upstream.write(head);
        upstream.pipe(clientSocket);
        clientSocket.pipe(upstream);
      });
      upstream.setTimeout(60_000);
      upstream.on('timeout', () => { upstream.destroy(); clientSocket.destroy(); });
      upstream.on('error', () => {
        try { clientSocket.write('HTTP/1.1 502 Bad Gateway\r\n\r\n'); } catch { /* ignore */ }
        clientSocket.destroy();
      });
      clientSocket.on('error', () => upstream.destroy());
    } catch (err) {
      log('proxy CONNECT blocked', rawTarget, err.message);
      try { clientSocket.write('HTTP/1.1 403 Forbidden\r\n\r\n'); } catch { /* ignore */ }
      clientSocket.destroy();
    }
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.off('error', reject);
      resolve();
    });
  });

  const addr = server.address();
  return {
    port: addr.port,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}
