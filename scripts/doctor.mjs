#!/usr/bin/env node
/**
 * Ars0n Framework v2 - Pre-Flight Environment Doctor
 *
 * Checks host prerequisites (Docker Engine, Compose v2, RAM, disk space, port availability,
 * PostgreSQL 18 pin, and container status) before building or starting the stack.
 *
 * Usage: node scripts/doctor.mjs
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

let warnings = 0;
let failures = 0;

function ok(label, detail) {
  console.log(`[PASS] ${label}: ${detail}`);
}

function warn(label, detail) {
  warnings++;
  console.log(`[WARN] ${label}: ${detail}`);
}

function fail(label, detail) {
  failures++;
  console.log(`[FAIL] ${label}: ${detail}`);
}

function run(bin, args) {
  try {
    return execFileSync(bin, args, {
      cwd: rootDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 10000,
    }).trim();
  } catch (err) {
    return null;
  }
}

function checkPortInUse(port, host = '127.0.0.1') {
  return new Promise((resolve) => {
    const socket = net.createConnection({ port, host });
    socket.setTimeout(1000);
    socket.once('connect', () => {
      socket.destroy();
      resolve(true);
    });
    socket.once('timeout', () => {
      socket.destroy();
      resolve(false);
    });
    socket.once('error', () => {
      socket.destroy();
      resolve(false);
    });
  });
}

async function main() {
  console.log('=== Ars0n Framework v2 Environment Doctor ===\n');

  // 1. OS & RAM
  const totalRamGB = os.totalmem() / (1024 ** 3);
  if (totalRamGB >= 16) {
    ok('Host Memory', `${totalRamGB.toFixed(1)} GB RAM detected`);
  } else if (totalRamGB >= 8) {
    warn('Host Memory', `${totalRamGB.toFixed(1)} GB RAM (16 GB+ recommended for full stack; consider docker-compose.profiles.yml)`);
  } else {
    fail('Host Memory', `${totalRamGB.toFixed(1)} GB RAM is below the 8 GB minimum`);
  }

  // 2. Disk Space
  try {
    const stats = fs.statfsSync(rootDir);
    const freeGB = (stats.bavail * stats.bsize) / (1024 ** 3);
    if (freeGB >= 25) {
      ok('Free Disk Space', `${freeGB.toFixed(1)} GB available`);
    } else if (freeGB >= 15) {
      warn('Free Disk Space', `${freeGB.toFixed(1)} GB available (25 GB+ recommended for all 58 images)`);
    } else {
      fail('Free Disk Space', `${freeGB.toFixed(1)} GB available (need at least 15 GB free)`);
    }
  } catch {
    warn('Free Disk Space', 'Could not inspect filesystem stats on this Node runtime');
  }

  // 3. Docker CLI & Daemon
  const dockerVer = run('docker', ['--version']);
  if (!dockerVer) {
    fail('Docker CLI', 'docker binary not found on PATH');
  } else {
    ok('Docker CLI', dockerVer);
  }

  const composeVer = run('docker', ['compose', 'version']);
  if (!composeVer) {
    fail('Docker Compose v2', 'docker compose plugin not found');
  } else {
    ok('Docker Compose v2', composeVer);
  }

  const daemonInfo = run('docker', ['info', '--format', '{{.ServerVersion}} ({{.OSType}}/{{.Architecture}})']);
  if (!daemonInfo) {
    fail('Docker Daemon', 'Docker Engine is not reachable (is Docker Desktop / dockerd running?)');
  } else {
    ok('Docker Daemon', `Connected to Engine ${daemonInfo}`);
  }

  // 4. PostgreSQL 18 pin check
  const composePath = path.join(rootDir, 'docker-compose.yml');
  if (fs.existsSync(composePath)) {
    const txt = fs.readFileSync(composePath, 'utf8');
    if (/image:\s*postgres:18\./.test(txt)) {
      ok('PostgreSQL Pin', 'docker-compose.yml pinned to PostgreSQL 18.x');
    } else {
      fail('PostgreSQL Pin', 'docker-compose.yml is missing postgres:18.x pin');
    }
  } else {
    fail('Compose Manifest', 'docker-compose.yml not found in repo root');
  }

  // 5. Ports 80 & 3001
  const p80 = await checkPortInUse(80);
  const p3001 = await checkPortInUse(3001);
  if (p80) {
    ok('Port 80 (Web UI)', 'Listening on 127.0.0.1:80 (Ars0n nginx or another web server is active)');
  } else {
    ok('Port 80 (Web UI)', 'Free and ready for Ars0n Framework');
  }
  if (p3001) {
    ok('Port 3001 (MCP)', 'Listening on 127.0.0.1:3001');
  } else {
    ok('Port 3001 (MCP)', 'Free and ready for Ars0n MCP server');
  }

  // 6. Running stack summary (if daemon reachable)
  if (daemonInfo) {
    const running = run('docker', ['ps', '--filter', 'name=ars0n-framework-v2-', '--format', '{{.Names}}']);
    const allWithStatus = run('docker', ['ps', '-a', '--filter', 'name=ars0n-framework-v2-', '--format', '{{.Names}}\t{{.Status}}']);
    const runSet = new Set(running ? running.split(/\r?\n/).filter(Boolean) : []);
    const allRows = allWithStatus
      ? allWithStatus.split(/\r?\n/).filter(Boolean).map((line) => {
          const [name, status = ''] = line.split('\t');
          return { name, status };
        })
      : [];

    // One-shot db-init container is expected to exit 0 after provisioning roles.
    const initRow = allRows.find((r) => r.name === 'ars0n-framework-v2-db-init-1');
    if (initRow) {
      if (/^Exited \(0\)/i.test(initRow.status)) {
        ok('DB Role Init', `${initRow.name} completed successfully`);
      } else if (runSet.has(initRow.name)) {
        ok('DB Role Init', `${initRow.name} currently running`);
      } else {
        fail('DB Role Init', `${initRow.name} status: ${initRow.status}`);
      }
    }

    const serviceRows = allRows.filter((r) => r.name !== 'ars0n-framework-v2-db-init-1');
    const runCount = serviceRows.filter((r) => runSet.has(r.name)).length;
    const totalCount = serviceRows.length;
    if (totalCount === 0) {
      ok('Stack Status', 'No Ars0n containers created yet (run ./build.sh, .\\build.ps1, or GHCR pull)');
    } else if (runCount < totalCount) {
      warn('Stack Status', `${runCount}/${totalCount} containers running (stopped scanners auto-start via docker-broker on demand)`);
    } else {
      ok('Stack Status', `${runCount}/${totalCount} Ars0n containers running`);
    }
  }

  // 7. Linux public-mode egress firewall check
  if (process.platform === 'linux' && ['true', '1', 'yes'].includes(String(process.env.ARS0N_PUBLIC_MODE || '').toLowerCase())) {
    const chainOut = run('iptables', ['-C', 'ARS0N-EGRESS', '-d', '169.254.0.0/16', '-j', 'DROP']);
    if (chainOut !== null) {
      ok('Scanner Egress Firewall', 'ARS0N-EGRESS chain active blocking IMDS (169.254.0.0/16)');
    } else {
      warn('Scanner Egress Firewall', 'ARS0N_PUBLIC_MODE=true on Linux without ARS0N-EGRESS firewall; run sudo ./scripts/setup-egress-firewall.sh --install-systemd');
    }
  }

  console.log(`\nSummary: ${failures} failure(s), ${warnings} warning(s)`);
  process.exit(failures > 0 ? 1 : 0);
}

main();
