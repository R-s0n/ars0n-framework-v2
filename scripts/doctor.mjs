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

  // 2. Disk Space. The images go where Docker keeps its data, which can be another disk than this
  // folder. Docker Desktop keeps it in a virtual machine that cannot be looked into from here.
  try {
    const dockerDir = run('docker', ['info', '--format', '{{.DockerRootDir}}']);
    const onHost = Boolean(dockerDir) && process.platform === 'linux' && fs.existsSync(dockerDir);
    const stats = fs.statfsSync(onHost ? dockerDir : rootDir);
    const freeGB = (stats.bavail * stats.bsize) / (1024 ** 3);
    if (!onHost) {
      console.log("[INFO] Free Disk Space: this looks at the disk of this folder. Docker's own disk can be another one.");
    }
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

  // 5. Ports. A port that something else already uses stops the whole stack from starting.
  let ports = [
    { service: 'nginx', port: 80 },
    { service: 'mcp-server', port: 3001 },
  ];
  const config = run('docker', ['compose', 'config', '--format', 'json']);
  if (config) {
    ports = Object.entries(JSON.parse(config).services).flatMap(([service, svc]) =>
      (svc.ports || [])
        .filter((p) => p.published && p.protocol !== 'udp')
        .map((p) => ({ service, port: Number(p.published) }))
    );
  }
  const portSettings = { nginx: 'ARS0N_HTTP_PORT', 'mcp-server': 'ARS0N_MCP_PORT' };
  for (const { service, port } of ports) {
    const label = `Port ${port} (${service})`;
    const ours = run('docker', ['ps', '--filter', 'name=ars0n-framework-v2-', '--filter', `publish=${port}`, '--format', '{{.Names}}']);
    if (ours) {
      ok(label, `In use by ${ours}`);
    } else if (!(await checkPortInUse(port))) {
      ok(label, 'Free');
    } else if (portSettings[service]) {
      fail(label, `Another program uses it. Stop that program, or put a free port in .env, for example ${portSettings[service]}=${port === 80 ? 8080 : port + 100}`);
    } else {
      fail(label, 'Another program uses it. Stop that program first');
    }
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

    // Without the Docker socket the app looks fine, but no scan can run.
    const broker = 'ars0n-framework-v2-docker-broker-1';
    if (runSet.has(broker)) {
      const health = run('docker', ['exec', broker, 'wget', '-qO-', 'http://127.0.0.1:23750/v1/healthz']);
      const socket = health ? JSON.parse(health).docker_socket : 'the docker-broker does not answer';
      if (socket === 'ok') {
        ok('Scans', 'The docker-broker can use the Docker socket');
      } else if (socket) {
        fail('Scans', `No scan can run: ${socket}. Look at: docker logs ${broker}`);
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
      const bridges = ['br-ars0n-scan', 'br-ars0n-keep', 'br-ars0n-tools'];
      const missing = bridges.filter((br) => run('iptables', ['-C', 'DOCKER-USER', '-i', br, '-j', 'ARS0N-EGRESS']) === null);
      if (missing.length === 0) {
        ok('Scanner Egress Firewall', `ARS0N-EGRESS chain active on ${bridges.join(', ')} blocking IMDS (169.254.0.0/16)`);
      } else {
        warn('Scanner Egress Firewall', `ARS0N-EGRESS is missing DOCKER-USER jumps for: ${missing.join(', ')}. Re-run sudo ./scripts/setup-egress-firewall.sh --install-systemd`);
      }
    } else {
      warn('Scanner Egress Firewall', 'ARS0N_PUBLIC_MODE=true on Linux without ARS0N-EGRESS firewall; run sudo ./scripts/setup-egress-firewall.sh --install-systemd');
    }
  }

  console.log(`\nSummary: ${failures} failure(s), ${warnings} warning(s)`);
  process.exit(failures > 0 ? 1 : 0);
}

main();
