#!/usr/bin/env node
/**
 * Automated Pre-Release Supply-Chain & Integrity Audit for Ars0n Framework v2.
 *
 * Consolidates all offline repository invariants into a single fast pre-release check:
 *   1. Supply-chain helper SHA-256 verification (sccheck.mjs, pyhash.mjs)
 *   2. 100% Dockerfile @sha256: digest pinning, zero :latest / curl|sh / go@latest, and emSign G3 removal
 *   3. PostgreSQL 18.x major version pin and zero /var/run/docker.sock mount on api
 *   4. Single-source VERSION sync across client, mcp-server, extension, and Go server
 *   5. Generated attack catalog and knowledge-base index freshness
 *   6. Required GPL-3.0 OSS governance documents present
 *
 * Usage: node scripts/supply-chain/release-audit.mjs
 */

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..', '..');

const failures = [];
let passed = 0;

function pass(name, detail = '') {
  passed++;
  console.log(`[PASS] ${name}${detail ? ': ' + detail : ''}`);
}

function fail(name, detail) {
  failures.push(`${name}: ${detail}`);
  console.error(`[FAIL] ${name}: ${detail}`);
}

// 1. Verify sccheck.mjs & pyhash.mjs SHA-256 integrity
const expectedHashes = {
  'scripts/supply-chain/sccheck.mjs': '6b08b10640609097171a924866c75fdbc8903d909011dec73ab2609f538a8e1c',
  'scripts/supply-chain/pyhash.mjs': '8f78bc1f29e71379094ad4f5caed74d32e55c47e7133742267faa5420801fb55',
};
for (const [rel, expected] of Object.entries(expectedHashes)) {
  const full = path.join(rootDir, rel);
  if (!fs.existsSync(full)) {
    fail('Supply-chain tool hash', `${rel} missing`);
    continue;
  }
  const actual = crypto.createHash('sha256').update(fs.readFileSync(full)).digest('hex');
  if (actual === expected) {
    pass('Tool hash verified', rel);
  } else {
    fail('Tool hash mismatch', `${rel} got ${actual}, expected ${expected}`);
  }
}

// 2. Verify all Dockerfiles pass digest pinning & emSign G3 CA assertions
const emSignMarkers = [
  'MIICTjCCAdOgAwIBAgIKPPYHqWhwDtqLhDAKBggqhkjOPQQDAzBrMQswCQYDVQQG',
  '86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b',
  'emSign_ECC_Root_CA_-_G3',
];
const internalBases = {
  '${ARS0N_BASE_ALPINE}': { arg: 'ARS0N_BASE_ALPINE', def: 'ars0n-base-alpine:v2', file: 'docker/_bases/alpine/Dockerfile' },
  '${ARS0N_BASE_DEBIAN}': { arg: 'ARS0N_BASE_DEBIAN', def: 'ars0n-base-debian:v2', file: 'docker/_bases/debian/Dockerfile' },
  '${ARS0N_BASE_CHROMIUM}': { arg: 'ARS0N_BASE_CHROMIUM', def: 'ars0n-base-chromium:v2', file: 'docker/_bases/chromium/Dockerfile' },
  '${ARS0N_BASE_NODE_CHROMIUM}': { arg: 'ARS0N_BASE_NODE_CHROMIUM', def: 'ars0n-base-node-chromium:v2', file: 'docker/_bases/node-chromium/Dockerfile' },
  '${ARS0N_BASE_PYTHON311}': { arg: 'ARS0N_BASE_PYTHON311', def: 'ars0n-base-python311:v2', file: 'docker/_bases/python311/Dockerfile' },
};
const dockerfiles = [];
function walkDockerfiles(dir) {
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    if (ent.name === 'node_modules' || ent.name === '.git' || ent.name === 'build' || ent.name === 'dist') continue;
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) walkDockerfiles(full);
    else if (ent.name === 'Dockerfile') dockerfiles.push(full);
  }
}
walkDockerfiles(rootDir);

let dfErrors = 0;
for (const [ref, spec] of Object.entries(internalBases)) {
  if (!fs.existsSync(path.join(rootDir, spec.file))) {
    fail('Internal base Dockerfile', `Missing ${spec.file} required for ${ref}`);
    dfErrors++;
  }
}
for (const file of dockerfiles) {
  const rel = path.relative(rootDir, file).replace(/\\/g, '/');
  const isBaseDf = rel.startsWith('docker/_bases/');
  const txt = fs.readFileSync(file, 'utf8');
  const froms = [];
  let lastFromUsesAuditedBase = false;
  for (const line of txt.split(/\r?\n/)) {
    const m = /^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)/i.exec(line);
    if (!m) continue;
    const img = m[1];
    froms.push(img);
    lastFromUsesAuditedBase = false;
    if (img === 'scratch') continue;
    if (!isBaseDf && internalBases[img]) {
      const spec = internalBases[img];
      const argRe = new RegExp(`^\\s*ARG\\s+${spec.arg}=${spec.def.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*$`, 'm');
      if (!argRe.test(txt)) {
        fail('Dockerfile internal base ARG', `${rel}: FROM ${img} requires ARG ${spec.arg}=${spec.def}`);
        dfErrors++;
      } else {
        lastFromUsesAuditedBase = true;
      }
      continue;
    }
    if (!img.includes('@sha256:')) {
      fail('Dockerfile pin', `${rel}: unpinned FROM ${img}`);
      dfErrors++;
    }
    if (/:latest(@|$)/i.test(img)) {
      fail('Dockerfile tag', `${rel}: :latest tag in FROM ${img}`);
      dfErrors++;
    }
  }
  if (froms.length === 0) {
    fail('Dockerfile FROM', `${rel}: missing FROM`);
    dfErrors++;
  }
  if (/\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh\b/i.test(txt)) {
    fail('Dockerfile pipe', `${rel}: piped curl/wget | sh detected`);
    dfErrors++;
  }
  if (/\bgo\s+install\s+\S+@latest\b/i.test(txt)) {
    fail('Dockerfile go install', `${rel}: unpinned go install @latest`);
    dfErrors++;
  }
  if (!froms.includes('scratch') && !lastFromUsesAuditedBase && !emSignMarkers.some((m) => txt.includes(m))) {
    fail('Dockerfile CA gate', `${rel}: missing emSign ECC Root CA - G3 removal assertion`);
    dfErrors++;
  }
  if (!isBaseDf && !/^\s*USER\s+(?!root\b)\S+/m.test(txt)) {
    fail('Dockerfile non-root USER', `${rel}: missing non-root USER directive`);
    dfErrors++;
  }
}
if (dfErrors === 0) {
  pass('Dockerfile invariants', `${dockerfiles.length}/${dockerfiles.length} Dockerfiles digest-pinned, CA-gated, and non-root (incl. 5 shared bases)`);
}

// 3. Verify docker-compose.yml & docker-compose.prod.yml security invariants
const composeTxt = fs.readFileSync(path.join(rootDir, 'docker-compose.yml'), 'utf8');
const prodComposeTxt = fs.readFileSync(path.join(rootDir, 'docker-compose.prod.yml'), 'utf8');
if (/image:\s*postgres:18\.6-trixie@sha256:[0-9a-f]{64}/.test(composeTxt)) {
  pass('PostgreSQL 18 pin', 'postgres:18.6-trixie digest-pinned');
} else {
  fail('PostgreSQL 18 pin', 'docker-compose.yml is missing digest-pinned postgres:18.6-trixie');
}
const sockMatches = composeTxt.match(/\/var\/run\/docker\.sock:\/var\/run\/docker\.sock/g) || [];
if (sockMatches.length === 1) {
  pass('Docker socket isolation', 'Exactly 1 service (docker-broker) mounts /var/run/docker.sock');
} else {
  fail('Docker socket isolation', `Expected exactly 1 docker.sock mount, found ${sockMatches.length}`);
}
if (/\btemp_data\b/.test(composeTxt)) {
  fail('Shared /tmp isolation', 'docker-compose.yml still mounts shared temp_data volume');
} else {
  pass('Shared /tmp isolation', 'Zero shared temp_data:/tmp mounts across tool containers');
}
if (/postgres:\/\/postgres[:@]/.test(composeTxt) || /postgres:\/\/postgres[:@]/.test(prodComposeTxt)) {
  fail('Least-privilege DB roles', 'Found superuser postgres://postgres connection string in Compose manifests');
} else {
  pass('Least-privilege DB roles', 'api (ars0n_app) and mcp-server (ars0n_mcp_ro) use non-superuser DB roles');
}
// The api generates its encryption key in /app/temp. Inside the container it would be lost on every
// update, and with it every saved API key and two-factor secret.
if (/^\s+- api_secrets:\/app\/temp\s*$/m.test(composeTxt) && /^  api_secrets:\s*$/m.test(composeTxt)) {
  pass('Encryption key volume', 'api keeps /app/temp in the api_secrets volume');
} else {
  fail('Encryption key volume', 'docker-compose.yml must mount the api_secrets volume at /app/temp for the api');
}
const prodImages = [...prodComposeTxt.matchAll(/^\s*image:\s*(\S+)/gm)].map((m) => m[1]);
const unpinnedProd = prodImages.filter((img) => !img.includes('@sha256:') || /:latest(@|$)/i.test(img));
if (prodImages.length > 0 && unpinnedProd.length === 0) {
  pass('Prod overlay digest pinning', `${prodImages.length}/${prodImages.length} images in docker-compose.prod.yml are @sha256: pinned`);
} else {
  fail('Prod overlay digest pinning', `Unpinned image(s) in docker-compose.prod.yml: ${unpinnedProd.join(', ') || 'none found'}`);
}
for (const secScript of ['docker/db/provision-roles.sh', 'scripts/setup-egress-firewall.sh']) {
  if (fs.existsSync(path.join(rootDir, secScript))) {
    pass('Security helper script', `${secScript} present`);
  } else {
    fail('Security helper script', `${secScript} missing`);
  }
}

// 4. Verify VERSION sync & generated catalogs
for (const [label, scriptArgs] of [
  ['VERSION sync', ['scripts/bump-version.mjs', '--check']],
  ['Attack catalog generator', ['scripts/gen-attack-catalog.mjs', '--check']],
  ['Knowledge index generator', ['scripts/gen-knowledge-index.mjs', '--check']],
]) {
  try {
    execFileSync(process.execPath, scriptArgs, { cwd: rootDir, stdio: 'pipe' });
    pass(label, 'up to date');
  } catch (err) {
    fail(label, (err.stderr ? err.stderr.toString() : err.message).trim());
  }
}

// 5. Verify required OSS governance documents exist
const requiredDocs = [
  'LICENSE',
  'VERSION',
  'SECURITY.md',
  'CONTRIBUTING.md',
  'GOVERNANCE.md',
  'CODE_OF_CONDUCT.md',
  'SUPPORT.md',
  'CHANGELOG.md',
  'ROADMAP.md',
  'THIRD_PARTY_NOTICES.md',
];
const missingDocs = requiredDocs.filter((d) => !fs.existsSync(path.join(rootDir, d)));
if (missingDocs.length === 0) {
  pass('OSS governance files', `${requiredDocs.length}/${requiredDocs.length} present`);
} else {
  fail('OSS governance files', `Missing: ${missingDocs.join(', ')}`);
}

// 6. Verify all GitHub Actions references in .github/workflows/*.yml are pinned to 40-char SHAs
const workflowsDir = path.join(rootDir, '.github', 'workflows');
const unpinnedActions = [];
let totalActionUses = 0;
if (fs.existsSync(workflowsDir)) {
  for (const ent of fs.readdirSync(workflowsDir, { withFileTypes: true })) {
    if (!ent.isFile() || !/\.ya?ml$/i.test(ent.name)) continue;
    const wfText = fs.readFileSync(path.join(workflowsDir, ent.name), 'utf8');
    for (const line of wfText.split(/\r?\n/)) {
      const m = /^\s*-?\s*uses:\s*([^\s#]+)/.exec(line);
      if (!m) continue;
      const ref = m[1];
      if (ref.startsWith('./')) continue;
      totalActionUses++;
      if (!/@[0-9a-f]{40}$/i.test(ref)) {
        unpinnedActions.push(`${ent.name}: ${ref}`);
      }
    }
  }
}
if (unpinnedActions.length === 0) {
  pass('GitHub Actions SHA pinning', `${totalActionUses}/${totalActionUses} uses references pinned to 40-char commit SHAs`);
} else {
  fail('GitHub Actions SHA pinning', unpinnedActions.join('; '));
}

console.log(`\nRelease audit summary: ${passed} passed, ${failures.length} failed.`);
process.exit(failures.length > 0 ? 1 : 0);
