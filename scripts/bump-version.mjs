#!/usr/bin/env node
/**
 * Single-source VERSION synchronizer for Ars0n Framework v2.
 *
 * Syncs the root VERSION file across:
 *   - client/package.json (+ client/package-lock.json root version)
 *   - docker/mcp-server/package.json (+ docker/mcp-server/package-lock.json root version)
 *   - extension/manifest.json (numeric Chrome `version` + human `version_name`)
 *   - server/main.go (`appVersion = "..."`)
 *
 * Usage:
 *   node scripts/bump-version.mjs --check
 *   node scripts/bump-version.mjs --set 2.0.0-beta.1
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

function parseChromeVersion(semver) {
  // Chrome Manifest V3 requires 1 to 4 dot-separated integers (no prerelease suffix in `version`).
  const m = /^(\d+)\.(\d+)\.(\d+)(?:-[a-zA-Z]+\.?(\d+))?/.exec(semver.trim());
  if (!m) {
    throw new Error(`Invalid semver "${semver}". Expected MAJOR.MINOR.PATCH[-prerelease.N]`);
  }
  return `${m[1]}.${m[2]}.${m[3]}`;
}

function readJson(relPath) {
  const full = path.join(rootDir, relPath);
  return { full, data: JSON.parse(fs.readFileSync(full, 'utf8')) };
}

function writeJson(full, data) {
  fs.writeFileSync(full, JSON.stringify(data, null, 2) + '\n', 'utf8');
}

function syncOrCheck(targetVersion, apply) {
  const chromeVer = parseChromeVersion(targetVersion);
  const drifts = [];

  // 1. Root VERSION file
  const versionPath = path.join(rootDir, 'VERSION');
  const currentRoot = fs.existsSync(versionPath) ? fs.readFileSync(versionPath, 'utf8').trim() : '';
  if (currentRoot !== targetVersion) {
    drifts.push(`VERSION: "${currentRoot}" != "${targetVersion}"`);
    if (apply) fs.writeFileSync(versionPath, targetVersion + '\n', 'utf8');
  }

  // 2. JSON package manifests + lockfiles
  for (const rel of ['client/package.json', 'docker/mcp-server/package.json']) {
    const { full, data } = readJson(rel);
    if (data.version !== targetVersion) {
      drifts.push(`${rel}: "${data.version}" != "${targetVersion}"`);
      if (apply) {
        data.version = targetVersion;
        writeJson(full, data);
      }
    }
  }

  for (const rel of ['client/package-lock.json', 'docker/mcp-server/package-lock.json']) {
    const full = path.join(rootDir, rel);
    if (!fs.existsSync(full)) continue;
    const raw = fs.readFileSync(full, 'utf8');
    const data = JSON.parse(raw);
    const rootPkg = data.packages && data.packages[''];
    let dirty = false;
    if (data.version !== targetVersion) {
      drifts.push(`${rel} (top): "${data.version}" != "${targetVersion}"`);
      data.version = targetVersion;
      dirty = true;
    }
    if (rootPkg && rootPkg.version !== targetVersion) {
      drifts.push(`${rel} (packages[""]): "${rootPkg.version}" != "${targetVersion}"`);
      rootPkg.version = targetVersion;
      dirty = true;
    }
    if (apply && dirty) {
      writeJson(full, data);
    }
  }

  // 3. Chrome Extension manifest.json
  {
    const rel = 'extension/manifest.json';
    const { full, data } = readJson(rel);
    let dirty = false;
    if (data.version !== chromeVer) {
      drifts.push(`${rel} (version): "${data.version}" != "${chromeVer}"`);
      data.version = chromeVer;
      dirty = true;
    }
    if (data.version_name !== targetVersion) {
      drifts.push(`${rel} (version_name): "${data.version_name || ''}" != "${targetVersion}"`);
      data.version_name = targetVersion;
      dirty = true;
    }
    if (apply && dirty) {
      writeJson(full, data);
    }
  }

  // 4. Go server/main.go appVersion
  {
    const rel = 'server/main.go';
    const full = path.join(rootDir, rel);
    const txt = fs.readFileSync(full, 'utf8');
    const m = /appVersion\s*=\s*"([^"]+)"/.exec(txt);
    if (!m) {
      drifts.push(`${rel}: appVersion constant not found`);
    } else if (m[1] !== targetVersion) {
      drifts.push(`${rel}: appVersion "${m[1]}" != "${targetVersion}"`);
      if (apply) {
        const updated = txt.replace(/appVersion\s*=\s*"[^"]+"/, `appVersion = "${targetVersion}"`);
        fs.writeFileSync(full, updated, 'utf8');
      }
    }
  }

  return drifts;
}

const args = process.argv.slice(2);
if (args[0] === '--check') {
  const versionPath = path.join(rootDir, 'VERSION');
  if (!fs.existsSync(versionPath)) {
    console.error('FAIL: root VERSION file missing');
    process.exit(1);
  }
  const target = fs.readFileSync(versionPath, 'utf8').trim();
  const drifts = syncOrCheck(target, false);
  if (drifts.length > 0) {
    console.error(`Version drift detected against VERSION (${target}):`);
    for (const d of drifts) console.error(' -', d);
    console.error('Run: node scripts/bump-version.mjs --set ' + target);
    process.exit(1);
  }
  console.log(`OK: All components synced to VERSION ${target}`);
  process.exit(0);
}

if (args[0] === '--set' && args[1]) {
  const target = args[1].trim();
  parseChromeVersion(target); // Validate format first
  const drifts = syncOrCheck(target, true);
  console.log(`Synced ${drifts.length} target(s) to VERSION ${target}`);
  for (const d of drifts) console.log(' - updated:', d);
  process.exit(0);
}

console.error('Usage:\n  node scripts/bump-version.mjs --check\n  node scripts/bump-version.mjs --set <semver>');
process.exit(2);
