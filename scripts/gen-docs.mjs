#!/usr/bin/env node
/**
 * Code-driven documentation generator and integrity checker for server/docs/.
 *
 * Usage:
 *   node scripts/gen-docs.mjs           # update all <!-- generated:... --> blocks in place
 *   node scripts/gen-docs.mjs --check   # verify coverage, links, images, headings, errors, dashes, and generated blocks
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DOCS_DIR = path.join(ROOT, 'server', 'docs');
const DATA_DIR = path.join(DOCS_DIR, '_data');
const CHECK = process.argv.includes('--check');

function readJson(p) {
  return JSON.parse(fs.readFileSync(p, 'utf8'));
}

function cleanText(s) {
  return String(s ?? '')
    .replace(/\u2014/g, ' - ')
    .replace(/\u2013/g, '-')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function slugifyHeading(text) {
  return (
    String(text || '')
      .toLowerCase()
      .trim()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '') || 'section'
  );
}

function parseFrontmatter(raw) {
  const norm = raw.replace(/\r\n/g, '\n');
  const fields = {};
  if (!norm.startsWith('---\n')) return { fields, body: norm, rawHeader: '' };
  const idx = norm.indexOf('\n---\n', 4);
  if (idx < 0) return { fields, body: norm, rawHeader: '' };
  const rawHeader = norm.slice(0, idx + 5);
  const body = norm.slice(idx + 5);
  for (const line of norm.slice(4, idx).split('\n')) {
    const c = line.indexOf(':');
    if (c > 0) {
      fields[line.slice(0, c).trim().toLowerCase()] = line.slice(c + 1).trim();
    }
  }
  return { fields, body, rawHeader };
}

function extractHeadings(body) {
  const out = new Set();
  const seen = new Map();
  let inCode = false;
  for (const line of body.split('\n')) {
    const t = line.trim();
    if (t.startsWith('```')) {
      inCode = !inCode;
      continue;
    }
    if (inCode) continue;
    const m = t.match(/^(#{1,6})\s+(.*)$/);
    if (!m) continue;
    const text = m[2].replace(/\s*#+\s*$/, '').trim();
    const base = slugifyHeading(text);
    const n = seen.get(base) || 0;
    const id = n > 0 ? `${base}-${n + 1}` : base;
    seen.set(base, n + 1);
    out.add(id);
  }
  return out;
}

function replaceGeneratedBlock(content, blockName, newInner) {
  const startTag = `<!-- generated:${blockName} -->`;
  const endTag = '<!-- /generated -->';
  const startIdx = content.indexOf(startTag);
  if (startIdx < 0) return null;
  const endIdx = content.indexOf(endTag, startIdx + startTag.length);
  if (endIdx < 0) return null;
  return (
    content.slice(0, startIdx + startTag.length) +
    '\n' +
    newInner.trimEnd() +
    '\n' +
    content.slice(endIdx)
  );
}

// Parse docker-compose YAML files (lightweight, zero external dependencies).
function parseComposeData() {
  const files = [
    'docker-compose.yml',
    'docker-compose.prod.yml',
    'docker-compose.ghcr.yml',
    'docker-compose.profiles.yml',
  ];
  const services = new Map();
  const volumes = new Set();
  const envVars = new Map();

  for (const fname of files) {
    const abs = path.join(ROOT, fname);
    if (!fs.existsSync(abs)) continue;
    const raw = fs.readFileSync(abs, 'utf8').replace(/\r\n/g, '\n');

    // Collect ${VAR} or ${VAR:-default} references across compose files.
    for (const m of raw.matchAll(/\$\{([A-Z][A-Z0-9_]+)(?::?[-?]([^}]*))?\}/g)) {
      const name = m[1];
      const def = m[2] !== undefined ? m[2].trim() : '';
      if (!envVars.has(name)) {
        envVars.set(name, { name, defaultVal: def, files: new Set() });
      }
      const entry = envVars.get(name);
      if (!entry.defaultVal && def) entry.defaultVal = def;
      entry.files.add(fname);
    }

    let section = '';
    let curSvc = null;
    let subKey = '';
    for (const line of raw.split('\n')) {
      if (!line.trim() || line.trim().startsWith('#')) continue;
      if (/^[a-zA-Z0-9_-]+:\s*$/.test(line)) {
        section = line.trim().slice(0, -1);
        curSvc = null;
        subKey = '';
        continue;
      }
      if (section === 'volumes') {
        const vm = line.match(/^  ([a-zA-Z0-9_-]+):/);
        if (vm) volumes.add(vm[1]);
        continue;
      }
      if (section !== 'services') continue;
      const sm = line.match(/^  ([a-zA-Z0-9_-]+):\s*$/);
      if (sm) {
        const name = sm[1];
        if (!services.has(name)) {
          services.set(name, {
            name,
            ports: new Set(),
            networks: new Set(),
            profiles: new Set(),
            volumes: new Set(),
            image: '',
            inBase: false,
          });
        }
        curSvc = services.get(name);
        if (fname === 'docker-compose.yml') curSvc.inBase = true;
        subKey = '';
        continue;
      }
      if (!curSvc) continue;
      const km = line.match(/^    ([a-zA-Z0-9_-]+):(?:\s+(.*))?$/);
      if (km) {
        subKey = km[1];
        const val = (km[2] || '').trim();
        if (subKey === 'image' && val && !curSvc.image) curSvc.image = val;
        if (subKey === 'profiles' && val.startsWith('[')) {
          for (const p of val.slice(1, -1).split(',')) {
            if (p.trim()) curSvc.profiles.add(p.trim().replace(/^["']|["']$/g, ''));
          }
        }
        continue;
      }
      const lm = line.match(/^      -\s+(.+)$/);
      if (lm) {
        const item = lm[1].trim().replace(/^["']|["']$/g, '');
        if (subKey === 'ports') curSvc.ports.add(item);
        else if (subKey === 'networks') curSvc.networks.add(item);
        else if (subKey === 'profiles') curSvc.profiles.add(item);
        else if (subKey === 'volumes') curSvc.volumes.add(item.split(':')[0]);
        else if (subKey === 'environment') {
          const eq = item.indexOf('=');
          if (eq > 0) {
            const ename = item.slice(0, eq).trim();
            const evalStr = item.slice(eq + 1).trim();
            if (/^[A-Z][A-Z0-9_]+$/.test(ename) && !envVars.has(ename)) {
              envVars.set(ename, {
                name: ename,
                defaultVal: evalStr.includes('${') ? '' : evalStr,
                files: new Set([fname]),
              });
            }
          }
        }
      }
    }
  }

  return {
    services: Array.from(services.values())
      .filter((s) => s.inBase)
      .sort((a, b) => a.name.localeCompare(b.name)),
    volumes: Array.from(volumes).sort(),
    envVars: Array.from(envVars.values()).sort((a, b) => a.name.localeCompare(b.name)),
  };
}

// Categorize every Go API route cleanly into one of the 14 API reference pages.
function classifyApiRoute(routePath) {
  const p = routePath.replace(/^\/api/, '');
  if (/^\/(auth|users|invites|api-tokens|extension\/pair|healthz|readyz|version|me\b)/.test(p)) {
    return 'api/users-and-sign-in';
  }
  if (/^\/(scopetarget|scope-target|scope-rules|hackerone|targets|workflows)/.test(p)) {
    return 'api/targets';
  }
  if (/^\/(activity|scans|auto-scan|wildfire|slowburn|tool-preferences|scan-)/.test(p)) {
    return 'api/scans';
  }
  if (/^\/(amass-intel|metabigor|ip-port|company-|ctl-company|securitytrails-company|github-recon|shodan-company|censys-company|investigate|amass-enum-company|dnsx-company|cloud-enum|katana-company|google-dorking|reverse-whois|consolidate-company|consolidate-network|consolidate-attack-surface|consolidated-company|consolidated-network|attack-surface-assets|intel-network|live-web-servers|metadata\/run-company)/.test(p)) {
    return 'api/company-tools';
  }
  if (/^\/(amass\b|sublist3r|assetfinder|gau\b|ctl\b|subfinder|httpx|shuffledns|cewl|gospider\b|subdomainizer|nuclei|metadata|consolidated-subdomains|consolidate-subdomains|wildcard-|roi|screenshots|target-urls)/.test(p)) {
    return 'api/wildcard-tools';
  }
  if (/^\/(endpoints|endpoint-scan|consolidate-endpoints|consolidated-endpoints|param-enum|arjun|x8|waybackurls|gau-url|katana-url|gospider-url|linkfinder|waf-probe|manual-crawl|crawler-config|archive-hosts)/.test(p)) {
    return 'api/endpoints';
  }
  if (/^\/(attack-vectors|triage|xss|sqli|cmdi|lfi|redirect-ssrf|cache|smuggling|access-bypass|graphql|sensitive-leak|exposed-git|misc|vector-|reflection-probe)/.test(p)) {
    return 'api/attack-vectors';
  }
  if (/^\/(auth-flows|session-|auth-recording|credentials|login-config)/.test(p)) {
    return 'api/logins-and-sessions';
  }
  if (/^\/(replay|request-|flow-|detected-flows|burpsuite)/.test(p)) {
    return 'api/request-flows-and-replay';
  }
  if (/^\/(fuzz|ffuf|wordlists)/.test(p)) {
    return 'api/fuzzing';
  }
  if (/^\/(authz|identity-patterns|policy-access|role-access|discretionary-access|client-identifiers)/.test(p)) {
    return 'api/access-rules';
  }
  if (/^\/(threat-model|application-questions|mechanisms|security-objects|stride)/.test(p)) {
    return 'api/threat-model';
  }
  if (/^\/(notes|goals|context|roles|methodology|attack-vector-model|tool-guidance|knowledge-base|docs\b)/.test(p)) {
    return 'api/notes-and-goals';
  }
  return 'api/settings-and-keys';
}

const API_EXAMPLES = {
  'api/targets': {
    fields: `| Field | Value | Meaning |
| --- | --- | --- |
| \`type\` | \`Company\`, \`Wildcard\`, or \`URL\` | Required. Decides which workflow opens. |
| \`scope_target\` | String | Required. A company name, \`*.northwind.example\`, or a URL. |
| \`mode\` | \`Passive\` or \`Active\` | Optional. Defaults to \`Passive\`. |
| \`visibility\` | \`workspace\` or \`restricted\` | Optional. Defaults to \`workspace\`. |
| \`whole_domain\` | \`true\` or \`false\` | Optional, for a \`URL\` only. \`true\` lets tools request every host of its domain. Defaults to \`false\`. |`,
    examples: `\`\`\`tabs:lang
=== cURL
curl -X POST http://localhost/api/scopetarget/add \\
  -H "Authorization: Bearer $ARS0N_TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"type":"Wildcard","scope_target":"*.northwind.example","mode":"Passive"}'
=== Python
import os, requests

r = requests.post(
    "http://localhost/api/scopetarget/add",
    headers={"Authorization": "Bearer " + os.environ["ARS0N_TOKEN"]},
    json={"type": "Wildcard", "scope_target": "*.northwind.example", "mode": "Passive"},
)
print(r.status_code, r.json())
=== JavaScript
const r = await fetch("http://localhost/api/scopetarget/add", {
  method: "POST",
  headers: {
    Authorization: \`Bearer \${process.env.ARS0N_TOKEN}\`,
    "Content-Type": "application/json",
  },
  body: JSON.stringify({ type: "Wildcard", scope_target: "*.northwind.example", mode: "Passive" }),
});
console.log(r.status, await r.json());
\`\`\``,
  },
  'api/scans': {
    fields: `| Field | Value | Meaning |
| --- | --- | --- |
| \`tool\` | Scan kind key (e.g. \`subfinder\`, \`httpx\`, \`nuclei\`) | Identifies the scanner table and runner. |
| \`scan_id\` | UUID | Returned when a scan starts; used to poll status or cancel. |`,
    examples: `\`\`\`tabs:lang
=== cURL
curl http://localhost/api/activity \\
  -H "Authorization: Bearer $ARS0N_TOKEN"
=== Python
import os, requests

r = requests.get(
    "http://localhost/api/activity",
    headers={"Authorization": "Bearer " + os.environ["ARS0N_TOKEN"]},
)
print(r.status_code, r.json())
=== JavaScript
const r = await fetch("http://localhost/api/activity", {
  headers: { Authorization: \`Bearer \${process.env.ARS0N_TOKEN}\` },
});
console.log(r.status, await r.json());
\`\`\``,
  },
  'api/endpoints': {
    fields: `| Field | Value | Meaning |
| --- | --- | --- |
| \`scope_target_id\` | UUID | Target URL scope target id. |
| \`url\` | Full HTTP(S) URL | Endpoint URL to add, validate, or investigate. |`,
    examples: `\`\`\`tabs:lang
=== cURL
curl http://localhost/api/consolidated-endpoints/$TARGET_ID \\
  -H "Authorization: Bearer $ARS0N_TOKEN"
=== Python
import os, requests

r = requests.get(
    f"http://localhost/api/consolidated-endpoints/{os.environ['TARGET_ID']}",
    headers={"Authorization": "Bearer " + os.environ["ARS0N_TOKEN"]},
)
print(r.status_code, r.json())
=== JavaScript
const r = await fetch(\`http://localhost/api/consolidated-endpoints/\${process.env.TARGET_ID}\`, {
  headers: { Authorization: \`Bearer \${process.env.ARS0N_TOKEN}\` },
});
console.log(r.status, await r.json());
\`\`\``,
  },
  'api/attack-vectors': {
    fields: `| Field | Value | Meaning |
| --- | --- | --- |
| \`scope_target_id\` | UUID | Target URL scope target id. |
| \`tool\` | Attack tool key (e.g. \`dalfox\`, \`sqlmap\`, \`ffuf\`) | Scanner to configure or run against selected vectors. |`,
    examples: `\`\`\`tabs:lang
=== cURL
curl http://localhost/api/attack-vectors/$TARGET_ID \\
  -H "Authorization: Bearer $ARS0N_TOKEN"
=== Python
import os, requests

r = requests.get(
    f"http://localhost/api/attack-vectors/{os.environ['TARGET_ID']}",
    headers={"Authorization": "Bearer " + os.environ["ARS0N_TOKEN"]},
)
print(r.status_code, r.json())
=== JavaScript
const r = await fetch(\`http://localhost/api/attack-vectors/\${process.env.TARGET_ID}\`, {
  headers: { Authorization: \`Bearer \${process.env.ARS0N_TOKEN}\` },
});
console.log(r.status, await r.json());
\`\`\``,
  },
  'api/notes-and-goals': {
    fields: `| Field | Value | Meaning |
| --- | --- | --- |
| \`scope_target_id\` | UUID | Target associated with the note or hunt goal. |
| \`content\` | Markdown text | Note body or goal objective. |`,
    examples: `\`\`\`tabs:lang
=== cURL
curl http://localhost/api/docs \\
  -H "Authorization: Bearer $ARS0N_TOKEN"
=== Python
import os, requests

r = requests.get(
    "http://localhost/api/docs",
    headers={"Authorization": "Bearer " + os.environ["ARS0N_TOKEN"]},
)
print(r.status_code, r.json()["total_pages"])
=== JavaScript
const r = await fetch("http://localhost/api/docs", {
  headers: { Authorization: \`Bearer \${process.env.ARS0N_TOKEN}\` },
});
console.log(r.status, (await r.json()).total_pages);
\`\`\``,
  },
  'api/settings-and-keys': {
    fields: `| Field | Value | Meaning |
| --- | --- | --- |
| \`amass_rate_limit\`, \`httpx_rate_limit\`, \`nuclei_rate_limit\`, etc. | Integer | Per-tool rate limit stored in global settings. |
| \`custom_user_agent\`, \`custom_header\` | String | Optional HTTP headers sent by HTTP-capable tools. |`,
    examples: `\`\`\`tabs:lang
=== cURL
curl http://localhost/api/user/settings \\
  -H "Authorization: Bearer $ARS0N_TOKEN"
=== Python
import os, requests

r = requests.get(
    "http://localhost/api/user/settings",
    headers={"Authorization": "Bearer " + os.environ["ARS0N_TOKEN"]},
)
print(r.status_code, r.json())
=== JavaScript
const r = await fetch("http://localhost/api/user/settings", {
  headers: { Authorization: \`Bearer \${process.env.ARS0N_TOKEN}\` },
});
console.log(r.status, await r.json());
\`\`\``,
  },
};

const ENV_DESCRIPTIONS = {
  ARS0N_ALLOW_PRIVATE_TARGETS: 'Set true to allow targets with a private address. Without it session-keeper refuses them, and on a server install the api too.',
  ARS0N_ALLOWED_ORIGINS: 'Extra addresses you open the app with, comma-separated, for example https://ars0n.example.com. Only needed behind your own proxy.',
  ARS0N_BOOTSTRAP_TOKEN: 'Setup token for the first account. Choose a long random one. Empty means the api makes one and writes it to its log.',
  ARS0N_BROKER_TOKEN: 'Secret the api sends to docker-broker. Empty means docker-broker makes a random one on its first start. A server install must set it.',
  ARS0N_DOMAIN: 'Public hostname for Caddy TLS certificates in docker-compose.prod.yml.',
  ARS0N_HTTP_PORT: 'Port of the web app on your computer. Set 8080 if port 80 is in use.',
  ARS0N_IMAGE_TAG: 'Version of the ready-made images, for example v2.0.0-beta.1. Empty means latest, which is always the newest version, betas included.',
  ARS0N_MASTER_KEY: '64-hex-character AES-256-GCM key that encrypts API keys, webhook keys, second-factor secrets and session keeper passwords. Session tokens and recorded logins are not encrypted.',
  ARS0N_MCP_PORT: 'Port of the MCP server on your computer. Set another one if port 3001 is in use.',
  ARS0N_PUBLIC_MODE: 'Set true for internet-facing deployments to block private/loopback target egress and enforce external master key.',
  ARS0N_SEED_API_KEYS: 'Optional flag to disable or control initial API key seeding.',
  COMPOSE_PROJECT_NAME: 'Set by Docker Compose from the folder name. Do not set it yourself.',
  DATABASE_URL: 'PostgreSQL 18 connection string used by the Go API.',
  DB_APP_PASSWORD: 'Password for the least-privilege ars0n_app PostgreSQL role in production mode.',
  DB_MCP_RO_PASSWORD: 'Password for the read-only ars0n_mcp_ro PostgreSQL role used by the MCP server.',
  DB_PASSWORD: 'PostgreSQL superuser password for the database container.',
  DOCKER_BROKER_URL: 'Internal control-net URL of docker-broker (default http://docker-broker:23750).',
  MCP_ALLOWED_HOSTS: 'Comma-separated Host header allowlist guarding the MCP server against DNS rebinding.',
  MCP_DB_MAX_CONNS: 'Maximum PostgreSQL pool connections for the Go API (default 50).',
  MCP_ENABLE_LEGACY_SSE: 'Enable legacy /sse transport alongside Streamable HTTP /mcp.',
  MCP_PORT: 'Listening port for the MCP server (default 3001).',
  MCP_PUBLIC_URL: 'Public base URL advertised in OAuth 2.1 protected-resource metadata.',
  MCP_REQUIRE_AUTH: 'Enforces Bearer/OAuth authentication on every MCP request (always enforced by security.js).',
  POSTGRES_DB: 'PostgreSQL database name (default ars0n).',
  POSTGRES_PASSWORD: 'PostgreSQL password inside the database container.',
  POSTGRES_USER: 'PostgreSQL user inside the database container (default postgres).',
  SESSION_KEEPER_IPC_DIR: 'Shared private volume path for session-keeper IPC.',
};

function buildToolBlocks(docPath, clientCatalog, toolSettings, apiRoutes) {
  const slug = docPath.replace(/^tools\//, '');
  const matchingClientTools = clientCatalog.tools.filter((t) => t.docPath === docPath);
  const matchingAttackTools = clientCatalog.attack_tools.filter((t) => t.docPath === docPath);
  const matchingPlacements = clientCatalog.placements.filter((p) => p.docPath === docPath);

  const wfSectionLookup = new Map();
  for (const wf of clientCatalog.workflows) {
    const wfLabel =
      wf.label ||
      (wf.workflow === 'url' ? 'URL' : wf.workflow === 'wildcard' ? 'Wildcard' : 'Company');
    for (const s of wf.sections) {
      wfSectionLookup.set(`${wf.workflow}/${s.id}`, { wfLabel, secTitle: s.title, wfKey: wf.workflow, secId: s.id });
    }
  }

  const primaryClient = matchingClientTools[0] || null;
  const primaryAttack = matchingAttackTools[0] || null;

  // Match Go registry settings (company, wildcard, vector) and crawler/rate-limit settings.
  const candidateKeys = new Set([
    slug,
    slug.replace(/-/g, '_'),
    ...matchingClientTools.map((t) => t.id),
    ...matchingClientTools.map((t) => t.id.replace(/-/g, '_')),
    ...matchingAttackTools.map((t) => t.key),
    ...matchingAttackTools.map((t) => t.key.replace(/-/g, '_')),
    ...matchingPlacements.map((p) => p.tool).filter(Boolean),
  ]);
  if (slug === 'ip-and-port-scan') candidateKeys.add('ip_port_scan');
  if (slug === 'passive-osint') candidateKeys.add('sublist3r');
  if (slug === 'github-recon-tools') candidateKeys.add('github_recon');
  if (slug === 'shodan-cli-api') candidateKeys.add('shodan_company');
  if (slug === 'securitytrails') candidateKeys.add('securitytrails_company');
  if (slug === 'censys') candidateKeys.add('censys_company');
  if (slug === 'amass-enum') {
    candidateKeys.add('amass');
    candidateKeys.add('amass_enum_company');
  }
  if (slug === 'amass-intel') candidateKeys.add('amass_intel');
  if (slug === 'metabigor') candidateKeys.add('metabigor_company');
  if (slug === 'cloud-enum') candidateKeys.add('cloud_enum');
  if (slug === 'dnsx') candidateKeys.add('dnsx_company');
  if (slug === 'katana') candidateKeys.add('katana_company');
  if (slug === 'ctl') candidateKeys.add('ctl_company');

  const goMatches = toolSettings.tools.filter((gt) => candidateKeys.has(gt.key));
  const crawlerKey = ['katana', 'gospider', 'linkfinder', 'waybackurls', 'gau'].find((k) => k === slug);
  const crawlerFields = crawlerKey ? clientCatalog.crawler_settings[crawlerKey] || [] : [];
  const rateLimitMatch = clientCatalog.rate_limits.find(
    (rl) => rl.key === slug || candidateKeys.has(rl.key) || (slug === 'screenshots' && rl.key === 'nuclei_screenshot')
  );

  // Build "At a glance" block.
  const usedInList = [];
  const seenUsed = new Set();
  for (const pl of matchingPlacements) {
    const info = wfSectionLookup.get(`${pl.workflow}/${pl.section}`);
    if (!info) continue;
    const label = `[${info.wfLabel}: ${info.secTitle}](../workflows/${info.wfKey}/${info.secId}.md)`;
    if (!seenUsed.has(label)) {
      seenUsed.add(label);
      usedInList.push(label);
    }
  }
  if (usedInList.length === 0 && primaryAttack) {
    const info = wfSectionLookup.get(`url/${primaryAttack.section}`);
    if (info) {
      usedInList.push(`[URL: ${info.secTitle}](../workflows/url/${info.secId}.md)`);
    }
  }

  const reqParts = [];
  for (const req of primaryClient?.requires || []) {
    if (req.apiKey) reqParts.push(`${req.apiKey} API key`);
    else if (req.paidPlan) reqParts.push(`${req.paidPlan} paid API plan`);
    else if (req.extension) reqParts.push('Browser extension');
    else if (req.oob) reqParts.push('Out-of-band webhook collector');
    else if (req.burp) reqParts.push('Burp Suite');
    else if (req.aiKey) reqParts.push('AI provider key');
  }
  const needsStr = reqParts.length ? reqParts.join(', ') : 'No API key required';

  const producesSet = new Set(
    matchingPlacements.map((p) => p.produces?.noun).filter(Boolean)
  );
  const givesStr = producesSet.size
    ? Array.from(producesSet).join(', ')
    : primaryAttack
      ? 'Findings in results modal and Pointers'
      : 'Results saved to target database';

  const passiveSet = new Set(['subfinder', 'assetfinder', 'ctl', 'passive-osint', 'gau', 'waybackurls', 'securitytrails', 'github-recon-tools', 'shodan-cli-api', 'censys', 'amass-intel', 'metabigor', 'google-dorking', 'reverse-whois']);
  const touchesStr = passiveSet.has(slug)
    ? 'Queries public or third-party sources (does not probe target directly)'
    : 'Yes, sends traffic to the target';

  const upstream = primaryClient?.upstream || primaryAttack?.upstream || null;
  const containers = Array.from(new Set(goMatches.map((g) => g.container).filter(Boolean)));

  const glanceLines = [
    '| Property | Details |',
    '| --- | --- |',
    `| Used in | ${usedInList.length ? usedInList.join('; ') : 'Workspace workflow'} |`,
    `| Touches the target | ${touchesStr} |`,
    `| Needs | ${cleanText(needsStr)} |`,
    `| Gives you | ${cleanText(givesStr)} |`,
  ];
  if (containers.length) {
    glanceLines.push(`| Container | \`${containers.join('`, `')}\` |`);
  }
  if (upstream) {
    glanceLines.push(`| Upstream | ${upstream} |`);
  }

  // Build "Settings" block from Go registries + crawler settings + global rate limits.
  const settingRows = [];
  const seenOpt = new Set();

  for (const cf of crawlerFields) {
    const rng =
      cf.type === 'bool'
        ? 'On or off'
        : cf.options
          ? cf.options.join(', ')
          : cf.min !== undefined && cf.max !== undefined
            ? `${cf.min} to ${cf.max}`
            : cf.type;
    const defVal =
      cf.type === 'bool'
        ? cf.defaultValue
          ? 'On'
          : 'Off'
        : Array.isArray(cf.defaultValue)
          ? cf.defaultValue.join(', ') || 'Empty'
          : String(cf.defaultValue === '' ? 'Empty' : cf.defaultValue);
    seenOpt.add(cf.key);
    settingRows.push(
      `| ${cleanText(cf.label)} | \`${cleanText(defVal)}\` | ${cleanText(rng)} | ${cleanText(cf.help || '')} |`
    );
  }

  for (const gm of goMatches) {
    for (const o of gm.options || []) {
      const dedupeKey = `${gm.workflow}:${o.key}`;
      if (seenOpt.has(o.key) || seenOpt.has(dedupeKey)) continue;
      seenOpt.add(dedupeKey);
      const label = o.flag ? `${cleanText(o.label)} (\`${cleanText(o.flag)}\`)` : cleanText(o.label || o.key);
      const defVal = o.default ? cleanText(o.default) : 'Tool default';
      const rng = o.range ? cleanText(o.range) : cleanText(o.kind || 'string');
      const desc = cleanText([o.help, o.danger ? `Warning: ${o.danger}` : ''].filter(Boolean).join(' ') || o.placeholder || 'Passed to tool runner.');
      settingRows.push(`| ${label} | ${defVal} | ${rng} | ${desc} |`);
    }
  }

  if (rateLimitMatch) {
    settingRows.push(
      `| Global rate limit (Settings, Rate limits) | \`${rateLimitMatch.defaultValue}\` | ${rateLimitMatch.min} to ${rateLimitMatch.max} | ${cleanText(rateLimitMatch.desc)} |`
    );
  }

  let settingsMd;
  if (settingRows.length > 0) {
    settingsMd = [
      '| Setting | Default or example | Range | What it does |',
      '| --- | --- | --- | --- |',
      ...settingRows,
    ].join('\n');
  } else {
    settingsMd =
      'This tool runs with framework defaults and has no separate per-tool configuration table. Global settings in [Custom HTTP](../reference/custom-http.md) and [API keys](../reference/api-keys.md) apply where relevant.';
  }

  // Build "API and assistant" block.
  const routeTokens = [slug, ...Array.from(candidateKeys)].filter((k) => k.length >= 3);
  const matchedRoutes = apiRoutes.routes
    .filter((r) => {
      const low = r.path.toLowerCase();
      if (primaryAttack && low.includes(`/${primaryAttack.section}/`)) return true;
      return routeTokens.some((tok) => {
        const dash = tok.replace(/_/g, '-');
        return low.includes(`/${dash}/`) || low.endsWith(`/${dash}`) || low.includes(`/${dash}-`);
      });
    })
    .slice(0, 8);

  const apiLines = [];
  if (matchedRoutes.length > 0) {
    apiLines.push('| Method | Endpoint | Access |');
    apiLines.push('| --- | --- | --- |');
    for (const r of matchedRoutes) {
      apiLines.push(`| \`${r.method}\` | \`${r.path}\` | ${r.access} |`);
    }
  } else {
    apiLines.push('Started through the framework HTTP API (see [Scans API](../api/scans.md)).');
  }
  // Every section has a tool named after it, except this one.
  const sectionTool = { 'redirect-ssrf': 'manage_redirect' };
  const mcpToolName = primaryAttack
    ? sectionTool[primaryAttack.section] || `manage_${primaryAttack.section.replace(/-/g, '_')}`
    : 'run_scan';
  apiLines.push('');
  apiLines.push(`**AI assistant:** Call \`${mcpToolName}\` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).`);

  return {
    glance: glanceLines.join('\n'),
    settings: settingsMd,
    api: apiLines.join('\n'),
    firstSectionLink: usedInList[0] || '[Workflows](../workflows/how-workflows-work.md)',
    passive: passiveSet.has(slug),
    title: primaryClient?.name || primaryAttack?.name || slug,
    verb: primaryClient?.verb || 'Scan',
    limitation: goMatches.map((g) => g.limitation).filter(Boolean).join(' '),
  };
}

function buildGeneratedToolPage(pageMeta, blocks) {
  const safetyNote = blocks.passive
    ? `${blocks.title} queries external public or keyed sources rather than probing the target directly. Keep API rate limits in mind and only work on targets you are authorized to test.`
    : `${blocks.title} sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.`;

  const extraLimitation = blocks.limitation ? `\n\n> [!NOTE]\n> ${cleanText(blocks.limitation)}` : '';

  return `---
title: ${pageMeta.title}
type: tool
summary: ${pageMeta.summary}
---

## At a glance

<!-- generated:glance -->
${blocks.glance}
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to ${blocks.firstSectionLink}.
2. On the **${pageMeta.title}** card, press **Configure** if this tool exposes per-target options.
3. Press **${blocks.verb}** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
${blocks.settings}
<!-- /generated -->

## Read the results

Press **Results** or the count on the **${pageMeta.title}** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> ${safetyNote}${extraLimitation}

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
${blocks.api}
<!-- /generated -->
`;
}

function main() {
  const contents = readJson(path.join(DOCS_DIR, 'contents.json'));
  const errors = readJson(path.join(DATA_DIR, 'errors.json'));
  const apiRoutes = readJson(path.join(DATA_DIR, 'api-routes.json'));
  const toolSettings = readJson(path.join(DATA_DIR, 'tool-settings.json'));
  const clientCatalog = readJson(path.join(DATA_DIR, 'client-catalog.json'));
  const mcpCatalog = readJson(path.join(DATA_DIR, 'mcp-catalog.json'));
  const compose = parseComposeData();

  const allListedPages = [];
  for (const sec of contents.sections) {
    for (const grp of sec.groups) {
      for (const p of grp.pages) {
        allListedPages.push({ ...p, sectionId: sec.id, sectionTitle: sec.title, groupTitle: grp.title });
      }
    }
  }
  const pageByPath = new Map(allListedPages.map((p) => [p.path, p]));

  const desiredFiles = new Map();

  // 1. All 64 Tool pages.
  for (const p of allListedPages.filter((x) => x.type === 'tool')) {
    const abs = path.join(DOCS_DIR, p.path + '.md');
    const blocks = buildToolBlocks(p.path, clientCatalog, toolSettings, apiRoutes);
    const existing = fs.existsSync(abs) ? fs.readFileSync(abs, 'utf8').replace(/\r\n/g, '\n') : '';
    let next = existing;
    if (existing.includes('<!-- generated:glance -->') && existing.includes('<!-- generated:settings -->') && existing.includes('<!-- generated:api -->')) {
      next = replaceGeneratedBlock(next, 'glance', blocks.glance);
      next = replaceGeneratedBlock(next, 'settings', blocks.settings);
      next = replaceGeneratedBlock(next, 'api', blocks.api);
    } else {
      next = buildGeneratedToolPage(p, blocks);
    }
    desiredFiles.set(p.path, next);
  }

  // 2. All 14 API Reference pages.
  const routesByPage = new Map();
  for (const p of allListedPages.filter((x) => x.type === 'api')) {
    routesByPage.set(p.path, []);
  }
  for (const r of apiRoutes.routes) {
    const bucket = classifyApiRoute(r.path);
    if (!routesByPage.has(bucket)) routesByPage.set(bucket, []);
    routesByPage.get(bucket).push(r);
  }

  for (const p of allListedPages.filter((x) => x.type === 'api')) {
    const list = routesByPage.get(p.path) || [];
    const tableLines = [
      `Total endpoints in this group: **${list.length}** (from ${apiRoutes.total_routes} registered API bindings).`,
      '',
      '| Method | Path | Who may call it |',
      '| --- | --- | --- |',
      ...list.map((r) => `| \`${r.method}\` | \`${r.path}\` | ${cleanText(r.access)} |`),
    ].join('\n');

    const abs = path.join(DOCS_DIR, p.path + '.md');
    const existing = fs.existsSync(abs) ? fs.readFileSync(abs, 'utf8').replace(/\r\n/g, '\n') : '';
    let next;
    if (existing.includes('<!-- generated:endpoints -->')) {
      next = replaceGeneratedBlock(existing, 'endpoints', tableLines);
    } else {
      const ex = API_EXAMPLES[p.path];
      next = `---
title: ${p.title}
type: api
summary: ${p.summary}
---

## Endpoints

<!-- generated:endpoints -->
${tableLines}
<!-- /generated -->

## Fields

${ex ? ex.fields : 'All JSON request and response bodies use UTF-8 `application/json`. Create a token under **Account security**, **API tokens** with `api:read` for GET routes or `api:write` for mutating routes.'}

## Examples

${ex ? ex.examples : 'Pass your token in `Authorization: Bearer $ARS0N_TOKEN`. See [Get a token and make a call](./get-a-token-and-make-a-call.md) for cURL, Python, and JavaScript templates.'}

## Errors

- \`400 Bad Request\`: invalid field or path parameter.
- \`401 Unauthorized\`: missing, expired, or revoked session cookie or Bearer token.
- \`403 Forbidden\`: insufficient token scope (\`api:read\` vs \`api:write\`) or target access role.
- \`404 Not Found\`: target or resource ID does not exist or is not visible to your account.

See [Answers and errors](./answers-and-errors.md) for the complete status code table.
`;
    }
    desiredFiles.set(p.path, next);
  }

  // 3. AI Assistant Reference pages: agent-roles and assistant-tool-reference.
  {
    const p = pageByPath.get('assistants/agent-roles');
    const block = [
      `Total agent roles registered in \`docker/mcp-server/src/roles\`: **${mcpCatalog.total_roles}**.`,
      '',
      '| Role ID | Title | Pillar | Primary step | Targets | Mandate | Hand-offs |',
      '| --- | --- | --- | --- | --- | --- | --- |',
      ...mcpCatalog.roles.map(
        (r) =>
          `| \`${cleanText(r.id)}\` | ${cleanText(r.title)} | ${cleanText(r.pillar)} | \`${cleanText(r.primary_step)}\` | ${cleanText((r.scope_target_types || []).join(', ') || 'Any')} | ${cleanText(r.mandate)} | ${cleanText((r.handoff || []).join(', ') || '-')} |`
      ),
    ].join('\n');
    const abs = path.join(DOCS_DIR, p.path + '.md');
    const existing = fs.existsSync(abs) ? fs.readFileSync(abs, 'utf8').replace(/\r\n/g, '\n') : '';
    const next = existing.includes('<!-- generated:agent-roles -->')
      ? replaceGeneratedBlock(existing, 'agent-roles', block)
      : `---
title: ${p.title}
type: reference
summary: ${p.summary}
---

## The list

<!-- generated:agent-roles -->
${block}
<!-- /generated -->

## Notes

Agent roles are advisory hunt mandates stored in version control so every install shares the same role definitions. Use \`manage_agent_roles\` to list, claim, hand off, or release a role during multi-agent hunts.

## Related pages

- [Assistant tool reference](./assistant-tool-reference.md)
- [Goals and the goal gate](./goals-and-the-goal-gate.md)
- [What an assistant can do](./what-an-assistant-can-do.md)
`;
    desiredFiles.set(p.path, next);
  }

  {
    const p = pageByPath.get('assistants/assistant-tool-reference');
    const block = [
      `Total MCP tools registered by \`createServer()\`: **${mcpCatalog.total_tools}**.`,
      '',
      '| Tool | Inputs | Summary |',
      '| --- | --- | --- |',
      ...mcpCatalog.tools.map(
        (t) =>
          `| \`${cleanText(t.name)}\` | ${t.inputs.length ? t.inputs.map((i) => `\`${cleanText(i)}\``).join(', ') : '-'} | ${cleanText(t.summary)} |`
      ),
    ].join('\n');
    const abs = path.join(DOCS_DIR, p.path + '.md');
    const existing = fs.existsSync(abs) ? fs.readFileSync(abs, 'utf8').replace(/\r\n/g, '\n') : '';
    const next = existing.includes('<!-- generated:mcp-tools -->')
      ? replaceGeneratedBlock(existing, 'mcp-tools', block)
      : `---
title: ${p.title}
type: reference
summary: ${p.summary}
---

## The list

<!-- generated:mcp-tools -->
${block}
<!-- /generated -->

## Notes

Every MCP call is authenticated and checked against your token scopes (\`mcp:read\`, \`mcp:hunt\`, \`mcp:secrets\`) and target ACLs. Active hunting tools also enforce the operator goal gate.

## Related pages

- [Connect Claude Code](./connect-claude-code.md)
- [Choose what it may do](./choose-what-it-may-do.md)
- [Agent roles](./agent-roles.md)
`;
    desiredFiles.set(p.path, next);
  }

  // 4. Settings Reference pages (7) + Lists Reference pages (2).
  const settingsPages = {
    'reference/rate-limits': {
      marker: 'rate-limits',
      table: [
        '| Tool | Setting key | Default | Min | Max | Step | What it controls |',
        '| --- | --- | --- | --- | --- | --- | --- |',
        ...clientCatalog.rate_limits.map(
          (rl) =>
            `| ${cleanText(rl.label)} | \`${rl.key}_rate_limit\` | \`${rl.defaultValue}\` | \`${rl.min}\` | \`${rl.max}\` | \`${rl.step}\` | ${cleanText(rl.desc)} |`
        ),
      ].join('\n'),
      notes: "These values count for every new scan. A rate you type in the tool's own **Configure** window wins, then the **Rate limit** of the target under **Engagement rules**, then the slider. Amass, Subfinder and ShuffleDNS do not use the rate of the target, because they ask name servers and other services. GAU, CTL, CeWL, GoSpider, Subdomainizer and the passive sources have no option for a rate.",
      related: '- [Slow down or speed up](../guides/slow-down-or-speed-up.md)\n- [Find your error message](../fix/find-your-error-message.md)',
    },
    'reference/custom-http': {
      marker: 'custom-http',
      table: [
        '| Setting | Key | Default | What it does |',
        '| --- | --- | --- | --- |',
        `| Custom User-Agent | \`custom_user_agent\` | \`${clientCatalog.default_settings.custom_user_agent || 'Empty (tool default)'}\` | The User-Agent of every request to your targets. |`,
        `| Custom HTTP header | \`custom_header\` | \`${clientCatalog.default_settings.custom_header || 'Empty'}\` | A header added to every request to your targets, for example \`X-Bug-Bounty: your-handle\`. |`,
      ].join('\n'),
      notes: 'Many bug bounty programs ask for a header or User-Agent that names you. Leave both empty to let each tool send its own default.',
      related: '- [Send your own headers](../guides/send-your-own-headers.md)\n- [Test only what you may](../start/test-only-what-you-may.md)',
    },
    'reference/api-keys': {
      marker: 'api-keys',
      table: [
        '| Provider | Category | Store | Fields | Tools using it |',
        '| --- | --- | --- | --- | --- |',
        ...clientCatalog.key_providers.map((kp) => {
          const fields = (kp.fields || []).map((f) => (typeof f === 'string' ? f : f.label || f.key)).join(', ') || 'API key';
          const tools = (kp.tools || []).join(', ') || 'AI / Integrations';
          return `| ${cleanText(kp.name)} | ${cleanText(kp.category)} | \`${cleanText(kp.store)}\` | ${cleanText(fields)} | ${cleanText(tools)} |`;
        }),
      ].join('\n'),
      notes: 'All saved keys are encrypted at rest with AES-256-GCM using `ARS0N_MASTER_KEY`. After saving, only the key name is shown in the UI.',
      related: '- [How secrets are stored](../security/how-secrets-are-stored.md)\n- [Root domains (API key)](../workflows/company/root-domains-api-key.md)',
    },
    'reference/integrations': {
      marker: 'integrations',
      table: [
        '| Setting | Key | Default | What it does |',
        '| --- | --- | --- | --- |',
        `| Burp proxy IP | \`burp_proxy_ip\` | \`${clientCatalog.default_settings.burp_proxy_ip}\` | Host or IP where Burp Suite proxy listens. |`,
        `| Burp proxy port | \`burp_proxy_port\` | \`${clientCatalog.default_settings.burp_proxy_port}\` | Port for Burp Suite proxy listener. |`,
        `| Burp REST API IP | \`burp_api_ip\` | \`${clientCatalog.default_settings.burp_api_ip}\` | Host or IP for Burp Suite REST API. |`,
        `| Burp REST API port | \`burp_api_port\` | \`${clientCatalog.default_settings.burp_api_port}\` | Port for Burp Suite REST API. |`,
        `| Burp API key | \`burp_api_key\` | \`Empty\` | Encrypted API key authenticating requests sent to Burp. |`,
      ].join('\n'),
      notes: 'Use the **Tools** page (`#/tools`) to populate Burp Suite with URL lists or OpenAPI specs, and use **Import scope** to import HackerOne programs.',
      related: '- [Send URLs or an API file to Burp](../guides/send-urls-or-an-api-file-to-burp.md)\n- [Import a scope from HackerOne or a CSV file](../guides/import-a-scope-from-hackerone-or-a-csv-file.md)',
    },
    'reference/oob-and-webhooks': {
      marker: 'oob-webhooks',
      table: [
        '| Endpoint | Method | Access | Purpose |',
        '| --- | --- | --- | --- |',
        ...apiRoutes.routes
          .filter((r) => /oob|webhook/i.test(r.path))
          .map((r) => `| \`${r.path}\` | \`${r.method}\` | ${cleanText(r.access)} | Manage global OOB webhook receiver and callback polling. |`),
      ].join('\n'),
      notes: 'The global OOB webhook setting in **Settings, OOB and webhooks** is inherited by blind SSRF and out-of-band scanners (such as REcollapse and Nuclei DAST) across targets.',
      related: '- [Catch out-of-band callbacks](../guides/catch-out-of-band-callbacks.md)\n- [Server-side request forgery](../workflows/url/redirect-ssrf.md)',
    },
    'reference/mcp-server': {
      marker: 'mcp-server-settings',
      table: [
        '| Item | Value | Notes |',
        '| --- | --- | --- |',
        '| Streamable HTTP endpoint | `http://127.0.0.1:3001/mcp` | Primary MCP transport for modern assistants. |',
        '| Legacy SSE endpoint | `http://127.0.0.1:3001/sse` | Optional transport controlled by `MCP_ENABLE_LEGACY_SSE`. |',
        `| Registered MCP tools | **${mcpCatalog.total_tools}** | Includes \`search_docs\` and \`read_docs\`. |`,
        `| Registered agent roles | **${mcpCatalog.total_roles}** | Managed via \`manage_agent_roles\`. |`,
        '| Required authentication | Bearer token or OAuth 2.1 | Enforced by `docker/mcp-server/src/security.js` on every request. |',
      ].join('\n'),
      notes: 'Create scoped API tokens (`mcp:read`, `mcp:hunt`, `mcp:secrets`) under **Account security**, **API tokens**.',
      related: '- [Connect Claude Code](../assistants/connect-claude-code.md)\n- [Choose what it may do](../assistants/choose-what-it-may-do.md)',
    },
    'reference/data': {
      marker: 'data-settings',
      table: [
        '| Endpoint | Method | Access | Purpose |',
        '| --- | --- | --- | --- |',
        ...apiRoutes.routes
          .filter((r) => /database-(export|import)|bundle/i.test(r.path))
          .map((r) => `| \`${r.path}\` | \`${r.method}\` | ${cleanText(r.access)} | Export or import portable \`.rs0n\` bundles (admin only). |`),
      ].join('\n'),
      notes: 'Only admins can export or import full `.rs0n` database bundles. Exports leave out secrets by default unless explicitly opted in during export.',
      related: '- [Export your data](../guides/export-your-data.md)\n- [Import a .rs0n file](../guides/import-a-rs0n-file.md)\n- [Back up](../run/back-up.md)',
    },
    'reference/environment-variables': {
      marker: 'env-vars',
      table: [
        `Total environment variables declared across the Compose files: **${compose.envVars.length}**.`,
        '',
        '| Variable | Default | Compose files | What it changes |',
        '| --- | --- | --- | --- |',
        ...compose.envVars.map(
          (v) =>
            `| \`${v.name}\` | ${v.defaultVal ? `\`${cleanText(v.defaultVal)}\`` : 'None / required when used'} | ${Array.from(v.files).sort().map((f) => `\`${f}\``).join(', ')} | ${cleanText(ENV_DESCRIPTIONS[v.name] || 'Runtime configuration variable read by the Compose stack.')} |`
        ),
      ].join('\n'),
      notes: 'Set production secrets in `.env` or Docker secrets rather than editing `docker-compose.yml` directly.',
      related: '- [Run it on a server](../run/run-it-on-a-server.md)\n- [Harden a server](../security/harden-a-server.md)',
    },
    'reference/containers-ports-and-volumes': {
      marker: 'containers',
      table: [
        `Total services defined in \`docker-compose.yml\`: **${compose.services.length}**. Named volumes: **${compose.volumes.length}** (${compose.volumes.map((v) => `\`${v}\``).join(', ')}).`,
        '',
        '| Service | Published ports | Networks | Profiles | Volumes |',
        '| --- | --- | --- | --- | --- |',
        ...compose.services.map((s) => {
          const ports = s.ports.size ? Array.from(s.ports).map((x) => `\`${cleanText(x)}\``).join(', ') : '-';
          const nets = s.networks.size ? Array.from(s.networks).join(', ') : '-';
          const profs = s.profiles.size ? Array.from(s.profiles).join(', ') : 'default';
          const vols = s.volumes.size ? Array.from(s.volumes).map((x) => `\`${cleanText(x)}\``).join(', ') : '-';
          return `| \`${s.name}\` | ${ports} | ${nets} | ${profs} | ${vols} |`;
        }),
      ].join('\n'),
      notes: 'Only `nginx` (port 80, or `ARS0N_HTTP_PORT`) and `mcp-server` (loopback `127.0.0.1:3001`, or `ARS0N_MCP_PORT`) publish host ports in the default local stack. All scanner containers stay on isolated Docker networks.',
      related: '- [How it is built](../run/how-it-is-built.md)\n- [Use less memory](../run/use-less-memory.md)\n- [How scanners are kept apart](../security/how-scanners-are-kept-apart.md)',
    },
  };

  for (const [docPath, cfg] of Object.entries(settingsPages)) {
    const p = pageByPath.get(docPath);
    if (!p) continue;
    const abs = path.join(DOCS_DIR, docPath + '.md');
    const existing = fs.existsSync(abs) ? fs.readFileSync(abs, 'utf8').replace(/\r\n/g, '\n') : '';
    const next = existing.includes(`<!-- generated:${cfg.marker} -->`)
      ? replaceGeneratedBlock(existing, cfg.marker, cfg.table)
      : `---
title: ${p.title}
type: reference
summary: ${p.summary}
---

## The list

<!-- generated:${cfg.marker} -->
${cfg.table}
<!-- /generated -->

## Notes

${cfg.notes}

## Related pages

${cfg.related}
`;
    desiredFiles.set(docPath, next);
  }

  // Apply writes OR run full --check verification.
  const failures = [];
  let updatedCount = 0;

  for (const [docPath, expected] of desiredFiles.entries()) {
    const abs = path.join(DOCS_DIR, docPath + '.md');
    const normExpected = expected.replace(/\r\n/g, '\n');
    const current = fs.existsSync(abs) ? fs.readFileSync(abs, 'utf8').replace(/\r\n/g, '\n') : '';
    if (current !== normExpected) {
      if (CHECK) {
        failures.push(`Generated page out of date: server/docs/${docPath}.md (run node scripts/gen-docs.mjs)`);
      } else {
        fs.mkdirSync(path.dirname(abs), { recursive: true });
        fs.writeFileSync(abs, normExpected, 'utf8');
        updatedCount++;
      }
    }
  }

  if (!CHECK) {
    console.log(`Updated ${updatedCount} generated documentation files (${desiredFiles.size} managed).`);
    return;
  }

  // ---- CHECK MODE INVARIANTS ----
  // 1. Collect all markdown files under server/docs/ (excluding _data/).
  const diskPages = new Set();
  const diskLessons = new Set();
  const diskImages = new Set();
  const headingsByPath = new Map();

  function walk(dir, relBase = '') {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const abs = path.join(dir, ent.name);
      const rel = relBase ? `${relBase}/${ent.name}` : ent.name;
      if (ent.isDirectory()) {
        if (rel === '_data') continue;
        walk(abs, rel);
      } else if (rel.startsWith('images/')) {
        if (/\.(png|webp)$/i.test(ent.name)) diskImages.add(ent.name);
      } else if (ent.name.endsWith('.md')) {
        const key = rel.slice(0, -3);
        const raw = fs.readFileSync(abs, 'utf8').replace(/\r\n/g, '\n');
        if (raw.includes('\u2014') || raw.includes('\u2013')) {
          failures.push(`Disallowed em/en dash found in server/docs/${rel}`);
        }
        const { body } = parseFrontmatter(raw);
        if (body.trim().length < 20) {
          failures.push(`Empty or near-empty documentation page: server/docs/${rel}`);
        }
        headingsByPath.set(key, extractHeadings(body));
        if (key.startsWith('lessons/')) diskLessons.add(key);
        else diskPages.add(key);
      }
    }
  }
  walk(DOCS_DIR);

  // Check JSON files in server/docs/ for em/en dashes.
  for (const jf of ['contents.json', '_data/errors.json']) {
    const raw = fs.readFileSync(path.join(DOCS_DIR, jf), 'utf8');
    if (raw.includes('\u2014') || raw.includes('\u2013')) {
      failures.push(`Disallowed em/en dash found in server/docs/${jf}`);
    }
  }

  // 2. Coverage: contents.json <-> diskPages, every workflow step, every client tool.
  for (const p of allListedPages) {
    if (!diskPages.has(p.path)) {
      failures.push(`Listed in contents.json but missing on disk: server/docs/${p.path}.md`);
    }
  }
  for (const dp of diskPages) {
    if (!pageByPath.has(dp)) {
      failures.push(`On disk under server/docs/${dp}.md but missing from contents.json`);
    }
  }
  for (const wf of clientCatalog.workflows) {
    for (const s of wf.sections) {
      const expectedPath = `workflows/${wf.workflow}/${s.id}`;
      if (!diskPages.has(expectedPath)) {
        failures.push(`Workflow step ${wf.workflow}/${s.id} has no doc page at server/docs/${expectedPath}.md`);
      }
    }
  }
  for (const t of clientCatalog.tools) {
    if (!t.docPath || (!diskPages.has(t.docPath) && !diskLessons.has(t.docPath))) {
      failures.push(`Tool ${t.id} maps to missing doc page: ${t.docPath}`);
    }
  }

  // 3. Every scanErrors.js fix id exists in _data/errors.json.
  const errorIdSet = new Set(errors.map((e) => e.id));
  for (const fixId of clientCatalog.scan_error_fix_ids || []) {
    if (!errorIdSet.has(fixId)) {
      failures.push(`scanErrors.js references fix id "${fixId}" missing from server/docs/_data/errors.json`);
    }
  }

  // 4. Every relative .md link, #heading anchor, and image resolves!
  const allDocKeys = [...diskPages, ...diskLessons];
  for (const key of allDocKeys) {
    const abs = path.join(DOCS_DIR, key + '.md');
    const raw = fs.readFileSync(abs, 'utf8').replace(/\r\n/g, '\n');
    const { body } = parseFrontmatter(raw);
    const lines = body.split('\n');
    let inCode = false;
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (line.trim().startsWith('```')) {
        inCode = !inCode;
        continue;
      }
      if (inCode) continue;
      // Strip inline code spans before scanning links/images.
      const stripped = line.replace(/`[^`]+`/g, '');
      for (const m of stripped.matchAll(/!\[[^\]]*\]\(([^)\s]+)\)/g)) {
        const target = m[1];
        if (/^https?:\/\//i.test(target)) continue;
        const clean = target.replace(/^(\.\.\/)+/, '').replace(/^\.\//, '').replace(/^images\//, '');
        if (!diskImages.has(clean)) {
          failures.push(`Broken image in server/docs/${key}.md:${i + 1}: ${target}`);
        }
      }
      for (const m of stripped.matchAll(/(?<!!)\[[^\]]+\]\(([^)\s]+)\)/g)) {
        const target = m[1];
        if (/^(https?:|mailto:|#\/)/i.test(target)) continue;
        const [filePart, hashPart] = target.split('#');
        let resolvedKey = key;
        if (filePart) {
          if (!filePart.endsWith('.md')) continue;
          const baseDir = path.posix.dirname(key);
          const joined = path.posix.normalize(baseDir === '.' ? filePart : `${baseDir}/${filePart}`);
          resolvedKey = joined.replace(/\.md$/, '');
          if (!headingsByPath.has(resolvedKey)) {
            failures.push(`Broken link in server/docs/${key}.md:${i + 1}: ${target} (resolved to ${resolvedKey})`);
            continue;
          }
        }
        if (hashPart) {
          const targetHeadings = headingsByPath.get(resolvedKey);
          if (!targetHeadings || !targetHeadings.has(hashPart)) {
            failures.push(`Broken heading anchor in server/docs/${key}.md:${i + 1}: ${target}`);
          }
        }
      }
    }
  }

  if (failures.length > 0) {
    console.error(`gen-docs --check FAILED (${failures.length} issue(s)):`);
    for (const f of failures.slice(0, 50)) console.error(`  - ${f}`);
    if (failures.length > 50) console.error(`  ... and ${failures.length - 50} more`);
    process.exit(1);
  }
  console.log(`gen-docs --check PASSED (${diskPages.size} pages, ${diskLessons.size} lessons, ${diskImages.size} images, ${errors.length} error rules, 0 dashes, 0 broken links).`);
}

main();
