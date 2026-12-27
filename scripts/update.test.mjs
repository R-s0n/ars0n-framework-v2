// Tests update.sh and update.ps1 with made-up tags, a local git repository and a fake docker.
// Nothing here talks to GitHub or to Docker. Run: node --test scripts/update.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const REPO_URL = 'https://github.com/R-s0n/ars0n-framework-v2.git';

const gitBash = 'C:\\Program Files\\Git\\bin\\bash.exe';
const bash = fs.existsSync(gitBash) ? gitBash : 'bash';
const powershell = ['pwsh', 'powershell'].find(
  (bin) => spawnSync(bin, ['-NoProfile', '-Command', 'exit 0']).status === 0
);
const noPowershell = powershell ? false : 'PowerShell is not installed';

const psFile = (file) => [powershell, ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', file]];

// [published tags, installed version, version to update to ('' means already up to date)]
const CASES = [
  [['beta-0.1.2'], '', ''],
  [['beta-0.1.2', 'v2.0.0-beta.1'], '', 'v2.0.0-beta.1'],
  [['beta-0.1.2', 'pre-alpha', 'v1.9.0', 'v2.0.0-beta.1'], 'v2.0.0-beta.1', ''],
  [['v2.0.0-beta.9', 'v2.0.0-beta.10', 'v2.0.0-beta.2'], 'v2.0.0-beta.9', 'v2.0.0-beta.10'],
  [['v2.0.0-rc.1', 'v2.0.0', 'v2.0.0-beta.3'], 'v2.0.0-rc.1', 'v2.0.0'],
  // rc.1 was the number of the main branch before the first release and was never published.
  [['v2.0.0-beta.1'], 'v2.0.0-rc.1', 'v2.0.0-beta.1'],
  [['v2.0.0-beta.1', 'v2.0.0-rc.1'], 'v2.0.0-rc.1', ''],
  [['v2.0.0-beta.1'], 'v2.0.0-rc.2', ''],
  [['v2.0.0-rc.1'], 'v2.0.0', ''],
  [['v2.9.0', 'v2.10.0', 'v2.10.0-rc.1'], 'v2.9.0', 'v2.10.0'],
  [['v2.0.0-beta.1', 'v2.1.0-test', 'v3', 'v2.0.0;id'], 'v2.0.0-beta.1', ''],
];

function choices(run) {
  for (const [tags, current, want] of CASES) {
    assert.equal(run(tags, current), want, `tags ${tags.join(' ')} with ${current || 'beta-0.1'} installed`);
  }
}

test('update.sh picks the newest v2 version and never an older one', () => {
  choices((tags, current) =>
    execFileSync(
      bash,
      ['-c', 'source ./update.sh; t=$(printf "%s\\n" "${@:2}" | newest_tag); if is_newer "$t" "$1"; then printf %s "$t"; fi', '_', current, ...tags],
      { cwd: root, encoding: 'utf8' }
    )
  );
});

test('update.ps1 picks the newest v2 version and never an older one', { skip: noPowershell }, () => {
  const list = (tags) => tags.map((t) => `'${t}'`).join(',');
  const script = CASES.map(
    ([tags, current]) => `$t = Get-NewestTag @(${list(tags)}); if (Test-Newer $t '${current}') { "[$t]" } else { '[]' }`
  ).join('\n');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ars0n-update-'));
  const file = path.join(dir, 'choose.ps1');
  fs.writeFileSync(file, `. '${path.join(root, 'update.ps1')}'\n${script}\n`);
  const lines = execFileSync(...psFile(file), { encoding: 'utf8' }).trim().split(/\r?\n/);
  fs.rmSync(dir, { recursive: true });
  choices((tags, current) => lines[CASES.findIndex((c) => c[0] === tags && c[1] === current)].slice(1, -1));
});

// The fake docker writes down each call and answers from FAKE_* variables.
const FAKE_DOCKER = `
import fs from 'node:fs';
const args = process.argv.slice(2);
const line = args.join(' ');
fs.appendFileSync(process.env.FAKE_LOG, line + '\\n');
const e = process.env;
const say = (s) => console.log(s);
if (line.startsWith('inspect') && line.includes('config_files')) say(e.FAKE_FILES || '');
else if (line.startsWith('inspect') && line.includes('json .Config.Labels')) say(JSON.stringify({ 'com.docker.compose.project.config_files': e.FAKE_FILES || '' }));
else if (line.startsWith('inspect') && line.includes('json .Mounts')) say(JSON.stringify([{ Type: 'volume', Name: 'ars0n-framework-v2_postgres_data', Destination: '/var/lib/postgresql' }]));
else if (line.startsWith('inspect')) say('ars0n-framework-v2_postgres_data');
else if (line.includes('SHOW server_version_num')) say(e.FAKE_PG || '180006');
else if (args[0] === 'ps') say(line.includes('volume=') ? '' : 'ars0n-framework-v2-db-1');
else if (args[0] === 'cp') { if (!args[2].includes('-db-1:')) fs.writeFileSync(args[2], 'dump'); }
else if (line === 'compose config --quiet') fs.appendFileSync(process.env.FAKE_LOG, \`COMPOSE_FILE=\${e.COMPOSE_FILE || ''}\\n\`);
else if (line === 'compose config --services') say(e.FAKE_SERVICES || 'api\\ndb');
else if (line === 'compose config --images') say(e.FAKE_IMAGES || 'ars0n-framework-v2-api');
`;

// Builds a repository with an old beta tag and a v2 tag, checks out one of them, and runs the updater.
function update(shell, { from, breakTarget = false, env = {}, dotenv = '' }) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ars0n-update-'));
  const remote = path.join(dir, 'remote');
  const install = path.join(dir, 'ars0n-framework-v2');
  const bin = path.join(dir, 'bin');
  fs.mkdirSync(remote);
  fs.mkdirSync(bin);
  const git = (cwd, ...args) =>
    execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@localhost', '-c', 'core.autocrlf=false', ...args], { cwd, stdio: 'pipe' });
  const put = (cwd, files) => {
    for (const [name, text] of Object.entries(files)) fs.writeFileSync(path.join(cwd, name), text);
  };
  git(remote, 'init', '--quiet');
  put(remote, { 'docker-compose.yml': 'services: {}\n# old\n', 'docker-compose.ghcr.yml': 'services: {}\n' });
  git(remote, 'add', '.');
  git(remote, 'commit', '--quiet', '-m', 'beta');
  git(remote, 'tag', 'beta-0.1.2');
  put(remote, {
    'docker-compose.yml': 'services:\n  db:\n    image: postgres:18.6-trixie\n',
    'build.sh': 'echo BUILD >> "$FAKE_LOG"\n',
    'build.ps1': 'Add-Content $env:FAKE_LOG BUILD\n$global:LASTEXITCODE = 0\n',
    ...(breakTarget ? {} : { VERSION: '2.0.0-beta.1\n' }),
  });
  git(remote, 'add', '.');
  git(remote, 'commit', '--quiet', '-m', 'v2');
  git(remote, 'tag', '-a', 'v2.0.0-beta.1', '-m', 'v2');
  git(dir, 'clone', '--quiet', remote, install);
  git(install, 'checkout', '--quiet', from);

  put(bin, {
    'fake.mjs': FAKE_DOCKER,
    docker: `#!/bin/sh\nexec node "${path.join(bin, 'fake.mjs').replaceAll('\\', '/')}" "$@"\n`,
    'docker.cmd': `@node "${path.join(bin, 'fake.mjs')}" %*\r\n`,
    sleep: '#!/bin/sh\n',
  });
  fs.chmodSync(path.join(bin, 'docker'), 0o755);
  fs.chmodSync(path.join(bin, 'sleep'), 0o755);
  if (dotenv) put(install, { '.env': dotenv });
  const log = path.join(dir, 'docker.log');
  fs.writeFileSync(log, '');

  const script = path.join(install, shell === 'bash' ? 'update-v2.sh' : 'update-v2.ps1');
  fs.copyFileSync(path.join(root, shell === 'bash' ? 'update.sh' : 'update.ps1'), script);
  const [cmd, args] = shell === 'bash' ? [bash, [script.replaceAll('\\', '/')]] : psFile(script);
  const pathKey = Object.keys(process.env).find((k) => k.toUpperCase() === 'PATH');
  const run = spawnSync(cmd, args, {
    cwd: install,
    input: 'y\n',
    encoding: 'utf8',
    env: {
      ...process.env,
      [pathKey]: bin + path.delimiter + process.env[pathKey],
      GIT_CONFIG_COUNT: '1',
      GIT_CONFIG_KEY_0: `url.${remote.replaceAll('\\', '/')}.insteadOf`,
      GIT_CONFIG_VALUE_0: REPO_URL,
      FAKE_LOG: log,
      ...env,
    },
  });
  const result = {
    code: run.status,
    out: run.stdout + run.stderr,
    calls: fs.readFileSync(log, 'utf8').split(/\r?\n/).filter(Boolean),
    version: fs.existsSync(path.join(install, 'VERSION')) ? fs.readFileSync(path.join(install, 'VERSION'), 'utf8').trim() : '',
    backups: fs
      .readdirSync(install)
      .filter((n) => n.startsWith('.ars0n-backup-'))
      .flatMap((n) => fs.readdirSync(path.join(install, n))),
  };
  fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
  return result;
}

const touched = (r) => r.calls.filter((c) => c === 'BUILD' || / (down|up|pull)\b/.test(` ${c}`));

for (const shell of ['bash', 'powershell']) {
  const options = { skip: shell === 'powershell' && noPowershell };

  test(`${shell}: a beta install is backed up, stopped, moved to v2 and built`, options, () => {
    const r = update(shell, { from: 'beta-0.1.2' });
    assert.equal(r.code, 0, r.out);
    assert.equal(r.version, '2.0.0-beta.1');
    assert.deepEqual(touched(r), ['compose --profile * down', 'BUILD'], r.calls.join('\n'));
    assert.ok(r.backups.includes('ars0n-pre-update.dump'), 'no database backup');
  });

  test(`${shell}: an install that is up to date is left alone`, options, () => {
    const r = update(shell, { from: 'v2.0.0-beta.1' });
    assert.equal(r.code, 0, r.out);
    assert.match(r.out, /Already up to date/);
    assert.deepEqual(touched(r), []);
  });

  test(`${shell}: a version without a VERSION file is refused before anything stops`, options, () => {
    const r = update(shell, { from: 'beta-0.1.2', breakTarget: true });
    assert.equal(r.code, 1, r.out);
    assert.match(r.out, /has no VERSION file/);
    assert.deepEqual(touched(r), []);
  });

  test(`${shell}: ready-made images are pulled, not built`, options, () => {
    const r = update(shell, {
      from: 'beta-0.1.2',
      env: { FAKE_IMAGES: 'ghcr.io/r-s0n/ars0n-framework-v2-api:latest' },
    });
    assert.equal(r.code, 0, r.out);
    assert.deepEqual(touched(r), ['compose --profile * down', 'compose --profile * pull', 'compose up -d']);
  });

  test(`${shell}: the compose files the app was started with are used again`, options, () => {
    for (const [files, want] of [
      ['/old/place/docker-compose.yml', ''],
      ['/old/place/docker-compose.yml,/old/place/docker-compose.ghcr.yml', 'docker-compose.yml,docker-compose.ghcr.yml'],
    ]) {
      const r = update(shell, { from: 'beta-0.1.2', env: { FAKE_FILES: files } });
      assert.equal(r.code, 0, r.out);
      assert.ok(r.calls.includes(`COMPOSE_FILE=${want}`), r.calls.join('\n'));
    }
  });

  test(`${shell}: a server is not updated with the local compose file`, options, () => {
    const r = update(shell, { from: 'beta-0.1.2', dotenv: 'ARS0N_DOMAIN=example.com\n' });
    assert.equal(r.code, 1, r.out);
    assert.match(r.out, /looks like a server/);
    assert.deepEqual(touched(r), []);
  });

  for (const major of ['16', '19']) {
    test(`${shell}: a PostgreSQL ${major} database is moved before the app is built and started`, options, () => {
      const r = update(shell, { from: 'beta-0.1.2', env: { FAKE_PG: `${major}0004` } });
      assert.equal(r.code, 0, r.out);
      assert.ok(r.backups.includes(`ars0n-pg${major}.sql`), 'no plain SQL dump');
      const at = (part) => r.calls.findIndex((c) => c.includes(part));
      const order = ['stop ars0n-framework-v2-api-1', 'pg_dump', '--profile * down', `old-postgres-${major}`, 'up -d --wait db', '/tmp/restore.sql', 'BUILD'].map(at);
      assert.ok(order.every((n, i) => n > (i ? order[i - 1] : -1)), `${order}\n${r.calls.join('\n')}`);
    });
  }
}
