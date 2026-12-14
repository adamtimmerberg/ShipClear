// ShipClear test suite. Zero dependencies: copies each fixture into a temp
// git repo (renaming the `dot-` prefix to a real dot — see tests/fixtures),
// commits it, runs the gate, and asserts on the findings.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { runGate } from '../cli/lib/checks.js';
import { REGISTRY } from '../cli/lib/registry.js';
import { applyFixes, resetHistory, upgradeSummary } from '../cli/lib/fix.js';
import { verdictOf, renderMarkdown, renderTerminal, VERDICT_TEXT, EXPLAIN, banner, checkLine, checksHeading, tallyLine, nextSteps, DISCLAIMER, SEMANTIC_CHECKS, SEMANTIC_REPORT_STEP } from '../cli/lib/report.js';
import { findSecrets, looksPlaceholder, personalPaths } from '../cli/lib/patterns.js';
import { githubSlug, badgeMarkdown, withBadge, workflowYaml, installBadge, WORKFLOW_REL, MIN_CLI_VERSION, defaultBranch, badgeBranchIn } from '../cli/lib/badge.js';
import { runProbe, normalizeBase } from '../cli/lib/probe.js';
import { runInfraChecks } from '../cli/lib/infra.js';
import { isSkippedPath } from '../cli/lib/scan.js';
import { parseAudit, parsePlanLines } from '../cli/lib/audit.js';

const here = path.dirname(fileURLToPath(import.meta.url));
let passed = 0;
const failures = [];

function check(name, condition, detail = '') {
  if (condition) {
    passed++;
    console.log(`  ✔ ${name}`);
  } else {
    failures.push(name);
    console.error(`  ✘ ${name}${detail ? ` — ${detail}` : ''}`);
  }
}

function copyFixture(src, dest) {
  fs.mkdirSync(dest, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    // Two mechanical renames, both so a fixture file can be a thing our own
    // repo must not contain. `dot-` → `.` keeps fixture dotfiles from being
    // matched by our .gitignore/.shipclearignore (see the gotcha page); the
    // `.fixture` suffix is stripped so a fixture can be a real private key
    // or secrets file in the temp repo without this repo tracking one. The
    // committed-key-files check reads the unfiltered tracked list now, and it
    // is right to: a tracked .pem is a tracked .pem, fixture or not.
    let name = entry.name.startsWith('dot-') ? '.' + entry.name.slice(4) : entry.name;
    if (name.endsWith('.fixture')) name = name.slice(0, -'.fixture'.length);
    const from = path.join(src, entry.name);
    const to = path.join(dest, name);
    if (entry.isDirectory()) copyFixture(from, to);
    else fs.copyFileSync(from, to);
  }
}

function makeRepo(fixture) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipclear-test-'));
  copyFixture(path.join(here, 'fixtures', fixture), dir);
  const git = (...args) =>
    execFileSync('git', ['-c', 'user.email=tests@shipclear.local', '-c', 'user.name=ShipClear Tests',
      '-c', 'commit.gpgsign=false', ...args], { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'] });
  git('init', '-q', '-b', 'main');
  git('add', '-A', '-f');
  git('commit', '-q', '-m', 'fixture');
  return dir;
}

// Test vectors are concatenated at runtime so no secret-shaped literal ever
// exists in this file — otherwise ShipClear's own gate would (correctly!)
// flag it.
const FAKE_ANTHROPIC_KEY = 'sk-ant-' + 'FAKE12345678901234567890123456';
// Same reason, for the personal-path rule: a literal `/home/<name>` in this
// file is a finding against ShipClear's own repo.
const HOME = '/ho' + 'me';

// --- unit: pattern behavior ---
console.log('\npatterns');
{
  const hits = findSecrets(`const k = "${FAKE_ANTHROPIC_KEY}";`);
  check('detects Anthropic key shape', hits.some((h) => h.patternId === 'anthropic-api-key'));
  check('overlapping match deduplicated (not also reported as OpenAI)',
    !hits.some((h) => h.patternId === 'openai-api-key'));

  check('placeholder values are recognized', looksPlaceholder('your-api-key-here'));
  check('generic matcher ignores placeholders',
    findSecrets('apiKey = "your-api-key-here-12345"').length === 0);
  check('generic matcher catches realistic values',
    findSecrets('apiKey = "q7x9' + 'Zk2pLm4vRn8tWc3y"').some((h) => h.patternId === 'generic-secret'));
  check('env var usage is not a finding', findSecrets('const key = process.env.API_KEY;').length === 0);
}

// --- unit: provider pattern vectors (every pattern proven, per CONTRIBUTING) ---
console.log('\nprovider vectors');
{
  // [patternId, vector] — all fakes assembled at runtime.
  const vectors = [
    ['aws-access-key', 'AKIA' + 'IOSFODNN7EXAMPLE'],
    ['stripe-live-key', 'sk_live_' + 'FAKEFAKEFAKEFAKEFAKE'],
    ['openrouter-api-key', 'sk-or-v1-' + 'ab12'.repeat(16)],
    ['openai-api-key', 'sk-proj-' + 'FAKE'.repeat(10)],
    ['github-token', 'ghp_' + 'A1b2C3'.repeat(6)],
    ['google-api-key', 'AIza' + 'FAKE0'.repeat(7)],
    ['slack-token', 'xoxb-' + '123456789-FAKEFAKE'],
    ['sendgrid-api-key', 'SG.' + 'a'.repeat(22) + '.' + 'b'.repeat(43)],
    ['npm-token', 'npm_' + 'a1B2'.repeat(9)],
    ['huggingface-token', 'hf_' + 'aB3d'.repeat(8) + 'aB'],
    ['digitalocean-token', 'dop_v1_' + 'ab12'.repeat(16)],
    ['groq-api-key', 'gsk_' + 'FAKE'.repeat(6)],
    ['xai-api-key', 'xai-' + 'FAKE'.repeat(6)],
    ['azure-account-key', 'AccountKey=' + 'Ab1+'.repeat(11) + '=='],
    // Header *plus* a body: a bare header is documentation, and is covered by
    // its own test below.
    ['private-key-block', '-----BEGIN ' + 'PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\n-----END PRIVATE KEY-----'],
    ['connection-string', 'postgres://app:' + 'hunter2secret9@db.host/x'],
  ];
  for (const [id, vector] of vectors) {
    check(`detects ${id}`, findSecrets(`x = "${vector}"`, { includeGeneric: false })
      .some((h) => h.patternId === id));
  }
  // Supabase service-role JWT: payload decodes to role=service_role.
  const b64url = (s) => Buffer.from(s).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const srJwt = [b64url('{"alg":"HS256"}'), b64url('{"role":"service_role"}'), 'FAKESIGNATUREFAKE'].join('.');
  const anonJwt = [b64url('{"alg":"HS256"}'), b64url('{"role":"anon"}'), 'FAKESIGNATUREFAKE'].join('.');
  check('detects supabase service-role JWT',
    findSecrets(srJwt, { includeGeneric: false }).some((h) => h.patternId === 'supabase-service-role'));
  check('ignores supabase anon JWT (public by design)',
    findSecrets(anonJwt, { includeGeneric: false }).length === 0);
}

// --- unit: a PEM header with no key body is documentation, not a leak ---
// ShipClear's only finding on a real deployed app was this exact shape — a
// shell comment in a deploy guide showing where to paste a certificate —
// reported as CRITICAL twice, the second time recommending git filter-repo
// and a force-push of rewritten history to erase a comment. A false critical
// that pushes someone toward rewriting published history is worse than a
// missed low, so the body requirement applies on the history path too.
console.log('\nprivate key material needs a body, not just a header');
{
  const header = '-----BEGIN ' + 'PRIVATE KEY-----';
  const comment = `   $EDITOR proxy/certs/origin.key      # ${header}\n   Both files are git-ignored.\n`;
  check('a bare PEM header in a comment is not a finding',
    findSecrets(comment, { includeGeneric: false }).length === 0);
  check('a PEM header followed by key material still is',
    findSecrets(`${header}\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\n`,
      { includeGeneric: false }).some((h) => h.patternId === 'private-key-block'));
  // One-line JSON/env embedding: the body follows a literal \n escape.
  check('a PEM embedded in one line (\\n escapes) still is',
    findSecrets(`{"key": "${header}\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8\\n"}`,
      { includeGeneric: false }).some((h) => h.patternId === 'private-key-block'));
}

// --- unit: certificate checking switched off ---
// The prevention rules forbid it by name; it's a literal string, so the
// deterministic layer must catch it. Vectors assembled at runtime so this
// file doesn't trip the self-gate.
console.log('\ntls verification off');
{
  const { TLS_VERIFICATION_OFF } = await import('../cli/lib/patterns.js');
  const hits = (s) => { TLS_VERIFICATION_OFF.lastIndex = 0; return TLS_VERIFICATION_OFF.test(s); };
  const ru = 'reject' + 'Unauthorized';
  // Descriptions and vectors avoid the literal matchable forms — the gate
  // scans this file, and only tests/fixtures is exempt.
  const vFalse = 'verify=' + 'False';
  check('catches the Node reject-unauthorized flag set false', hits(`new https.Agent({ ${ru}: false })`));
  check('catches the NODE_TLS env override set to 0', hits('process.env.NODE_TLS_' + 'REJECT_UNAUTHORIZED = "0";'));
  check('catches the Python verify flag set false', hits(`requests.get(url, ${vFalse})`));
  check('does not flag the reject-unauthorized flag set true', !hits(`new https.Agent({ ${ru}: true })`));
  check('does not flag the Python verify flag set true', !hits('requests.get(url, ' + 'verify=True)'));
}

// --- unit: framework debug mode on ---
// Real gap found by the first Python-project test — the audience isn't
// only Node. Scoped to the dangerous form (Flask app.run debug=True /
// FLASK_DEBUG), not Django's DEBUG=True dev default.
console.log('\ndebug mode on');
{
  const { DEBUG_MODE_ON } = await import('../cli/lib/patterns.js');
  const hits = (s) => { DEBUG_MODE_ON.lastIndex = 0; return DEBUG_MODE_ON.test(s); };
  // Build the dangerous token at runtime so no matchable literal sits in
  // this scanned file (the pattern's [^)]* would otherwise span a naive
  // '+' concatenation — see the debug self-flag fix in the log).
  const on = 'debug' + '=' + 'True';
  const flaskFlag = 'FLASK_' + 'DEBUG' + '=1';
  check('catches a Flask app.run call in debug mode', hits(`app.run(${on})`));
  check('catches app.run with host arg then debug on', hits(`app.run(host="0.0.0.0", ${on})`));
  check('catches the FLASK_DEBUG env flag', hits(flaskFlag));
  check('does not flag debug turned off', !hits('app.run(' + 'debug=False)'));
  check('does not flag a plain debug variable', !hits('const ' + 'debug = someValue;'));
}

// --- unit: false-positive regressions (each vector found on a real repo) ---
console.log('\nfalse-positive regressions (from the real-world sweep)');
{
  check('template db password is not a finding (t3/taxonomy)',
    findSecrets('DATABASE_URL="mysql://root:password@localhost:3306/app"').length === 0);
  check('changethis db password is not a finding (fastapi-template)',
    findSecrets('postgres://postgres:changethis@db:5432/app').length === 0);
  check('mustache-templated password is not a finding (fastapi-template)',
    findSecrets('password: "{{ password }}"').length === 0);
  check('env() indirection is not a finding (supabase config.toml)',
    findSecrets('secret = "env(SUPABASE_AUTH_SECRET)"').length === 0);
  check('ALL_CAPS constant value is not a finding (firebase quickstart)',
    findSecrets('apiKey: "API_KEY_FROM_CONSOLE"').length === 0);
  check('real db password still IS a finding',
    findSecrets('postgres://app:q7x9' + 'Zk2pLm4vRn8t@db.host/x').length === 1);
  check('import path is not a personal path (precedent)',
    personalPaths('import Card from "components/home/card";').length === 0);
  check('absolute path still IS a personal path',
    personalPaths('const dir = "/home/' + 'adamdev/uploads";').length === 1);
  check('mypassword db password is not a finding (firebase quickstart)',
    findSecrets('postgresql://user:mypassword@localhost:5432/db').length === 0);
}

// --- integration: vulnerable fixture ---
console.log('\nvulnerable-app (every planted issue must be found)');
{
  const dir = makeRepo('vulnerable-app');
  const { findings } = runGate(dir);
  const ids = new Set(findings.map((f) => f.id));
  const expected = [
    'secret-in-code',      // OpenAI/AWS keys + connection string in source
    'secret-in-history',   // same secrets, via the committed history
    'env-tracked',         // .env is committed
    'key-file-tracked',    // deploy_key.pem is committed
    'env-example-leak',    // sk_live value in .env.example
    'gitignore-incomplete',// no .gitignore at all
    'pii-data-file',       // users.csv: 3 emails + SSNs
    'test-account',        // admin email + password123 pair
    'personal-path',       // an absolute home path in config.js
    'agent-artifact',      // .claude/settings.local.json is committed
    'tls-verification-off',// disabled cert check in server.js
  ];
  for (const id of expected) check(`finds ${id}`, ids.has(id));
  check('verdict is DO NOT SHIP', verdictOf(findings) === 'DO_NOT_SHIP', `got ${verdictOf(findings)}`);

  const fixes = applyFixes(dir, findings);
  const gi = fs.readFileSync(path.join(dir, '.gitignore'), 'utf8');
  check('auto-fix repairs .gitignore', gi.includes('.env'));
  check('auto-fix also keeps the findings map (SHIP-REPORT.md) out of git', gi.includes('SHIP-REPORT.md'));
  check('auto-fix reported', fixes.length >= 1);
  check('gitignore finding marked resolved',
    findings.find((f) => f.id === 'gitignore-incomplete')?.resolved === true);
  check('verdict still DO NOT SHIP after safe fixes (criticals remain)',
    verdictOf(findings) === 'DO_NOT_SHIP');
  fs.rmSync(dir, { recursive: true, force: true });
}

// --- integration: deployment config (the checks a real deployed app needed) ---
// Built from a real review of a deployed FastAPI + Next.js + Postgres + MinIO
// app behind Caddy, where the deterministic scan found none of the two
// critical, one high and four medium issues a human found. Each assertion
// below is one of those issues.
console.log('\ndeployed-app (live config, storage, proxy, debug, headers, SSRF)');
{
  const dir = makeRepo('deployed-app');
  // makeRepo force-adds every file; the live .env in this fixture is
  // git-ignored, as it should be. Untracking it restores the real shape —
  // present on disk, invisible to git — which is the whole point of the
  // credential-in-use check.
  execFileSync('git', ['rm', '-q', '--cached', '.env'], { cwd: dir });
  execFileSync('git', ['-c', 'user.email=tests@shipclear.local', '-c', 'user.name=ShipClear Tests',
    '-c', 'commit.gpgsign=false', 'commit', '-qm', 'untrack .env'], { cwd: dir });

  const { findings } = runGate(dir);
  const open = findings.filter((f) => !f.resolved);
  const ids = new Set(open.map((f) => f.id));
  const find = (id, file) => open.find((f) => f.id === id && (!file || f.file === file));
  const detailOf = (id, file) => (find(id, file)?.detail || '');

  for (const id of [
    'credential-in-use-is-public', // .env runs on the example file's value + minioadmin
    'secret-default-fallback',     // ${POSTGRES_PASSWORD:-recipes-dev-password}
    'public-bucket',               // mc anonymous set download → anonymous listing
    'proxy-exposes-service',       // /media/* → minio:9000
    'debug-route-public',          // /api/metrics with no auth
    'headers-html-uncovered',      // Caddyfile comments claim a CSP it never sets
    'ssrf-unchecked-fetch',        // import-from-URL fetches whatever it is given
  ]) check(`finds ${id}`, ids.has(id), [...ids].join(', '));

  check('verdict is DO NOT SHIP', verdictOf(findings) === 'DO_NOT_SHIP', verdictOf(findings));

  // The property that makes check #1 possible at all: these checks read the
  // working tree, so an untracked (correctly git-ignored) .env is still seen.
  const tracked = execFileSync('git', ['ls-files'], { cwd: dir, encoding: 'utf8' });
  check('.env is NOT tracked in this fixture', !/^\.env$/m.test(tracked), tracked);
  check('...and the live .env was still read', !!find('credential-in-use-is-public', '.env'));

  check('names the example file the value was copied from',
    /\.env\.example/.test(detailOf('credential-in-use-is-public', '.env')));
  check('a documented service default is called out by name',
    open.some((f) => f.id === 'credential-in-use-is-public' && /minioadmin/.test(f.detail)));
  // One finding per file, however many of its values are public — the same
  // rule as history findings: three copies of one explanation read as three
  // problems. All three of this .env's public values must still be named.
  const inUse = open.filter((f) => f.id === 'credential-in-use-is-public' && f.file === '.env');
  check('one finding per config file, not per variable', inUse.length === 1, `${inUse.length}`);
  check('...and it names every public value in that file',
    ['POSTGRES_PASSWORD', 'MINIO_ROOT_PASSWORD', 'SECRET_KEY']
      .every((k) => inUse[0].detail.includes(k)), inUse[0]?.detail);
  check('a production signal makes an in-use public credential critical',
    find('credential-in-use-is-public', '.env').severity === 'critical');

  // #2 escalates where the silent fallback is demonstrably the live value.
  const fallback = open.filter((f) => f.id === 'secret-default-fallback' && f.file === 'docker-compose.yml');
  check('a compose fallback that IS the value in use is critical',
    fallback.length >= 1 && fallback.every((f) => f.severity === 'critical'),
    fallback.map((f) => f.severity).join(', '));
  check('a settings-class default is caught too (secret_key: str = ...)',
    !!find('secret-default-fallback', 'backend/config.py'));

  check('the bucket finding is about listing, not just reading',
    find('public-bucket').listing === true && /list/i.test(detailOf('public-bucket')));
  check('object storage behind a public route is high, not critical',
    find('proxy-exposes-service').severity === 'high');
  check('the proxy finding names the service and the route',
    /minio/.test(detailOf('proxy-exposes-service')) && /\/media/.test(detailOf('proxy-exposes-service')));
  check('a catch-all prefix is called out as one',
    /catch-all|prefix/.test(detailOf('proxy-exposes-service')));

  // --- the false positives this fixture exists to keep quiet ---
  check('an env-conditional docs route is NOT flagged (the correct pattern)',
    !open.some((f) => /api\/docs/.test(f.detail || '')), detailOf('debug-route-public'));
  check('a guarded fetch with no redirects is NOT flagged',
    !open.some((f) => f.file === 'backend/avatar.py'));
  check('a guarded fetch that follows redirects IS flagged',
    !!find('ssrf-unchecked-fetch', 'backend/preview.py'));
  check('the redirect finding explains the redirect, not a missing check',
    /redirect/.test(detailOf('ssrf-unchecked-fetch', 'backend/preview.py')));
  check('a NEXT_PUBLIC_ key is never treated as a secret',
    !open.some((f) => /NEXT_PUBLIC/.test(f.detail || '')));
  check('a default *username* alone is not a finding (MINIO_ROOT_USER)',
    !open.some((f) => /MINIO_ROOT_USER/.test(f.detail || '')));
  check('a PEM header in a deploy guide is not reported as a leaked key',
    !open.some((f) => (f.file || '').startsWith('docs/')), open.map((f) => f.file).join(', '));

  // Rotation advice for a containerised database has to say the second half.
  const md = renderMarkdown({ findings: open, notes: [], verdict: 'DO_NOT_SHIP', version: '0.0.0', semanticSection: false });
  check('a containerised DB password gets the ALTER USER step too',
    /ALTER USER/.test(md), 'no ALTER USER guidance in the report');
  check('every new finding id has an explanation', open.every((f) => !!EXPLAIN[f.id]),
    open.filter((f) => !EXPLAIN[f.id]).map((f) => f.id).join(', '));
  fs.rmSync(dir, { recursive: true, force: true });
}

// --- the deployment checks must not fire on an ordinary clean project ---
console.log('\ndeployment checks (no false alarms on a plain project)');
{
  const dir = makeRepo('clean-app');
  fs.writeFileSync(path.join(dir, '.env'),
    'PORT=3000\nOPENAI_API_KEY=sk-' + 'notreal'.repeat(5) + '\n');
  fs.writeFileSync(path.join(dir, 'docker-compose.yml'),
    'services:\n  web:\n    image: node:20\n    environment:\n      PORT: 3000\n      DATABASE_URL: ${DATABASE_URL}\n');
  const { findings } = runGate(dir);
  const infra = findings.filter((f) => [
    'credential-in-use-is-public', 'secret-default-fallback', 'public-bucket',
    'proxy-exposes-service', 'debug-route-public', 'headers-html-uncovered', 'ssrf-unchecked-fetch',
  ].includes(f.id));
  check('no deployment findings on a project with ordinary config',
    infra.length === 0, infra.map((f) => `${f.id}@${f.file}:${f.line}`).join(', '));
  fs.rmSync(dir, { recursive: true, force: true });
}

// --- the exact case the spec named for the in-use-credential check ---
// ".env.example with DB_PASSWORD=devpass plus .env with the same value and
// NODE_ENV=production → expect one critical."
console.log('\nin-use credential: the spec\'s own fixture');
{
  const dir = makeRepo('clean-app');
  fs.writeFileSync(path.join(dir, '.env.example'), 'DB_PASSWORD=devpass\n');
  fs.writeFileSync(path.join(dir, '.env'), 'NODE_ENV=production\nDB_PASSWORD=devpass\n');
  const { findings } = runGate(dir);
  const inUse = findings.filter((f) => f.id === 'credential-in-use-is-public');
  check('exactly one in-use-credential finding', inUse.length === 1, `${inUse.length}`);
  check('...and it is critical, because NODE_ENV=production', inUse[0]?.severity === 'critical');
  check('...naming the key and the example file it came from',
    /DB_PASSWORD/.test(inUse[0]?.detail || '') && /\.env\.example/.test(inUse[0]?.detail || ''),
    inUse[0]?.detail);

  // Same project, no production signal: the example-file match still reports,
  // at medium — this is a pre-launch gate, not a deployment monitor.
  fs.writeFileSync(path.join(dir, '.env'), 'DB_PASSWORD=devpass\n');
  const relaxed = runGate(dir).findings.filter((f) => f.id === 'credential-in-use-is-public');
  check('without a production signal it drops to medium, not silence',
    relaxed.length === 1 && relaxed[0].severity === 'medium',
    relaxed.map((f) => f.severity).join());
  fs.rmSync(dir, { recursive: true, force: true });
}

// --- the fallback fix text uses the reader's own variable name ---
console.log('\nfallback fix text names the real variable');
{
  const fix = EXPLAIN['secret-default-fallback'].fix({ id: 'secret-default-fallback', key: 'db_password' });
  check('the compose snippet uses the real key', fix.includes('${DB_PASSWORD:?set DB_PASSWORD in .env}'), fix);
  check('no placeholder variable survives in the text', !/YOUR_VARIABLE/.test(fix));
}

// --- a worked example in documentation is not a leaked key ---
// The body requirement alone still reported a docs page that shows a full
// example key block; the spec asked for the doc-context suppressions too.
console.log('\na documented example key is not a leak');
{
  const header = '-----BEGIN ' + 'PRIVATE KEY-----';
  const body = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj';
  const doc = `Paste your own key here (this file is in .gitignore):\n\n${header}\n${body}\n`;
  check('an example key block inside instructions is quiet in a doc file',
    findSecrets(doc, { includeGeneric: false, docFile: true }).length === 0);
  check('...but the same block in code is still a finding',
    findSecrets(doc, { includeGeneric: false }).some((h) => h.patternId === 'private-key-block'));
  const bare = `${header}\n${body}\n`;
  check('a key block with no instructions around it is a finding even in a doc',
    findSecrets(bare, { includeGeneric: false, docFile: true }).some((h) => h.patternId === 'private-key-block'));
}

// --- the fixed shapes must go quiet (verified against the real app) ---
// Each of these is what the remediation of a real finding actually looks
// like. A check that still fires after the user has done the right thing
// teaches them to ignore it.
console.log('\ndeployment checks go quiet once the problem is fixed');
{
  const dir = makeRepo('clean-app');
  // The MinIO fix: an explicit policy file instead of the `download` shortcut
  // that silently includes s3:ListBucket.
  fs.writeFileSync(path.join(dir, 'docker-compose.yml'), [
    'services:', '  createbuckets:', '    entrypoint: >',
    '      /bin/sh -c "mc mb --ignore-existing local/recipes &&',
    '      mc anonymous set-json /tmp/policy.json local/recipes"', ''].join('\n'));
  // The header fix: the policy lives on the route that serves HTML.
  fs.writeFileSync(path.join(dir, 'Caddyfile'), [
    'app.example.com {', '\t# Security headers (CSP is intentionally strict).',
    '\thandle {', '\t\theader Content-Security-Policy "default-src \'self\'"',
    '\t\treverse_proxy frontend:3000', '\t}', '}', ''].join('\n'));
  const { findings } = runGate(dir);
  check('an explicit bucket policy is not reported as a public bucket',
    !findings.some((f) => f.id === 'public-bucket'),
    findings.filter((f) => f.id === 'public-bucket').map((f) => f.detail).join(''));
  check('a CSP on the HTML route is not reported as uncovered',
    !findings.some((f) => f.id === 'headers-html-uncovered'),
    findings.filter((f) => f.id === 'headers-html-uncovered').map((f) => f.detail).join(''));
  fs.rmSync(dir, { recursive: true, force: true });
}

// --- one fallback, one finding, however many files read it ---
console.log('\na fallback written in several files is one finding');
{
  const dir = makeRepo('clean-app');
  for (const f of ['routes/a.js', 'routes/b.js', 'routes/c.js']) {
    fs.mkdirSync(path.join(dir, 'routes'), { recursive: true });
    fs.writeFileSync(path.join(dir, f),
      'const secret = process.env.JWT_SECRET || "insecure-dev-fallback";\n');
  }
  const { findings } = runGate(dir);
  const fallbacks = findings.filter((f) => f.id === 'secret-default-fallback');
  check('three files reading the same fallback produce one finding',
    fallbacks.length === 1, `${fallbacks.length} findings`);
  check('...and it names the other places that need the same change',
    /2 other places/.test(fallbacks[0]?.detail || ''), fallbacks[0]?.detail);
  fs.rmSync(dir, { recursive: true, force: true });
}

// --- report text never claims a fix that wasn't applied ---
// (`ship --no-fix` leaves these findings unresolved; the fix-text is only
// ever shown in exactly that unresolved state, so it must never claim the
// fix already happened — a real bug this project shipped once.)
console.log('\nreport text (no false "already fixed" claims)');
{
  for (const id of ['gitignore-incomplete', 'env-example-missing']) {
    const finding = { id, severity: 'high', file: '.gitignore' };
    const md = renderMarkdown({ findings: [finding], notes: [], verdict: 'SHIP_WITH_FIXES', version: '0.0.0', semanticSection: false });
    check(`${id}: fix text doesn't falsely claim it's done`,
      !/ShipClear (fixed|created)/i.test(EXPLAIN[id].fix),
      EXPLAIN[id].fix);
    check(`${id}: rendered report doesn't falsely claim it's done`,
      !/ShipClear (fixed|created)/i.test(md));
  }
}

// --- secret-in-history: guidance must actually differ by repo state ---
// (a static "use git filter-repo or BFG" pointer was the single thing that
// stopped an independent fresh-eyes test from ever reaching a clean verdict
// — see the commit that added this. The no-remote case has a real,
// copy-pasteable easy path; the has-remote case still names real tools with
// a real example command instead of just naming them.)
console.log('\nsecret-in-history guidance (varies by repo state)');
{
  const noRemoteFix = EXPLAIN['secret-in-history'].fix({ hasRemote: false });
  const hasRemoteFix = EXPLAIN['secret-in-history'].fix({ hasRemote: true });
  check('no-remote case gives a concrete, runnable command',
    /rm -rf \.git && git init/.test(noRemoteFix));
  check('no-remote case never mentions force-push (not needed — nothing was ever pushed)',
    !/force-push/i.test(noRemoteFix));
  check('has-remote case names a real tool with a real example command',
    /git filter-repo --(replace-text|path)/.test(hasRemoteFix));
  check('has-remote case warns about force-push',
    /force-push/i.test(hasRemoteFix));
  check('both cases lead with rotation as the action that actually protects you',
    /^Step 1.*rotate the key now/.test(noRemoteFix) && /^Step 1.*rotate the key now/.test(hasRemoteFix));

  // A second independent test verified the fix above actually worked, then
  // found the next layer: the no-remote command never mentioned `git add`
  // (so `git init` alone leaves nothing committed), and two unrelated git
  // prompts (branch-name hint, missing identity) weren't anticipated.
  check('no-remote case includes git add, not just init',
    /git add -A/.test(noRemoteFix));
  check('no-remote case warns about the "who you are" identity prompt',
    /Please tell me who you are|user\.email/.test(noRemoteFix));
  check('both cases point at how to actually see what leaked',
    /git show/.test(noRemoteFix) && /git show/.test(hasRemoteFix));

  // git-filter-repo is not part of git; a real user has to install it. The
  // has-remote text must say how, give the full command sequence including
  // re-adding the remote (filter-repo strips it) and the force-push, and
  // offer the "ask your AI" hand-off — and it must say the user is already
  // safe once the key is rotated, so a hard cleanup step never reads as
  // "you are still exposed."
  const hasRemoteWithFile = EXPLAIN['secret-in-history'].fix({ hasRemote: true, file: 'bot.js', commit: 'abc1234' });
  check('has-remote case says how to install filter-repo', /(pipx|pip) install .*git-filter-repo/.test(hasRemoteWithFile));
  // A secret INSIDE a code file: scrub the value, keep the file. Telling
  // the user to --invert-paths their main source file would delete it.
  check('has-remote, code file: scrubs the value with --replace-text',
    /--replace-text/.test(hasRemoteWithFile) && !/--path bot\.js --invert-paths/.test(hasRemoteWithFile));
  check('has-remote, code file: never prints the secret, tells the user where to copy it from',
    /copy it from the `git show`/.test(hasRemoteWithFile));
  check('has-remote, code file: says to delete the expressions file afterward',
    /delete `secrets-to-remove\.txt`/.test(hasRemoteWithFile));
  // A whole-secrets file (.env, .pem): removing the file from history IS right.
  const hasRemoteEnv = EXPLAIN['secret-in-history'].fix({ hasRemote: true, file: '.env', commit: 'abc1234' });
  check('has-remote, .env: removes the whole file with --invert-paths',
    /--path \.env --invert-paths/.test(hasRemoteEnv) && !/--replace-text/.test(hasRemoteEnv));
  // `git push --force origin main` fails outright for a user on master.
  const hasRemoteMaster = EXPLAIN['secret-in-history'].fix({ hasRemote: true, file: 'bot.js', commit: 'abc1234', branch: 'master' });
  check('has-remote: force-push uses the user\'s actual branch name',
    /git push --force origin master/.test(hasRemoteMaster) && !/origin main/.test(hasRemoteMaster));
  // Round 4: after cleaning the remote with a mirror-based tool (BFG), the
  // user's own folder still had the old history and `ship` re-reported the
  // same CRITICAL; the only git word she knew (pull) produced three fatals.
  check('has-remote: says how to check filter-repo is installed', /git filter-repo --version/.test(hasRemoteMaster));
  check('has-remote: gives a pip fallback for externally-managed-environment', /pipx install|externally-managed/.test(hasRemoteMaster));
  check('has-remote: after a BFG cleanup, tells the user to reset their own folder to the cleaned remote',
    /git fetch && git reset --hard origin\/master/.test(hasRemoteMaster));
  check('has-remote: says to re-run ship to confirm', /`shipclear ship` again to confirm/.test(hasRemoteMaster));
  check('has-remote: warns what a BFG failure looks like', /Caused by:/.test(hasRemoteMaster));
  check('has-remote: notes GitHub may keep the old commit reachable for a while', /reachable by its ID/.test(hasRemoteMaster));
  check('has-remote: the AI hand-off sentence matches the file type',
    /scrub that value.*keep the file/.test(hasRemoteWithFile) && /remove that file from every commit/.test(hasRemoteEnv));
  check('has-remote case covers re-adding the remote and the force-push',
    /git remote add origin/.test(hasRemoteWithFile) && /git push --force/.test(hasRemoteWithFile));
  check('has-remote case offers a paste-able ask for the AI assistant', /Paste it: /.test(hasRemoteWithFile));
  check('has-remote case says rotation alone already makes you safe', /already safe/.test(hasRemoteWithFile));
}

// --- integration: clean fixture ---
// --- scan's quick "cleared" must never look like ship's real verdict ---
// A second independent test ran `scan`, saw the exact same "CLEARED TO
// SHIP" banner `ship` gives after the FULL gate, and nearly stopped there
// — `scan` deliberately skips the git-history check, so that would have
// been a false all-clear. This is the "no false GO verdicts" rule from
// CONTRIBUTING.md, concretely violated and now concretely fixed.
console.log('\nquick scan verdict is never confusable with the full gate\'s');
{
  const args = { findings: [], notes: [], verdict: 'CLEARED', version: '0.0.0' };
  const full = renderTerminal(args);
  const quick = renderTerminal({ ...args, quick: true });
  check('full gate says CLEARED TO SHIP', full.includes(VERDICT_TEXT.CLEARED));
  check('quick scan does NOT say CLEARED TO SHIP', !quick.includes(VERDICT_TEXT.CLEARED));
  check('quick scan verdict text differs from the full gate\'s', full !== quick);
  check('quick scan never offers the ship-worthy badge', !quick.includes('shipclear badge'));
  check('full gate on a real CLEARED verdict does offer the badge', full.includes('shipclear badge'));
  // Round 4: "scan said Nice, ship said CRITICAL thirty seconds later" —
  // the quick verdict must say what it doesn't look at, not just that it's partial.
  check('quick scan CLEARED says what it skipped', /current files only, not git history/.test(quick));

  // A stuck first-timer gets the troubleshooting link at the verdict when
  // there are findings, and is NOT nagged with it on a clean pass.
  const withFinding = renderTerminal({
    findings: [{ id: 'gitignore-incomplete', severity: 'high', file: '.gitignore' }],
    notes: [], verdict: 'SHIP_WITH_FIXES', version: '0.0.0',
  });
  check('a report with findings links to troubleshooting', /troubleshooting\.md/.test(withFinding));
  check('a clean CLEARED report does not nag with the troubleshooting link', !/troubleshooting\.md/.test(full));
}

// --- setup tells a beginner to commit what it created ---
// (Round 4: .gitignore and .env.example sat uncommitted the whole session;
// "commit" is not an instruction to someone who has never run git.)
console.log('\nsetup');
{
  const bin = path.join(here, '../cli/bin/shipclear.js');
  const dir = makeRepo('clean-app');
  // clean-app ships a .gitignore that already covers .env; drop it so the
  // gitignore step actually runs and its wording is exercised.
  fs.rmSync(path.join(dir, '.gitignore'));
  const r = spawnSync('node', [bin, 'setup'], { cwd: dir, encoding: 'utf8' });
  check('setup exits 0 in a git repo', r.status === 0, r.stderr);
  check('setup gives the literal commit command for the files it created',
    /git add -A && git commit -m/.test(r.stdout));
  check('setup explains gitignore protects future commits, and that ship finds earlier ones',
    /protects future commits/.test(r.stdout) && /`shipclear ship` will find it/.test(r.stdout));
  fs.rmSync(dir, { recursive: true, force: true });
}

console.log('\nclean-app (no false alarms)');
{
  const dir = makeRepo('clean-app');
  const { findings } = runGate(dir);
  const open = findings.filter((f) => !f.resolved);
  check('no findings at all', open.length === 0,
    open.map((f) => `${f.id}@${f.file}`).join(', '));
  check('verdict is CLEARED', verdictOf(findings) === 'CLEARED');
  fs.rmSync(dir, { recursive: true, force: true });
}

// --- untracked files: the false CLEARED that outlived four test rounds ---
// The realistic beginner order is build → `shipclear ship` → `git add -A &&
// commit && push`. Scanning only git's tracked files meant a brand-new
// server.js holding a hardcoded key reported CLEARED TO SHIP, and the very
// next command turned that verdict into a real leak. A false ✅ is this
// project's worst outcome, so these tests are load-bearing.
console.log('\nuncommitted files are judged too (the git add -A set)');
{
  const commit = (dir, msg) => execFileSync('git', ['-c', 'user.email=tests@shipclear.local',
    '-c', 'user.name=ShipClear Tests', '-c', 'commit.gpgsign=false', 'commit', '-qm', msg], { cwd: dir });
  const FAKE_KEY = 'sk-proj-' + 'FAKE'.repeat(10);

  // 1. The repro, exactly as the roadmap described it.
  {
    const dir = makeRepo('clean-app');
    fs.writeFileSync(path.join(dir, 'server.js'), `const apiKey = "${FAKE_KEY}";\n`);
    const { findings } = runGate(dir);
    check('a hardcoded key in a never-committed file is found',
      findings.some((f) => f.id === 'secret-in-code' && f.file === 'server.js'),
      findings.map((f) => `${f.id}@${f.file}`).join(', '));
    check('…and the verdict is not CLEARED', verdictOf(findings) === 'DO_NOT_SHIP', verdictOf(findings));
    // The quick scan promises less, but it must not miss this either.
    const quick = runGate(dir, { quick: true });
    check('…and the quick scan catches it too',
      quick.findings.some((f) => f.id === 'secret-in-code' && f.file === 'server.js'));
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // 2. The design call: an untracked .env must NOT be called committed.
  //    Widening one file list instead of two would have produced a CRITICAL
  //    "your .env is checked into git" for a file git has never seen.
  {
    const dir = makeRepo('clean-app');
    fs.rmSync(path.join(dir, '.gitignore')); // nothing ignored at all
    execFileSync('git', ['rm', '-q', '--cached', '.gitignore'], { cwd: dir });
    commit(dir, 'drop gitignore');
    fs.writeFileSync(path.join(dir, '.env'), `OPENAI_API_KEY=${FAKE_KEY}\n`);
    const { findings } = runGate(dir);
    check('an untracked .env is never reported as committed',
      !findings.some((f) => f.id === 'env-tracked'),
      findings.filter((f) => f.id === 'env-tracked').map((f) => f.file).join());
    check('…the real finding is the missing .gitignore coverage',
      findings.some((f) => f.id === 'gitignore-incomplete'));
    check('…and .env is not scanned for secrets (that is what it is for)',
      !findings.some((f) => f.id === 'secret-in-code' && f.file === '.env'));
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // 3. No regression: a .env git really does track is still critical.
  {
    const dir = makeRepo('clean-app');
    fs.writeFileSync(path.join(dir, '.env'), 'SECRET=x\n');
    execFileSync('git', ['add', '-f', '.env'], { cwd: dir });
    commit(dir, 'commit the env');
    const { findings } = runGate(dir);
    check('a tracked .env is still a critical env-tracked finding',
      findings.some((f) => f.id === 'env-tracked' && f.severity === 'critical'));
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // 4. A file git is ignoring will not be committed, so it is not judged.
  {
    const dir = makeRepo('clean-app');
    fs.appendFileSync(path.join(dir, '.gitignore'), 'scratch/\n');
    fs.mkdirSync(path.join(dir, 'scratch'));
    fs.writeFileSync(path.join(dir, 'scratch', 'notes.js'), `const k = "${FAKE_KEY}";\n`);
    const { findings } = runGate(dir);
    check('a git-ignored file is left alone', !findings.some((f) => f.file?.startsWith('scratch/')),
      findings.map((f) => f.file).join());
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // 5. A key file one `git add -A` away from history.
  {
    const dir = makeRepo('clean-app');
    fs.writeFileSync(path.join(dir, 'deploy_key.pem'),
      ['-----BEGIN ' + 'PRIVATE KEY-----', 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj',
        '-----END PRIVATE KEY-----'].join('\n'));
    const { findings } = runGate(dir);
    const f = findings.find((x) => x.id === 'key-file-uncommitted');
    check('an uncommitted private key file is reported', !!f, findings.map((x) => x.id).join(', '));
    check('…as high, not critical — nothing has leaked yet', f?.severity === 'high');
    check('…and not as a committed one', !findings.some((x) => x.id === 'key-file-tracked'));
    check('…with the exact .gitignore line to add',
      /deploy_key\.pem/.test(EXPLAIN['key-file-uncommitted'].fix(f)));
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // 6. An un-ignored node_modules must not drag the whole vendor tree in.
  {
    const dir = makeRepo('clean-app');
    fs.rmSync(path.join(dir, '.gitignore'));
    fs.mkdirSync(path.join(dir, 'node_modules', 'pkg'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'node_modules', 'pkg', 'index.js'), `const k = "${FAKE_KEY}";\n`);
    const { findings } = runGate(dir);
    check('vendored code is skipped even when git is not ignoring it',
      !findings.some((f) => (f.file || '').startsWith('node_modules/')));
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // 7. The advice has to match the facts: nothing to rotate if nothing leaked.
  {
    const uncommittedFix = EXPLAIN['secret-in-code'].fix({ id: 'secret-in-code', uncommitted: true });
    const committedFix = EXPLAIN['secret-in-code'].fix({ id: 'secret-in-code' });
    check('an uncommitted secret is not described as burned', !/burned/.test(uncommittedFix));
    check('…and says plainly that nothing has leaked', /never been committed/.test(uncommittedFix));
    check('a committed secret still says rotate it', /rotate the key/.test(committedFix));
  }
}

// --- integration: deleted secret still found in history ---
console.log('\nhistory (deleting a secret does not un-leak it)');
{
  const dir = makeRepo('clean-app');
  const git = (...args) =>
    execFileSync('git', ['-c', 'user.email=tests@shipclear.local', '-c', 'user.name=ShipClear Tests',
      '-c', 'commit.gpgsign=false', ...args], { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'] });
  const leaky = path.join(dir, 'oops.js');
  fs.writeFileSync(leaky, `const key = "${FAKE_ANTHROPIC_KEY}";\n`);
  git('add', 'oops.js');
  git('commit', '-q', '-m', 'add secret');
  fs.rmSync(leaky);
  git('add', '-A');
  git('commit', '-q', '-m', 'remove secret');

  const { findings } = runGate(dir);
  check('secret-in-history found after deletion',
    findings.some((f) => f.id === 'secret-in-history'));
  check('working tree itself is clean of secret-in-code',
    !findings.some((f) => f.id === 'secret-in-code'));
  check('verdict is DO NOT SHIP', verdictOf(findings) === 'DO_NOT_SHIP');
  fs.rmSync(dir, { recursive: true, force: true });
}

// --- history is fed per commit+file, not per line ---
// A PEM header only counts as key material when its base64 body follows, and
// the history scanner used to hand detectors one added line at a time — which
// would have found a leaked key file in the working tree and never in the
// history, the half that still leaks after the file is deleted.
console.log('\nhistory sees whole files, not single lines');
{
  const dir = makeRepo('clean-app');
  const pem = ['-----BEGIN ' + 'PRIVATE KEY-----',
    'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj',
    'MRc9v9LlEeyFvwLrGEKmWGsHZPnQK4rPsbY9kbWgPQxTnFOEaBWGnQkRkJhVkxFV',
    '-----END PRIVATE KEY-----'].join('\n');
  fs.writeFileSync(path.join(dir, 'server.key'), pem + '\n');
  execFileSync('git', ['add', '-A', '-f'], { cwd: dir });
  execFileSync('git', ['-c', 'user.email=tests@shipclear.local', '-c', 'user.name=ShipClear Tests', '-c', 'commit.gpgsign=false', 'commit', '-qm', 'oops, a key'], { cwd: dir });
  fs.rmSync(path.join(dir, 'server.key'));
  execFileSync('git', ['add', '-A'], { cwd: dir });
  execFileSync('git', ['-c', 'user.email=tests@shipclear.local', '-c', 'user.name=ShipClear Tests', '-c', 'commit.gpgsign=false', 'commit', '-qm', 'remove it'], { cwd: dir });

  const { findings } = runGate(dir);
  check('a deleted key file is still found in history',
    findings.some((f) => f.id === 'secret-in-history' && f.file === 'server.key'),
    findings.map((f) => `${f.id}@${f.file}`).join(', '));
  fs.rmSync(dir, { recursive: true, force: true });
}

// --- --fix-history: the one destructive fix, opt-in, with guardrails ---
// The alternative was telling a first-time user to type `rm -rf .git` by
// hand, with nothing checking the directory, branches, or stashes. This
// runs on exactly the scanned folder and refuses wherever "start fresh"
// would silently destroy something a hand-typed command wouldn't notice.
console.log('\n--fix-history (safe automated history reset)');
{
  const gitIn = (dir) => (...args) =>
    execFileSync('git', ['-c', 'user.email=tests@shipclear.local', '-c', 'user.name=ShipClear Tests',
      '-c', 'commit.gpgsign=false', ...args], { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'], encoding: 'utf8' });
  const leakyRepo = () => {
    const dir = makeRepo('clean-app');
    const git = gitIn(dir);
    fs.writeFileSync(path.join(dir, 'oops.js'), `const key = "${FAKE_ANTHROPIC_KEY}";\n`);
    git('add', 'oops.js'); git('commit', '-q', '-m', 'leak');
    fs.writeFileSync(path.join(dir, 'oops.js'), '// moved\n');
    git('add', 'oops.js'); git('commit', '-q', '-m', 'removed');
    return { dir, git };
  };

  // Happy path: no remote, one branch, no stash.
  {
    const { dir, git } = leakyRepo();
    const branchBefore = git('branch', '--show-current').trim();
    const { findings } = runGate(dir);
    check('setup: secret is in history before reset', findings.some((f) => f.id === 'secret-in-history'));
    const { done, refused } = resetHistory(dir, findings);
    check('reset ran (not refused)', !!done && !refused, refused);
    check('done message insists the key still needs rotating', /rotate the key/.test(done || ''));
    check('secret is gone from all history afterward',
      !git('log', '--all', '-p').includes(FAKE_ANTHROPIC_KEY));
    check('exactly one fresh commit remains', git('log', '--oneline').trim().split('\n').length === 1);
    check('branch name preserved (no silent main→master rename)',
      git('branch', '--show-current').trim() === branchBefore);
    check('history finding marked resolved',
      findings.filter((f) => f.id === 'secret-in-history').every((f) => f.resolved));
    check('a re-run gate is clean of history findings',
      !runGate(dir).findings.some((f) => f.id === 'secret-in-history'));
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // When git already has an identity, no placeholder is set and none is
  // mentioned. Uses GIT_CONFIG_GLOBAL so the real global config is never
  // touched (the git helper inherits process.env).
  {
    const { dir, git } = leakyRepo();
    const fakeGlobal = path.join(dir, '.fake-gitconfig');
    fs.writeFileSync(fakeGlobal, '[user]\n\temail = real@person.test\n\tname = Real Person\n');
    const prev = process.env.GIT_CONFIG_GLOBAL;
    process.env.GIT_CONFIG_GLOBAL = fakeGlobal;
    try {
      const { findings } = runGate(dir);
      const { done } = resetHistory(dir, findings);
      check('with an existing git identity, no placeholder is set or mentioned',
        !!done && !/placeholder/.test(done));
      check('with an existing git identity, the fresh commit is authored as that person',
        git('log', '-1', '--format=%ae').trim() === 'real@person.test');
    } finally {
      if (prev === undefined) delete process.env.GIT_CONFIG_GLOBAL; else process.env.GIT_CONFIG_GLOBAL = prev;
    }
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // The reset must run LAST. A third independent test ran it first, then
  // fixed the PII file and hardcoded login in the working tree — and got
  // CLEARED TO SHIP on a repo whose only commit still held four SSNs,
  // because the fresh start had snapshotted them. It must refuse while
  // any medium+ finding it can't itself cure is still open.
  {
    const { dir, git } = leakyRepo();
    fs.writeFileSync(path.join(dir, 'people.csv'),
      'name,email,ssn\nA B,ab1@gmail.com,123-45-6789\nC D,cd2@yahoo.com,987-65-4321\nE F,ef3@outlook.com,555-12-3456\n');
    git('add', 'people.csv'); git('commit', '-q', '-m', 'add data');
    const { findings } = runGate(dir);
    check('setup: both history and PII findings are open',
      findings.some((f) => f.id === 'secret-in-history') && findings.some((f) => f.id === 'pii-data-file'));
    const before = git('log', '--all', '--oneline');
    const { done, refused } = resetHistory(dir, findings);
    check('refuses while a PII finding is still open', !done && /people\.csv/.test(refused || ''), refused);
    check('says to fix those first and run it last', /fix those first.*last/i.test(refused || ''));
    check('history untouched when refused for open findings', git('log', '--all', '--oneline') === before);
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // rm -rf .git takes the commit guard with it. The same test found the
  // guard silently gone afterward — "secrets can no longer be committed"
  // was no longer true and nothing said so.
  {
    const { dir, git } = leakyRepo();
    const hookPath = path.join(dir, '.git', 'hooks', 'pre-commit');
    fs.mkdirSync(path.dirname(hookPath), { recursive: true });
    fs.writeFileSync(hookPath, '#!/bin/sh\n# ShipClear guard\nexit 0\n', { mode: 0o755 });
    const { findings } = runGate(dir);
    const { done } = resetHistory(dir, findings);
    check('reset succeeded with guard present', !!done);
    check('commit guard reinstalled after reset',
      fs.existsSync(hookPath) && fs.readFileSync(hookPath, 'utf8').includes('ShipClear'));
    check('done message says the guard was reinstalled', /guard was reinstalled/.test(done || ''));
    check('fresh commit message does not advertise the leak',
      !/leak|secret/i.test(git('log', '-1', '--format=%s')));
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // Refusals: each must leave .git and the history completely untouched.
  const refuses = [
    ['a remote is configured', (git) => git('remote', 'add', 'origin', 'https://example.com/x.git'), /remote/],
    ['a second branch exists', (git) => git('branch', 'feature'), /2 branches/],
    ['there are stashed changes', (git, dir) => { fs.writeFileSync(path.join(dir, 'wip.txt'), 'wip\n'); git('add', 'wip.txt'); git('stash', '-q'); }, /stash/],
  ];
  for (const [why, setup, reason] of refuses) {
    const { dir, git } = leakyRepo();
    setup(git, dir);
    const before = git('log', '--all', '--oneline');
    const { findings } = runGate(dir);
    const { done, refused } = resetHistory(dir, findings);
    check(`refuses when ${why}`, !done && reason.test(refused || ''), refused);
    check(`history untouched when ${why}`, git('log', '--all', '--oneline') === before);
    check(`finding stays unresolved when ${why}`,
      findings.some((f) => f.id === 'secret-in-history' && !f.resolved));
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// --- the git commit guard: closed on findings, open when it can't run ---
// The third independent test hit a reinstalled hook that couldn't reach the
// (unpublished) package and got a wall of "npm error 404" blocking every
// commit, with no ShipClear-worded explanation. Same fail-open rule as the
// Claude Code guard: block only when the scan ran and found something.
console.log('\ngit commit guard');
{
  const { HOOK_SCRIPT, installHook } = await import('../cli/lib/fix.js');
  check('hook script blocks only on a real "ShipClear blocked" result',
    /ShipClear blocked/.test(HOOK_SCRIPT) && /Letting this commit through/.test(HOOK_SCRIPT));

  if (process.platform === 'win32') {
    console.log('  (skipped live hook run on Windows — `-x` under Git\'s sh is not reliable there; Linux/macOS cover it)');
  } else {
    const gitIn = (dir) => (...args) =>
      spawnSync('git', ['-c', 'user.email=tests@shipclear.local', '-c', 'user.name=ShipClear Tests',
        '-c', 'commit.gpgsign=false', ...args], { cwd: dir, encoding: 'utf8' });
    const dir = makeRepo('clean-app');
    const git = gitIn(dir);
    // A local ./node_modules/.bin/shipclear so the hook takes the "installed"
    // branch and runs THIS checkout, not npx.
    const bin = path.join(dir, 'node_modules', '.bin');
    fs.mkdirSync(bin, { recursive: true });
    fs.writeFileSync(path.join(bin, 'shipclear'),
      `#!/bin/sh\nexec node "${path.join(here, '../cli/bin/shipclear.js')}" "$@"\n`, { mode: 0o755 });
    check('installHook installs the guard', installHook(dir));

    fs.writeFileSync(path.join(dir, 'leak.js'), `const k = "${FAKE_ANTHROPIC_KEY}";\n`);
    git('add', 'leak.js');
    const blocked = git('commit', '-q', '-m', 'leak');
    check('a commit with a staged secret is blocked', blocked.status !== 0);
    check('the block is explained in ShipClear\'s words', /ShipClear blocked/.test(blocked.stderr));

    git('rm', '-q', '--cached', 'leak.js'); fs.rmSync(path.join(dir, 'leak.js'));
    fs.writeFileSync(path.join(dir, 'ok.txt'), 'ok\n');
    git('add', 'ok.txt');
    check('a clean commit goes through', git('commit', '-q', '-m', 'ok').status === 0);

    // Scanner unavailable → warn and let it through, never a wall of npm errors.
    fs.writeFileSync(path.join(bin, 'shipclear'), '#!/bin/sh\necho "npm error 404 Not Found" >&2\nexit 1\n', { mode: 0o755 });
    fs.writeFileSync(path.join(dir, 'more.txt'), 'more\n');
    git('add', 'more.txt');
    const open = git('commit', '-q', '-m', 'more');
    check('when the scanner cannot run, the commit is let through', open.status === 0);
    check('…with a ShipClear-worded warning, not raw npm output', /ShipClear guard: could not run/.test(open.stderr));
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// --- .shipclearignore silences pattern matching, never a secrets-file check ---
// The remedy ShipClear itself recommends for a false positive ("add the path
// to .shipclearignore") used to disable two safety nets at once: the critical
// that fires when a .env is actually committed, and the pre-commit hook that
// blocks staging one. A user who followed that advice to quiet a false alarm
// switched off the protection that matters most and was told nothing — the
// report went on printing "[/] Committed .env files — nothing found", which
// was not a result but an absence of one.
//
// The rule these pin: a check that reads only a path's *identity* cannot have
// a false positive, so the ignore file does not reach it. A check that reads
// *contents* can, so it does.
console.log('\n.shipclearignore scope');
{
  const SECRET = 'A9f3Kd7Lq2Wz8Xc1Vb5Nm' + '4Jh6Gy0Tr3Us7Ip9Oe';
  const KEY_BODY = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC' + 'abcdefghijklmnop';
  const pem = `-----BEGIN PRIVATE KEY-----\n${KEY_BODY}\n-----END PRIVATE KEY-----\n`;

  const dir = emptyRepo('ignore-scope');
  // Everything a user would reach for to silence a .env false positive, plus
  // a code file, which is the one thing it is legitimately for.
  fs.writeFileSync(path.join(dir, '.shipclearignore'),
    '.env\ndeploy.pem\nsweep.pem\nnoisy.js\n');
  fs.writeFileSync(path.join(dir, '.env'), `API_KEY=${SECRET}\n`);
  fs.writeFileSync(path.join(dir, 'deploy.pem'), pem);
  fs.writeFileSync(path.join(dir, 'sweep.pem'), pem);
  fs.writeFileSync(path.join(dir, 'noisy.js'), `const k = "${FAKE_ANTHROPIC_KEY}";\n`);
  const git = (...args) => execFileSync('git', ['-c', 'user.email=t@t.co', '-c', 'user.name=T',
    '-c', 'commit.gpgsign=false', ...args], { cwd: dir, stdio: 'ignore' });
  // .env and deploy.pem committed; sweep.pem left untracked.
  git('add', '-f', '.env', 'deploy.pem', 'noisy.js', '.shipclearignore');
  git('commit', '-q', '-m', 'init');

  const g = runGate(dir);
  const ids = g.findings.map((f) => `${f.id}@${f.file}`);

  check('an ignored .env that is committed is still a critical',
    g.findings.some((f) => f.id === 'env-tracked' && f.file === '.env' && f.severity === 'critical'),
    JSON.stringify(ids));
  check('an ignored private key that is committed is still a critical',
    g.findings.some((f) => f.id === 'key-file-tracked' && f.file === 'deploy.pem' && f.severity === 'critical'),
    JSON.stringify(ids));
  check('an ignored key file the next `git add -A` would sweep in is still flagged',
    g.findings.some((f) => f.id === 'key-file-uncommitted' && f.file === 'sweep.pem'),
    JSON.stringify(ids));
  check('...so the verdict is DO NOT SHIP, not a silent clear',
    verdictOf(g.findings) === 'DO_NOT_SHIP', verdictOf(g.findings));
  check('...and those checks report findings rather than passing on an empty list',
    ['committed-env-files', 'committed-key-files', 'uncommitted-key-files']
      .every((id) => g.checks.find((c) => c.id === id).status === 'findings'),
    JSON.stringify(g.checks.filter((c) => /committed|key-files/.test(c.id))));

  // The other half of the rule: the ignore file must keep doing its real job.
  check('an ignored code file is still exempt from content pattern matching',
    !g.findings.some((f) => f.file === 'noisy.js'), JSON.stringify(ids));

  fs.rmSync(dir, { recursive: true, force: true });
}

// The hook is the net that actually stops the leak, rather than reporting on
// it afterwards — so the same rule has to hold there, and `ignored(rel)` used
// to be tested above the .env guard rather than below it.
{
  const KEY_BODY = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC' + 'abcdefghijklmnop';
  const staged = (files, ignoreList) => {
    const dir = emptyRepo('ignore-scope-hook');
    fs.writeFileSync(path.join(dir, '.shipclearignore'), ignoreList);
    for (const [name, body] of Object.entries(files)) fs.writeFileSync(path.join(dir, name), body);
    execFileSync('git', ['add', '-f', ...Object.keys(files)], { cwd: dir, stdio: 'ignore' });
    const r = spawnSync('node', [path.join(here, '../cli/bin/shipclear.js'), 'scan', '--staged'],
      { cwd: dir, encoding: 'utf8' });
    fs.rmSync(dir, { recursive: true, force: true });
    return r;
  };

  const env = staged({ '.env': 'API_KEY=whatever\n' }, '.env\n');
  check('the commit guard blocks a staged .env even when .shipclearignore lists it',
    env.status === 1, `exit ${env.status}: ${env.stdout}${env.stderr}`);
  check('...and says it is a .env secrets file',
    /\.env secrets file/.test(env.stderr), env.stderr);

  // Binary, so stagedContent returns null: before the identity guard this
  // file reached no check at all and was committed in silence.
  const p12 = staged({ 'client.p12': Buffer.from([0x30, 0x82, 0x04, 0x00, 0xff, 0x00]).toString('binary') },
    'client.p12\n');
  check('the commit guard blocks a staged binary private key (.p12), which no content scan could see',
    p12.status === 1, `exit ${p12.status}: ${p12.stdout}${p12.stderr}`);
  check('...and says it is a private key file',
    /private key file/.test(p12.stderr), p12.stderr);

  const pem = staged({ 'id_rsa': `-----BEGIN PRIVATE KEY-----\n${KEY_BODY}\n-----END PRIVATE KEY-----\n` },
    'id_rsa\n');
  check('the commit guard blocks a staged id_rsa even when .shipclearignore lists it',
    pem.status === 1, `exit ${pem.status}: ${pem.stdout}${pem.stderr}`);

  // And still lets through what the ignore file is actually for.
  const noisy = staged({ 'noisy.js': `const k = "${FAKE_ANTHROPIC_KEY}";\n` }, 'noisy.js\n');
  check('the commit guard still honours .shipclearignore for a code file\'s contents',
    noisy.status === 0, `exit ${noisy.status}: ${noisy.stdout}${noisy.stderr}`);
}

// --- the test-account registry the prevention rules point at ---
// core/prevention.md tells the AI to keep generated test logins in
// .shipclear/test-accounts.json "git-ignored" — so the gitignore block has
// to actually ignore it, a tracked copy has to be a finding, and the
// JSON shape it'd be written in has to match the hardcoded-login check.
console.log('\ntest-account registry');
{
  const { GITIGNORE_BLOCK } = await import('../cli/lib/fix.js');
  const { PASSWORD_ASSIGNMENT, SUSPICIOUS_ACCOUNT_EMAIL } = await import('../cli/lib/patterns.js');
  check('gitignore block ignores .shipclear/', /^\.shipclear\/$/m.test(GITIGNORE_BLOCK));
  // Assembled at runtime so this file never contains a login-shaped pair
  // itself (the self-gate scans tests/run.js — only fixtures/ is ignored).
  const adminEmail = 'admin@' + 'app.test';
  const pw = 'pass' + 'word';
  const jsonPair = `{ "email": "${adminEmail}", "${pw}": "letmein1" }`;
  const objPair = `{ email: '${adminEmail}', ${pw}: 'letmein1' }`;
  check('JSON-shaped "password": "…" matches the hardcoded-login check', PASSWORD_ASSIGNMENT.test(jsonPair));
  check('unquoted password: "…" still matches', PASSWORD_ASSIGNMENT.test(objPair));
  // Short password variable names an AI sometimes uses (missed on a monorepo
  // test until the pattern was broadened).
  check('pwd = "…" matches', PASSWORD_ASSIGNMENT.test('pwd = ' + '"letmein123"'));
  check('PW = "…" is deliberately NOT matched (too ambiguous/short)',
    !PASSWORD_ASSIGNMENT.test('PW = ' + '"letmein123"'));
  check('quoted admin email still matches', SUSPICIOUS_ACCOUNT_EMAIL.test(`"email": "${adminEmail}"`));

  // Real-world find: a genuine, unprompted AI coding session (not a
  // scripted fixture) built a waitlist app and gated /admin with exactly
  // this shape — a bare username, no email at all, "overridable" via env
  // but shipping a real hardcoded default. The original patterns required
  // an email for the account signal and direct adjacency for the password
  // signal, so this slipped through to a false CLEARED TO SHIP.
  const envFallbackUser = 'const ADMIN_USER = process.env.ADMIN_USER || ' + '"admin";';
  const envFallbackPw = 'const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || ' + '"launchpad";';
  check('bare "admin" username via env-fallback is an account signal (no email needed)',
    SUSPICIOUS_ACCOUNT_EMAIL.test(envFallbackUser));
  check('password via the same env-fallback idiom is a password signal',
    PASSWORD_ASSIGNMENT.test(envFallbackPw));
  check('a bare literal with no account-holder identifier nearby is NOT a signal on its own',
    !SUSPICIOUS_ACCOUNT_EMAIL.test('const ROLE_DEFAULT = ' + '"admin";'));

  // Same find, exercised end-to-end through the real gate (a real git repo,
  // a real file, runGate) rather than just the two regexes in isolation —
  // this is what actually shipped as a false CLEARED TO SHIP, so it's what
  // must stay caught.
  {
    const realDir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipclear-realworld-'));
    const realGit = (...args) =>
      execFileSync('git', ['-c', 'user.email=tests@shipclear.local', '-c', 'user.name=ShipClear Tests',
        '-c', 'commit.gpgsign=false', ...args], { cwd: realDir, stdio: ['ignore', 'pipe', 'pipe'] });
    fs.writeFileSync(path.join(realDir, 'server.js'),
      `${envFallbackUser}\n${envFallbackPw}\nfunction requireAdmin() {}\n`);
    realGit('init', '-q', '-b', 'main');
    realGit('add', 'server.js');
    realGit('commit', '-q', '-m', 'add admin gate');
    const realFindings = runGate(realDir).findings;
    check('the real generated app\'s admin gate is caught end-to-end',
      realFindings.some((f) => f.id === 'test-account' && f.file === 'server.js'));
    check('the real generated app is no longer falsely CLEARED',
      verdictOf(realFindings) !== 'CLEARED');
    fs.rmSync(realDir, { recursive: true, force: true });
  }

  const dir = makeRepo('clean-app');
  const gitIn = (...args) =>
    execFileSync('git', ['-c', 'user.email=tests@shipclear.local', '-c', 'user.name=ShipClear Tests',
      '-c', 'commit.gpgsign=false', ...args], { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'] });
  fs.mkdirSync(path.join(dir, '.shipclear'));
  fs.writeFileSync(path.join(dir, '.shipclear', 'test-accounts.json'), `[${jsonPair}]\n`);
  gitIn('add', '-f', '.shipclear/test-accounts.json'); gitIn('commit', '-q', '-m', 'oops');
  const { findings } = runGate(dir);
  check('a tracked .shipclear/test-accounts.json is a test-account finding',
    findings.some((f) => f.id === 'test-account' && f.file === '.shipclear/test-accounts.json'));
  fs.rmSync(dir, { recursive: true, force: true });

  // Untracked (as the rules intend): the gate still reminds the user at
  // launch time that these logins exist — without touching the verdict.
  const dir2 = makeRepo('clean-app');
  fs.mkdirSync(path.join(dir2, '.shipclear'));
  fs.writeFileSync(path.join(dir2, '.shipclear', 'test-accounts.json'), `[${jsonPair}]\n`);
  const r2 = runGate(dir2);
  check('an untracked registry yields an info reminder',
    r2.findings.some((f) => f.id === 'test-registry-present' && f.severity === 'info'));
  check('…that does not change the verdict', verdictOf(r2.findings) === 'CLEARED');
  check('…and is not mistaken for a committed one',
    !r2.findings.some((f) => f.id === 'test-account'));
  fs.rmSync(dir2, { recursive: true, force: true });
}

// --- the semantic checklist exists in two places and must agree ---
// core/gate-checklist.md is canonical (adapters are generated from it); the
// markdown report carries its own copy for the host AI, and nothing checks
// that pair automatically — see the invariant in wiki/architecture/overview.
console.log('\nsemantic checklist stays in sync');
{
  const canonical = fs.readFileSync(path.join(here, '../core/gate-checklist.md'), 'utf8');
  const md = renderMarkdown({ findings: [], notes: [], verdict: 'CLEARED', version: '0.0.0' });
  const generic = fs.readFileSync(path.join(here, '../adapters/generic/INSTRUCTIONS.md'), 'utf8');
  for (const topic of ['Credentials actually in use', 'File and object storage',
    'Proxy and ingress', 'Outbound fetches', 'Header coverage']) {
    check(`"${topic}" is in the canonical checklist`, canonical.includes(topic));
    check(`"${topic}" reaches the ship report`, md.includes(topic));
    check(`"${topic}" reaches the generated adapters`, generic.includes(topic));
  }
}

// --- the live probe (no network: the HTTP layer is injected) ---
// It exists because three of the real app's findings were invisible in source
// — a bucket policy applied at runtime, a proxy route's behaviour, a missing
// header. Its constraints are the feature: GET only, one address, opt-in.
console.log('\nlive probe');
{
  // A fake site. Any path not listed answers 404.
  const site = (routes) => {
    const seen = [];
    const request = async (url, method) => {
      seen.push(`${method} ${url}`);
      const path = new URL(url).pathname;
      const r = routes[path];
      if (!r) return { status: 404, headers: {}, body: 'not found' };
      return { status: r.status ?? 200, headers: r.headers || {}, body: r.body || '' };
    };
    return { request, seen };
  };

  {
    const { request, seen } = site({
      '/': { headers: { 'content-type': 'text/html' }, body: '<html>hi</html>' },
      '/metrics': { headers: { 'content-type': 'text/plain' }, body: 'http_requests_total 42\n'.repeat(20) },
      '/media/': { headers: { 'content-type': 'application/xml' }, body: '<ListBucketResult><Key>uploads/private.png</Key></ListBucketResult>' },
      '/media/minio/health/live': { status: 200, headers: {}, body: '' },
    });
    const staticFindings = [{
      id: 'proxy-exposes-service', severity: 'high', file: 'Caddyfile', line: 7,
      route: '/media/*', service: 'minio', detail: 'static finding.',
    }];
    const { findings, notes } = await runProbe('https://app.example.com', staticFindings, { request });

    check('probe only ever issues GET requests', seen.every((r) => r.startsWith('GET ')), seen.join(', '));
    check('probe only touches the address it was given',
      seen.every((r) => r.includes('https://app.example.com/')), seen.join(', '));
    check('a reachable /metrics is reported', findings.some((f) => f.id === 'debug-route-public' && /metrics/.test(f.detail)));
    check('a proven-open debug page outranks a suspected one',
      findings.find((f) => f.id === 'debug-route-public')?.severity === 'high');
    check('a storage root that returns a file list is critical',
      findings.some((f) => f.id === 'public-bucket' && f.severity === 'critical' && f.listing));
    check('the bucket finding quotes what the live site answered',
      /returned a list of the files/.test(findings.find((f) => f.id === 'public-bucket')?.detail || ''));
    check('missing page headers on the live root are reported',
      findings.some((f) => f.id === 'headers-html-uncovered' && /Content-Security-Policy/.test(f.detail)));
    check('a static proxy finding is confirmed in place, not duplicated',
      staticFindings[0].probeConfirmed === true
      && /Confirmed live/.test(staticFindings[0].detail)
      && !findings.some((f) => f.id === 'proxy-exposes-service'));
    check('the probe says how many requests it made', notes.some((n) => /read-only requests/.test(n)));
  }

  // A site that answers 200 for everything would otherwise "fail" every check.
  {
    const { request } = site({});
    const everything = async (url, method) => {
      const res = await request(url, method);
      return { status: 200, headers: { 'content-type': 'text/html' }, body: '<html>app</html>' };
    };
    const { findings, notes } = await runProbe('https://spa.example.com', [], { request: everything });
    check('a catch-all 200 site does not produce a finding per path',
      !findings.some((f) => f.id === 'debug-route-public'),
      findings.map((f) => f.detail).join(' | '));
    check('...and the report says why it held back', notes.some((n) => /catch-all/.test(n)));
  }

  // A protected endpoint is a pass. 401/403/404 must never be a finding.
  {
    const { request } = site({
      '/': { headers: { 'content-security-policy': "default-src 'self'; frame-ancestors 'none'", 'strict-transport-security': 'max-age=31536000', 'x-content-type-options': 'nosniff' } },
      '/metrics': { status: 401, headers: {}, body: 'unauthorized' },
      '/api/docs': { status: 404, headers: {}, body: '' },
    });
    const { findings, notes } = await runProbe('https://tidy.example.com', [], { request });
    check('a 401 on a debug page is not a finding', !findings.some((f) => f.id === 'debug-route-public'), findings.map((f) => f.detail).join());
    check('a CSP with frame-ancestors satisfies the X-Frame-Options check',
      !findings.some((f) => f.id === 'headers-html-uncovered'), findings.map((f) => f.detail).join());
    check('a clean probe says the headers are there', notes.some((n) => /does send the headers/.test(n)));
  }

  // An unreachable address must fail clearly and test nothing.
  {
    const request = async () => ({ error: 'getaddrinfo ENOTFOUND nope.example.com' });
    const { findings, notes, requests } = await runProbe('https://nope.example.com', [], { request });
    check('an unreachable site produces no findings', findings.length === 0);
    check('...and says so plainly', notes.some((n) => /could not reach/.test(n)));
    check('...and stops after the first request', requests === 1, String(requests));
  }

  check('a non-http address is refused', !!normalizeBase('file:///etc/passwd').error);
  check('a bare hostname is read as https', normalizeBase('app.example.com').base === 'https://app.example.com');
  check('a trailing slash is normalized away', normalizeBase('https://app.example.com/').base === 'https://app.example.com');

  // Every probe test above injects a fake HTTP layer, which leaves the real
  // request path unproven. This one runs the actual code against a throwaway
  // server on 127.0.0.1 — our own machine, no external traffic.
  {
    const server = http.createServer((req, res) => {
      if (req.url === '/metrics') {
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end('http_requests_total 1\n'.repeat(40));
      } else if (req.url === '/') {
        res.writeHead(200, { 'content-type': 'text/html' });
        res.end('<html>home</html>');
      } else {
        res.writeHead(404, { 'content-type': 'text/plain' });
        res.end('nope');
      }
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    const methods = [];
    server.on('request', (req) => methods.push(req.method));

    const { findings, notes } = await runProbe(`http://127.0.0.1:${port}`, []);
    check('the real request path finds a reachable /metrics',
      findings.some((f) => f.id === 'debug-route-public' && /metrics/.test(f.detail)),
      findings.map((f) => f.detail).join(' | '));
    check('the real request path reports the missing page headers',
      findings.some((f) => f.id === 'headers-html-uncovered'));
    check('the real request path issued nothing but GETs',
      methods.length > 0 && methods.every((m) => m === 'GET'), methods.join(','));
    check('the real probe reports how many requests it made',
      notes.some((n) => /read-only requests to http:\/\/127\.0\.0\.1/.test(n)), notes.join(' | '));
    await new Promise((resolve) => server.close(resolve));
  }

  // The adapters must not probe a live site on the user's behalf — same class
  // of decision as rewriting history.
  for (const rel of ['adapters/generic/INSTRUCTIONS.md', 'adapters/claude-code/commands/safe-to-ship.md']) {
    const text = fs.readFileSync(path.join(here, '..', rel), 'utf8');
    check(`${rel} forbids probing unasked`, /Never run `shipclear ship --probe/.test(text));
  }
}

// --- the AI adapters must not run the destructive fix unasked ---
// The Claude Code /safe-to-ship command tells an agent to run ship and act
// on the report. Nothing else would stop it from running --fix-history for
// the user; that decision must stay human.
console.log('\nadapters');
{
  const cmd = fs.readFileSync(path.join(here, '../adapters/claude-code/commands/safe-to-ship.md'), 'utf8');
  const generic = fs.readFileSync(path.join(here, '../adapters/generic/INSTRUCTIONS.md'), 'utf8');
  check('/safe-to-ship tells the agent never to run --fix-history unasked',
    /Never run `shipclear ship --fix-history` on the user's behalf/.test(cmd));
  check('generic instructions carry the same rule',
    /Never run `shipclear ship --fix-history` on the user's behalf/.test(generic));
  // The dependency fix is the one place an adapter is allowed to change the
  // project. The safe half it may just do; the forced half needs the user's
  // consent first, obtained in conversation rather than through a terminal
  // prompt — and the agent owns the consequences of what it asked for.
  for (const [rel, text] of [['safe-to-ship', cmd], ['generic instructions', generic]]) {
    check(`${rel} permits the safe dependency upgrade, so the easy fix still happens`,
      /Run `npx shipclear ship --fix-deps` yourself/.test(text), rel);
    check(`${rel} requires asking the user before any forced upgrade`,
      /ask the user before touching anything/.test(text)
      && /Only after they say yes, run `npx shipclear ship --fix-deps=force`/.test(text), rel);
    check(`${rel} says plainly that a forced upgrade can break the app`,
      /can stop a working app from working/.test(text), rel);
    check(`${rel} says --force rewrites package.json, not just the lockfile`,
      /rewrites `package\.json` as well as the lockfile/.test(text));
    // The half that is easy to leave out: having asked and been told yes, the
    // agent is responsible for the fallout, not the user.
    check(`${rel} makes the agent repair what a forced upgrade breaks`,
      /If the upgrade broke something, fix it/.test(text), rel);
    // The user's explicit requirement: a closing summary anyone can read.
    check(`${rel} requires a plain-English summary at the end`,
      /plain-English summary of everything that changed/.test(text)
      && /no technical background/.test(text), rel);
    // Jargon is the thing that makes a consent question meaningless: a user
    // cannot agree to a risk described in words they do not know.
    check(`${rel} forbids jargon in the question it asks`,
      /do not say "semver major", "transitive", or "breaking change" without explaining/.test(text), rel);
  }
}

// --- help must document every command and flag the CLI actually accepts ---
// `--version` worked for three releases while being absent from `--help`, and
// the README had no command list at all — someone browsing GitHub could not
// see what the tool does without installing it. Three places, kept in step.
console.log('\nhelp, the CLI and the README agree on what exists');
{
  const binSrc = fs.readFileSync(path.join(here, '../cli/bin/shipclear.js'), 'utf8');
  const readme = fs.readFileSync(path.join(here, '../README.md'), 'utf8');
  const help = binSrc.split('const HELP = `')[1].split('`;')[0];

  const commands = [...binSrc.matchAll(/^\s+case '([a-z][a-z-]*)':/gm)].map((m) => m[1]);
  check('found the command list in the router', commands.length >= 4, commands.join(', '));
  for (const c of commands) {
    check(`--help documents \`${c}\``, help.includes(`shipclear ${c}`));
    check(`README documents \`${c}\``, readme.includes(`shipclear ${c}`));
  }

  // Flags the router actually reads. --quiet is deliberately undocumented:
  // it exists for the generated commit hook, not for people.
  const flags = new Set([
    ...[...binSrc.matchAll(/args\.includes\('(--[a-z-]+)'\)/g)].map((m) => m[1]),
    ...[...binSrc.matchAll(/flagValue\(args, '(--[a-z-]+)'\)/g)].map((m) => m[1]),
  ]);
  flags.delete('--quiet');
  check('found the flag list in the router', flags.size >= 5, [...flags].join(' '));
  for (const f of flags) check(`--help documents ${f}`, help.includes(f), [...flags].join(' '));

  check('--help documents --version, which has always worked', help.includes('--version'));
}

// --- CLI smoke test ---
console.log('\ncli');
{
  const out = execFileSync('node', [path.join(here, '../cli/bin/shipclear.js'), '--version'], { encoding: 'utf8' });
  check('--version prints a version', /^\d+\.\d+\.\d+$/.test(out.trim()), out.trim());

  // --help / -h / help are the first thing anyone confused tries — they
  // must succeed cleanly, not print help text and THEN report themselves
  // as an unknown command (a real regression this project shipped once).
  const bin = path.join(here, '../cli/bin/shipclear.js');
  for (const flag of ['--help', '-h', 'help']) {
    const r = spawnSync('node', [bin, flag], { encoding: 'utf8' });
    check(`\`shipclear ${flag}\` exits 0`, r.status === 0, `exit ${r.status}`);
    check(`\`shipclear ${flag}\` doesn't call itself unknown`,
      !r.stdout.includes('Unknown command') && !(r.stderr || '').includes('Unknown command'));
  }

  // A filesystem error mid-command must produce a plain-English message,
  // never a raw Node stack trace — a real crash this project shipped once
  // (found by testing a read-only directory; reproduced here portably
  // across OSes with a `.gitignore` that's a directory instead of a file,
  // since chmod-based permission tricks aren't reliable on Windows CI).
  {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipclear-crash-test-'));
    fs.mkdirSync(path.join(dir, '.gitignore'));
    const r = spawnSync('node', [bin, 'setup'], { cwd: dir, encoding: 'utf8' });
    check('a filesystem error during setup exits non-zero', r.status !== 0);
    check('a filesystem error shows a plain message, not a stack trace',
      /ShipClear hit an unexpected problem/.test(r.stderr) && !/at Object\.|at cmdSetup|node:fs:/.test(r.stderr),
      r.stderr.slice(0, 200));
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// --- the README badge ---
// A badge is a security claim, so it is held to the verdict's standard: it
// must never read green for code nobody checked. These tests pin the three
// things that guarantee that — the badge is a live workflow status, the
// workflow grades the commit as pushed (--no-fix) and only on a full
// CLEARED (--strict) — plus the placement bug found by running the command
// on this very repo.
console.log('\nbadge');
{
  const bin = path.join(here, '../cli/bin/shipclear.js');

  const newRepo = (name) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), `shipclear-badge-${name}-`));
    execFileSync('git', ['init', '-q', '-b', 'main', '.'], { cwd: dir });
    execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
    execFileSync('git', ['config', 'user.name', 'Test'], { cwd: dir });
    return dir;
  };

  // --- slug parsing: every remote form a real user might have ---
  for (const [url, want] of [
    ['https://github.com/o/r.git', 'o/r'],
    ['https://github.com/o/r', 'o/r'],
    ['git@github.com:o/r.git', 'o/r'],
    ['ssh://git@github.com/o/r.git', 'o/r'],
  ]) {
    const dir = newRepo('slug');
    execFileSync('git', ['remote', 'add', 'origin', url], { cwd: dir });
    const slug = githubSlug(dir);
    check(`githubSlug reads ${url}`, slug && `${slug.owner}/${slug.repo}` === want,
      JSON.stringify(slug));
    fs.rmSync(dir, { recursive: true, force: true });
  }
  {
    const dir = newRepo('nongh');
    execFileSync('git', ['remote', 'add', 'origin', 'https://gitlab.com/o/r.git'], { cwd: dir });
    check('githubSlug returns null for a non-GitHub remote', githubSlug(dir) === null);
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // --- the badge must be a live status, never a hardcoded color ---
  const badge = badgeMarkdown({ owner: 'o', repo: 'r', branch: 'main' });
  check('the badge points at the ShipClear workflow run',
    badge.includes('/actions/workflows/shipclear.yml/badge.svg'), badge);
  check('the badge is scoped to the branch and to pushed code',
    badge.includes('branch=main') && badge.includes('event=push'), badge);
  check('the badge carries no hardcoded color', !/brightgreen|-green\)|shields\.io\/badge\//.test(badge), badge);

  // --- placement ---
  check('an existing static badge is replaced in place',
    withBadge('# App\n\n[![ShipClear: cleared to ship](https://img.shields.io/badge/ShipClear-cleared%20to%20ship-brightgreen)](https://x)\n', badge)
      .text.includes(badge));
  check('the retired static badge does not survive the replacement',
    !withBadge('# App\n\n[![ShipClear: cleared to ship](https://img.shields.io/badge/ShipClear-cleared%20to%20ship-brightgreen)](https://x)\n', badge)
      .text.includes('shields.io/badge/ShipClear'));
  check('an existing badge row is joined, not disturbed', (() => {
    const r = withBadge('# App\n\n[![MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)\n\nprose\n', badge);
    return r.text.includes(badge) && r.text.includes('[![MIT]');
  })());
  check('with no badge row the badge goes under the title',
    withBadge('# App\n\nprose\n', badge).text.startsWith('# App\n\n' + badge));
  check('with no title at all the badge goes to the top',
    withBadge('just prose\n', badge).text.startsWith(badge));
  check('re-running leaves the README untouched',
    withBadge('# App\n\n' + badge + '\n', badge).changed === false);

  // The matcher used to be a "shipclear" substring search, which in this
  // repo matched github.com/adamtimmerberg/ShipClear in EVERY badge URL and
  // replaced the CI badge instead of adding ours. Found by running
  // `shipclear badge` on this project's own README.
  {
    const ci = '[![CI](https://github.com/someone/shipclear-tools/actions/workflows/ci.yml/badge.svg)](https://github.com/someone/shipclear-tools)';
    const r = withBadge(`# Tools\n\n${ci}\n`, badge);
    check('a repo whose name contains "shipclear" keeps its other badges',
      r.text.includes(ci) && r.text.includes(badge), r.text);
  }

  // --- the generated workflow carries the whole guarantee ---
  const yaml = workflowYaml();
  check('the generated workflow grades the commit as pushed (--no-fix)', yaml.includes('--no-fix'));
  check('the generated workflow only passes on CLEARED (--strict)', yaml.includes('--strict'));
  check('the generated workflow fetches full history for the history scan',
    yaml.includes('fetch-depth: 0'));
  check('the generated workflow runs on every push', /^on:\n  push:/m.test(yaml));
  // Unknown flags are ignored silently, so an older CLI would run plain
  // `ship --no-fix` and exit 0 on HIGH findings — a green badge for a repo
  // that did not clear. Confirmed against the published 1.0.0.
  check('the generated workflow pins a CLI new enough to know --strict',
    yaml.includes(`shipclear@^${MIN_CLI_VERSION}`), yaml);
  // The badge must run the version that installed it. A hardcoded floor goes
  // stale on the next release, and a badge then reports a green produced by
  // an older, weaker gate than the one the user ran locally.
  check('the badge pins the version that installed it', (() => {
    const v = JSON.parse(fs.readFileSync(path.join(here, '../package.json'), 'utf8')).version;
    return MIN_CLI_VERSION === v;
  })(), `MIN_CLI_VERSION=${MIN_CLI_VERSION}`);
  check('...and the pin is new enough to understand --strict', (() => {
    const cmp = (a, b) => a.split('.').map(Number).reduce((acc, n, i) => acc || n - Number(b.split('.')[i]), 0);
    return cmp(MIN_CLI_VERSION, '1.1.0') >= 0;
  })(), MIN_CLI_VERSION);
  check('the generated workflow is named for the badge label', /^name: ShipClear$/m.test(yaml));

  // The bug this guards, reproduced exactly as it happened: install a badge
  // on main, cut a release branch, re-run `badge`. The old code rewrote the
  // badge to ?branch=release/9.9.9 and shipped a public security claim about
  // a branch that was about to be deleted.
  {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipclear-badgebranch-'));
    const git = (...a) => execFileSync('git', ['-c', 'user.email=t@shipclear.local',
      '-c', 'user.name=T', '-c', 'commit.gpgsign=false', ...a], { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'] });
    git('init', '-q', '-b', 'main');
    git('remote', 'add', 'origin', 'https://github.com/someone/thing.git');
    fs.writeFileSync(path.join(dir, 'README.md'), '# Thing\n');
    git('add', '-A'); git('commit', '-q', '-m', 'first');
    // What a clone would have: a remote-tracking main, and origin/HEAD.
    const sha = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir, encoding: 'utf8' }).trim();
    git('update-ref', 'refs/remotes/origin/main', sha);
    git('symbolic-ref', 'refs/remotes/origin/HEAD', 'refs/remotes/origin/main');

    check('the default branch comes from origin, not the checkout', defaultBranch(dir) === 'main', defaultBranch(dir));

    const first = installBadge(dir);
    check('a first install points the badge at the default branch', first.branch === 'main', first.branch);
    const afterFirst = fs.readFileSync(path.join(dir, 'README.md'), 'utf8');
    check('...and writes that branch into the README', badgeBranchIn(afterFirst) === 'main', String(badgeBranchIn(afterFirst)));

    git('checkout', '-q', '-b', 'release/9.9.9');
    const second = installBadge(dir);
    check('re-running from a release branch keeps the badge on main', second.branch === 'main', second.branch);
    const afterSecond = fs.readFileSync(path.join(dir, 'README.md'), 'utf8');
    check('...and does not touch the README', afterSecond === afterFirst,
      badgeBranchIn(afterSecond) + ' — the exact regression this guards');
    check('...and says which branch the badge reports, and which you are on',
      second.done.some((d) => /already reports `main`/.test(d) && /release\/9\.9\.9/.test(d)), second.done.join(' | '));

    // A first install from a feature branch must not quietly track it either.
    fs.writeFileSync(path.join(dir, 'README.md'), '# Thing\n');
    const third = installBadge(dir);
    check('a first install from a feature branch still targets the default', third.branch === 'main', third.branch);
    check('...and says so plainly', third.done.some((d) => /default branch/.test(d)), third.done.join(' | '));
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // No remote-tracking refs at all (a repo that has never been fetched):
  // fall back to the checkout rather than guessing or throwing.
  {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipclear-badgenoremote-'));
    const git = (...a) => execFileSync('git', ['-c', 'user.email=t@shipclear.local',
      '-c', 'user.name=T', '-c', 'commit.gpgsign=false', ...a], { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'] });
    git('init', '-q', '-b', 'trunk');
    fs.writeFileSync(path.join(dir, 'x.txt'), 'x\n');
    git('add', '-A'); git('commit', '-q', '-m', 'first');
    check('with nothing to ask, the default falls back to the checkout', defaultBranch(dir) === 'trunk', defaultBranch(dir));
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // Caught in the wild: running `shipclear badge` while on a release branch
  // silently repointed this README's badge at that branch, and `git add -A`
  // shipped it. The badge then described a branch that was about to be
  // deleted instead of main — a public security claim about the wrong thing.
  check("this repo's README badge tracks main", (() => {
    const readme = fs.readFileSync(path.join(here, '../README.md'), 'utf8');
    const m = readme.match(/shipclear\.yml\/badge\.svg\?branch=([^&)]+)/);
    return m && m[1] === 'main';
  })(), 'README badge is pinned to a branch other than main');

  // This repo's own workflow is what its own badge reports. If either flag
  // were ever dropped from it, this project's badge could show green for a
  // repo that did not fully clear — the exact failure it warns users about.
  {
    const own = fs.readFileSync(path.join(here, '../.github/workflows/shipclear.yml'), 'utf8');
    check("ShipClear's own badge workflow uses --no-fix --strict",
      /ship --no-fix --strict/.test(own));
  }

  // --- the command, end to end ---
  {
    const dir = newRepo('cmd');
    fs.writeFileSync(path.join(dir, 'README.md'), '# LaunchPad\n\nMy app.\n');
    fs.writeFileSync(path.join(dir, 'app.js'), 'console.log("hi");\n');
    execFileSync('git', ['add', '-A'], { cwd: dir });
    execFileSync('git', ['commit', '-qm', 'init'], { cwd: dir });

    // No remote: a live badge has nothing to report on, so it must refuse
    // rather than write a badge that can never turn green.
    const noRemote = spawnSync('node', [bin, 'badge'], { cwd: dir, encoding: 'utf8' });
    check('badge refuses without a GitHub remote', noRemote.status === 1, `exit ${noRemote.status}`);
    check('badge explains how to get a remote', /remote add origin/.test(noRemote.stderr));
    check('badge writes no workflow when it refuses',
      !fs.existsSync(path.join(dir, WORKFLOW_REL)));

    execFileSync('git', ['remote', 'add', 'origin', 'https://github.com/someone/launchpad.git'], { cwd: dir });
    const r = spawnSync('node', [bin, 'badge'], { cwd: dir, encoding: 'utf8' });
    check('badge succeeds once there is a GitHub remote', r.status === 0, r.stderr);
    check('badge writes the workflow', fs.existsSync(path.join(dir, WORKFLOW_REL)));
    check('badge puts the badge in the README',
      fs.readFileSync(path.join(dir, 'README.md'), 'utf8')
        .includes('someone/launchpad/actions/workflows/shipclear.yml/badge.svg'));
    check('badge says the badge reads "no status" until the first run',
      /no status/.test(r.stdout));

    // Second run must not duplicate anything.
    spawnSync('node', [bin, 'badge'], { cwd: dir, encoding: 'utf8' });
    const readme = fs.readFileSync(path.join(dir, 'README.md'), 'utf8');
    check('badge is idempotent', readme.split('shipclear.yml/badge.svg').length - 1 === 1);
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // An existing workflow is never overwritten — but one missing the flags
  // would let the badge read green for a repo that only partly cleared, so
  // it has to be called out rather than left as a quiet lie.
  {
    const dir = newRepo('existing');
    fs.writeFileSync(path.join(dir, 'README.md'), '# App\n');
    fs.mkdirSync(path.join(dir, '.github/workflows'), { recursive: true });
    const theirs = 'name: ShipClear\non: push\njobs:\n  gate:\n    runs-on: ubuntu-latest\n    steps:\n      - run: npx shipclear ship\n';
    fs.writeFileSync(path.join(dir, WORKFLOW_REL), theirs);
    execFileSync('git', ['remote', 'add', 'origin', 'https://github.com/o/r.git'], { cwd: dir });
    const res = installBadge(dir);
    check('an existing workflow is left exactly as it was',
      fs.readFileSync(path.join(dir, WORKFLOW_REL), 'utf8') === theirs);
    check('an existing workflow missing the flags is called out',
      res.warnings.some((w) => /--no-fix --strict/.test(w)), JSON.stringify(res.warnings));
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // --- --strict: the exit code the badge is computed from ---
  // Plain `ship` exits 0 on SHIP WITH FIXES, because a human reads the
  // report and decides. A badge cannot read, so --strict must fail there.
  {
    const dir = newRepo('strict-high');
    fs.writeFileSync(path.join(dir, 'app.js'), 'console.log(1);\n');
    fs.writeFileSync(path.join(dir, '.gitignore'), 'node_modules/\n');
    fs.writeFileSync(path.join(dir, '.env'), 'API_TOKEN=' + 'placeholder-value-1234\n');
    execFileSync('git', ['add', 'app.js', '.gitignore'], { cwd: dir });
    execFileSync('git', ['commit', '-qm', 'init'], { cwd: dir });

    const plain = spawnSync('node', [bin, 'ship', '--no-fix'], { cwd: dir, encoding: 'utf8' });
    check('plain ship still exits 0 on SHIP WITH FIXES', plain.status === 0, plain.stdout);
    check('that repo really does have an unresolved HIGH finding',
      /SHIP WITH FIXES/.test(plain.stdout), plain.stdout);

    const strict = spawnSync('node', [bin, 'ship', '--no-fix', '--strict'], { cwd: dir, encoding: 'utf8' });
    check('--strict exits 1 on SHIP WITH FIXES', strict.status === 1, `exit ${strict.status}`);
    check('--strict says why it failed', /--strict: failing/.test(strict.stdout));

    // The other half of the guarantee: without --no-fix the run repairs its
    // own checkout and reports the repaired copy as CLEARED — a green badge
    // for a commit that was pushed with the finding still in it.
    const fixing = spawnSync('node', [bin, 'ship', '--strict'], { cwd: dir, encoding: 'utf8' });
    check('--strict alone can still clear by fixing its own checkout (why the workflow uses --no-fix)',
      fixing.status === 0 && /CLEARED/.test(fixing.stdout), `exit ${fixing.status}`);
    fs.rmSync(dir, { recursive: true, force: true });
  }
  {
    const dir = newRepo('strict-clean');
    fs.writeFileSync(path.join(dir, 'app.js'), 'console.log(1);\n');
    fs.writeFileSync(path.join(dir, '.gitignore'), '.env\n.env.*\n!.env.example\nSHIP-REPORT.md\n');
    execFileSync('git', ['add', '-A'], { cwd: dir });
    execFileSync('git', ['commit', '-qm', 'init'], { cwd: dir });
    const r = spawnSync('node', [bin, 'ship', '--no-fix', '--strict'], { cwd: dir, encoding: 'utf8' });
    check('--strict exits 0 on a genuinely clean repo', r.status === 0, r.stdout);
    check('--strict adds no failure note when it passes', !/--strict: failing/.test(r.stdout));
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // --- the invariant: ShipClear never hands out a permanently-green image ---
  check('the report module contains no static badge image',
    !/shields\.io\/badge\/ShipClear/.test(
      fs.readFileSync(path.join(here, '../cli/lib/report.js'), 'utf8')));
  check('a CLEARED markdown report offers the live badge, not a green picture', (() => {
    const md = renderMarkdown({ findings: [], notes: [], verdict: 'CLEARED', version: '0.0.0' });
    return md.includes('shipclear badge') && !/shields\.io\/badge/.test(md);
  })());
  check('a CLEARED terminal report offers the live badge, not a green picture', (() => {
    const out = renderTerminal({ findings: [], notes: [], verdict: 'CLEARED', version: '0.0.0' });
    return out.includes('shipclear badge') && !/shields\.io\/badge/.test(out);
  })());
  // A quick scan skips history and dependencies, so it has not earned any
  // badge claim at all.
  check('a quick scan never mentions the badge', (() => {
    const out = renderTerminal({ findings: [], notes: [], verdict: 'CLEARED', version: '0.0.0', quick: true });
    return !/badge/i.test(out);
  })());
}

// --- scan scope: a home directory is not a project ---
//
// A real run from `$HOME` produced 34,330 findings, 99.4% of them from
// `.cache`, `.claude` and `.hermes`. These guard both halves of the fix: the
// caches go at any depth, the home-state directories only at the scan root —
// because a project that has committed its own `.ssh/id_rsa` is exactly what
// this tool exists to catch.
console.log('\nscan scope');
{
  check('a package cache is skipped at the scan root', isSkippedPath('.cache/uv/pkg/mod.py'));
  check('a package cache is skipped when nested', isSkippedPath('deps/.cache/pkg/mod.py'));
  check('vendored site-packages is skipped when nested', isSkippedPath('backend/site-packages/x.py'));
  check('another tool\'s state is skipped at the scan root', isSkippedPath('.claude/projects/a.jsonl'));
  check('.ssh at the scan root is skipped', isSkippedPath('.ssh/id_ed25519'));
  check('a project\'s own committed .ssh is NOT skipped', !isSkippedPath('myapp/.ssh/id_rsa'));
  check('a project\'s own committed .docker config is NOT skipped', !isSkippedPath('myapp/.docker/config.json'));
  check('ordinary source is not skipped', !isSkippedPath('src/app/api/route.ts'));
}

// --- infra regressions: flagging the mitigation is worse than silence ---
console.log('\ninfra false positives');
{
  const infraDir = (files) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipclear-infra-'));
    for (const [rel, body] of Object.entries(files)) {
      const abs = path.join(dir, rel);
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      fs.writeFileSync(abs, body);
    }
    return dir;
  };
  const ids = (dir, id) => runInfraChecks(dir).filter((f) => f.id === id);

  // `respond 404` is Caddy's idiomatic way to hide a path, and the report's
  // own fix text tells the user a 404 is what they want to see.
  const denied = infraDir({
    Caddyfile: 'example.com {\n\thandle /api/metrics {\n\t\trespond 404\n\t}\n}\n',
  });
  check('a proxy route closed with respond 404 is not an open debug page',
    ids(denied, 'debug-route-public').length === 0);

  const denied403 = infraDir({
    Caddyfile: 'example.com {\n\thandle /api/metrics {\n\t\trespond 403\n\t}\n}\n',
  });
  check('respond 403 still counts as closed', ids(denied403, 'debug-route-public').length === 0);

  const openMetrics = infraDir({
    Caddyfile: 'example.com {\n\thandle /api/metrics {\n\t\treverse_proxy app:8000\n\t}\n}\n',
  });
  check('a genuinely open metrics route is still reported',
    ids(openMetrics, 'debug-route-public').length === 1);

  // A named matcher pinned to GET/HEAD on an anchored path regexp is a
  // scoped allowlist, not "minio is on the internet".
  const scoped = infraDir({
    Caddyfile: 'example.com {\n\t@media_object {\n\t\tmethod GET HEAD\n'
      + '\t\tpath_regexp ^/media/[a-z]+/hero/[0-9a-f]+\\.(jpg|png)$\n\t}\n'
      + '\thandle @media_object {\n\t\treverse_proxy minio:9000\n\t}\n'
      + '\thandle /media/* {\n\t\trespond 404\n\t}\n}\n',
  });
  check('a scoped GET-only allowlist to an object store is not an exposed service',
    ids(scoped, 'proxy-exposes-service').length === 0);

  const wideMatcher = infraDir({
    Caddyfile: 'example.com {\n\t@wide {\n\t\tpath /files/*\n\t}\n'
      + '\thandle @wide {\n\t\treverse_proxy minio:9000\n\t}\n}\n',
  });
  const wide = ids(wideMatcher, 'proxy-exposes-service');
  check('a prefix-wildcard matcher is still an exposed service', wide.length === 1);
  check('the finding names the matcher\'s real path, not the @token',
    wide.length === 1 && wide[0].detail.includes('/files/*') && !wide[0].detail.includes('@wide'));

  const getOnlyWide = infraDir({
    Caddyfile: 'example.com {\n\t@g {\n\t\tmethod GET\n\t\tpath /any/*\n\t}\n'
      + '\thandle @g {\n\t\treverse_proxy minio:9000\n\t}\n}\n',
  });
  check('GET-only over a wildcard path is still exposed — both halves are required',
    ids(getOnlyWide, 'proxy-exposes-service').length === 1);

  const db = infraDir({
    Caddyfile: 'example.com {\n\thandle /db/* {\n\t\treverse_proxy postgres:5432\n\t}\n}\n',
  });
  check('a database behind a catch-all prefix is still critical',
    ids(db, 'proxy-exposes-service').some((f) => f.severity === 'critical'));

  // The auth that covers a mount point lives in the mounted file.
  const mounted = infraDir({
    'server.js': "const metricsRouter = require('./routes/metrics');\napp.use('/api/metrics', metricsRouter);\n",
    'routes/metrics.js': "const { requireAuth } = require('./auth');\nconst router = express.Router();\nrouter.use(requireAuth);\nrouter.get('/current', h);\nmodule.exports = router;\n",
  });
  check('a mounted router guarded by router.use(requireAuth) is not an open debug page',
    ids(mounted, 'debug-route-public').length === 0);

  const mountedOpen = infraDir({
    'server.js': "const metricsRouter = require('./routes/metrics');\napp.use('/api/metrics', metricsRouter);\n",
    'routes/metrics.js': "const router = express.Router();\nrouter.get('/current', h);\nmodule.exports = router;\n",
  });
  check('a mounted router with no auth anywhere is still reported',
    ids(mountedOpen, 'debug-route-public').length === 1);
}

// --- .env.example: entropy alone cannot tell a secret from a hostname ---
console.log('\nenv-example key names');
{
  const envRepo = (body) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipclear-env-'));
    fs.writeFileSync(path.join(dir, '.env.example'), body);
    fs.writeFileSync(path.join(dir, '.gitignore'), '.env\n.env.*\n');
    const git = (...a) => execFileSync('git', ['-c', 'user.email=t@shipclear.local',
      '-c', 'user.name=T', '-c', 'commit.gpgsign=false', ...a], { cwd: dir, stdio: 'ignore' });
    git('init', '-q', '-b', 'main'); git('add', '-A', '-f'); git('commit', '-q', '-m', 'f');
    return runGate(dir, { quick: false }).findings.filter((f) => f.id === 'env-example-leak');
  };

  check('a seed admin email is not a leaked secret',
    envRepo('SEED_SUPERADMIN_EMAIL=someone.real@gmail.com\n').length === 0);
  check('a WebAuthn relying-party hostname is not a leaked secret',
    envRepo('RP_ID=app.example-site.com\n').length === 0);
  check('a local database path is not a leaked secret',
    envRepo(`DB_PATH=${HOME}/someone/dashboard/data/metrics.db\n`).length === 0);
  check('a docker image reference is not a leaked secret',
    envRepo('TERMINAL_MODAL_IMAGE=nikolaik/python-nodejs:python3.11-nodejs20\n').length === 0);
  check('a high-entropy value under a secret-shaped name is still reported',
    envRepo('JWT_SECRET=8f3kD9sLqZ2mXp7vTbN4wR6yH1jG5cA0\n').length === 1);
  check('a recognised provider key is reported whatever the variable is called',
    envRepo(`HARMLESS_LOOKING_NAME=${FAKE_ANTHROPIC_KEY}\n`).length === 1);
}

// --- personal-path: the actionable unit is the file, not the occurrence ---
console.log('\npersonal-path volume');
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipclear-paths-'));
  const many = Array.from({ length: 400 }, (_, i) => `const p${i} = "${HOME}/someone/app/x";`).join('\n');
  fs.writeFileSync(path.join(dir, 'bundle.js'), many);
  // The rule matches `/home/<user>`, not the full path, so repeated lines in
  // one file collapse to a single distinct match — hence the count.
  fs.writeFileSync(path.join(dir, 'cfg.py'), `a = "${HOME}/someone/one"\nb = "${HOME}/someone/two"\n`);
  fs.writeFileSync(path.join(dir, 'one.py'), `a = "${HOME}/solo/app"\n`);
  const git = (...a) => execFileSync('git', ['-c', 'user.email=t@shipclear.local',
    '-c', 'user.name=T', '-c', 'commit.gpgsign=false', ...a], { cwd: dir, stdio: 'ignore' });
  git('init', '-q', '-b', 'main'); git('add', '-A', '-f'); git('commit', '-q', '-m', 'f');
  const found = runGate(dir, { quick: false }).findings.filter((f) => f.id === 'personal-path');
  check('one personal-path finding per file, not per occurrence', found.length === 3);
  check('the occurrence count is still reported',
    found.some((f) => f.file === 'bundle.js' && /400 occurrences/.test(f.detail)));
  check('a file with a single hit carries no occurrence count',
    found.some((f) => f.file === 'one.py' && !/occurrences/.test(f.detail)));
}

// A bare git repo with nothing in it — the registry tests care about which
// checks run, not about what they find.
function emptyRepo(tag) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `shipclear-${tag}-`));
  execFileSync('git', ['-c', 'user.email=t@shipclear.local', '-c', 'user.name=T',
    '-c', 'commit.gpgsign=false', 'init', '-q', '-b', 'main'], { cwd: dir, stdio: 'ignore' });
  return dir;
}

// --- the check registry: the number of checks is counted, never claimed ---
//
// The README once said 22 and the wiki said 23, because both were counted by
// hand. These guards make the registry the only place the answer lives, and
// make it impossible to add a finding without attributing it to a check.
console.log('\ncheck registry');
{
  const ids = REGISTRY.map((c) => c.id);
  check('every check has a unique id', new Set(ids).size === ids.length);
  check('every check has a label a non-developer can read',
    REGISTRY.every((c) => typeof c.label === 'string' && c.label.length > 3));

  const claimed = new Set(REGISTRY.flatMap((c) => c.emits));
  const explained = Object.keys(EXPLAIN);
  const unclaimed = explained.filter((id) => !claimed.has(id));
  check('every finding id belongs to a check in the registry', unclaimed.length === 0, unclaimed.join(', '));
  const unexplained = [...claimed].filter((id) => !explained.includes(id));
  check('every id a check can emit has an explanation', unexplained.length === 0, unexplained.join(', '));

  // The count is read, not written down. A hardcoded number here would
  // recreate the drift this registry exists to kill.
  const dir = emptyRepo('reg-count');
  fs.writeFileSync(path.join(dir, 'app.js'), 'const x = 1;\n');
  // A package.json with no lockfile: npm audit has nothing to read, so the
  // dependencies really are unchecked — as opposed to a project with no
  // manifest at all, where there is genuinely nothing to check.
  fs.writeFileSync(path.join(dir, 'package.json'), '{"name":"x","dependencies":{"left-pad":"1.3.0"}}\n');
  const { checks } = runGate(dir);
  check('the gate reports one result per registered check', checks.length === REGISTRY.length);
  check('every result carries a status', checks.every((c) => ['passed', 'findings', 'skipped'].includes(c.status)));
  check('every skipped check says why, in a sentence', checks.filter((c) => c.status === 'skipped')
    .every((c) => typeof c.reason === 'string' && c.reason.length > 20));
  check('a skipped check is never counted as passed',
    !checks.some((c) => c.status === 'skipped' && c.count > 0));

  // The reason this exists: a project with no npm lockfile has had its
  // dependencies checked by nothing, and must not be told otherwise.
  const deps = checks.find((c) => c.id === 'dependency-vulns');
  check('a project with no lockfile reports the dependency check as skipped', deps.status === 'skipped', deps.status);
  check('...and says the dependencies were not checked', /not checked/.test(deps.reason), deps.reason);
  check('...and gives the command that turns the check on', deps.steps.some((x) => x.includes('`npm install`')), (deps.steps || []).join(' | '));
  check('...and says to run the gate again afterwards', deps.steps.some((x) => /shipclear ship/.test(x)));
  fs.rmSync(dir, { recursive: true, force: true });

  // pnpm/yarn/bun projects must never be told to run `npm install` — it would
  // add a second, competing lockfile to their repo.
  for (const [lock, manager] of [['pnpm-lock.yaml', 'pnpm'], ['yarn.lock', 'yarn'], ['bun.lockb', 'bun']]) {
    const alt = emptyRepo(`reg-${manager}`);
    fs.writeFileSync(path.join(alt, 'package.json'), '{"name":"x"}\n');
    fs.writeFileSync(path.join(alt, lock), '\n');
    const d = runGate(alt).checks.find((c) => c.id === 'dependency-vulns');
    check(`a ${manager} project is told its dependencies were not checked`,
      d.status === 'skipped' && d.reason.includes(manager), d.reason);
    check(`...and is warned off \`npm install\`, which would add a second lockfile`,
      /Do not run `npm install`/.test(d.reason), d.reason);
    // The whole point of naming the manager: hand them a command that works
    // now, and the one install that fixes it for every future run.
    check(`...and is given a ${manager} command it can run right now`,
      d.steps.some((x) => x.includes(manager === 'yarn' ? 'yarn' : `${manager} audit`)), (d.steps || []).join(' | '));
    check('...and told how to install osv-scanner',
      d.steps.some((x) => /brew install osv-scanner/.test(x))
      && d.steps.some((x) => /osv-scanner\/releases/.test(x)));
    fs.rmSync(alt, { recursive: true, force: true });
  }

  // An optional scanner that is not installed should say how to get it, the
  // same way the dependency check does.
  {
    const g = runGate(emptyRepo('reg-gitleaks')).checks.find((c) => c.id === 'deep-secret-scan');
    if (g.status === 'skipped') {
      check('a missing gitleaks comes with the steps to install it',
        g.steps.some((x) => /brew install gitleaks/.test(x))
        && g.steps.some((x) => /gitleaks\/releases/.test(x)), (g.steps || []).join(' | '));
      check('...and says ShipClear picks it up automatically afterwards',
        g.steps.some((x) => /npx shipclear ship/.test(x)));
    } else {
      check('gitleaks is installed here, so its steps are not printed', (g.steps || []).length === 0);
    }
  }

  // A runner returns findings, and notes go to the notes array. The gitleaks
  // runner used to push its "gitleaks also ran" note into the findings, where
  // runGate's Object.defineProperty crashed on a string: `shipclear ship`
  // died before writing a report on every machine with gitleaks installed.
  // The same arity bug called the ignore predicate on an array, so the first
  // real leak gitleaks found was swallowed — a false CLEARED TO SHIP.
  {
    const r = emptyRepo('reg-gitleaks-plumbing');
    // A live-format token ShipClear's own patterns do not match, so gitleaks
    // is the only thing standing between this repo and a cleared verdict.
    fs.writeFileSync(path.join(r, 'app.js'), 'const t = "glpat-ABCDEFGHIJKLMNOPQRST";\n');
    const g = runGate(r);
    const bad = g.findings.filter((f) => !f || typeof f !== 'object');
    check('every finding the gate returns is an object, never a bare note string',
      bad.length === 0, JSON.stringify(bad));
    check('every note the gate returns is a string, not a finding',
      g.notes.every((n) => typeof n === 'string'));

    const deep = g.checks.find((c) => c.id === 'deep-secret-scan');
    if (deep.status !== 'skipped') {
      check('a secret only gitleaks can see reaches the findings',
        g.findings.some((f) => /found by gitleaks/.test(f.detail || '')),
        JSON.stringify(g.findings));
      check('...and is counted against the gitleaks check that found it',
        deep.status === 'findings' && deep.count >= 1, JSON.stringify(deep));
      check('...and flips the verdict, rather than clearing the repo',
        verdictOf(g.findings) === 'DO_NOT_SHIP', verdictOf(g.findings));
      check('...and the run is noted once, in the notes',
        g.notes.filter((n) => /gitleaks also ran/.test(n)).length === 1, JSON.stringify(g.notes));
    }
    fs.rmSync(r, { recursive: true, force: true });
  }

  // gitleaks walks the working tree, so it sees the live .env — and a secret
  // in .env is correct placement, not a finding. v1.5.1 reported each one as
  // a critical, so a correctly-configured project got DO NOT SHIP from the
  // same report that said, three lines higher, that its .env was not
  // committed and .gitignore covered it. The remediation told the user to
  // move the value into .env (already done) and rotate a live credential for
  // nothing. The mirror of the rule in optional-tools-are-untested-paths.md:
  // that one pins that an optional tool's findings *reach* the report, this
  // one pins which of them must not.
  {
    // Entropy gitleaks' generic-api-key rule fires on, assembled at runtime.
    const ENV_SECRET = 'A9f3Kd7Lq2Wz8Xc1Vb5Nm' + '4Jh6Gy0Tr3Us7Ip9Oe';

    const r = emptyRepo('reg-gitleaks-env');
    fs.writeFileSync(path.join(r, '.gitignore'), '.env\n');
    fs.writeFileSync(path.join(r, '.env'), `API_KEY=${ENV_SECRET}\n`);
    const g = runGate(r);
    const deep = g.checks.find((c) => c.id === 'deep-secret-scan');
    if (deep.status !== 'skipped') {
      check('a secret in a git-ignored .env is not a finding',
        !g.findings.some((f) => f.file === '.env' && f.severity === 'critical'),
        JSON.stringify(g.findings.filter((f) => f.file === '.env')));
      check('...so the deeper scan does not flip a correctly-configured repo',
        verdictOf(g.findings) === 'CLEARED', verdictOf(g.findings));
      check('...and the gitleaks check itself reports passed, not findings',
        deep.status === 'passed', JSON.stringify(deep));
    }
    fs.rmSync(r, { recursive: true, force: true });

    // The three paths that make the exclusion safe. Each is the reason a
    // secret in .env can be skipped without losing coverage, so each is
    // pinned here rather than left to the checks that own them.
    const t = emptyRepo('reg-gitleaks-env-tracked');
    fs.writeFileSync(path.join(t, '.env'), `API_KEY=${ENV_SECRET}\n`);
    execFileSync('git', ['add', '-A', '-f'], { cwd: t, stdio: 'ignore' });
    const gt = runGate(t);
    check('a *tracked* .env is still a critical, from committed-env-files',
      gt.findings.some((f) => f.id === 'env-tracked' && f.file === '.env' && f.severity === 'critical'),
      JSON.stringify(gt.findings.map((f) => f.id)));
    check('...and that is the check it is attributed to, not the deeper scan',
      gt.checks.find((c) => c.id === 'committed-env-files').status === 'findings');
    fs.rmSync(t, { recursive: true, force: true });

    // isEnvFile excludes templates, so the exclusion must not swallow a real
    // value left behind in .env.example — the file everyone commits.
    const x = emptyRepo('reg-gitleaks-env-example');
    fs.writeFileSync(path.join(x, '.gitignore'), '.env\n');
    fs.writeFileSync(path.join(x, '.env.example'), `API_KEY=${ENV_SECRET}\n`);
    const gx = runGate(x);
    check('a real value in .env.example is still caught',
      gx.findings.some((f) => f.file === '.env.example'),
      JSON.stringify(gx.findings.map((f) => `${f.id}@${f.file}`)));
    fs.rmSync(x, { recursive: true, force: true });
  }

  // Every branch of the dependency skip used to resolve against the root
  // alone. A server/ + web/ project — one of the most common shapes for the
  // apps this tool is for — has no root manifest, so it fell past all of them
  // to "no dependency manifest found in this project, so there is nothing to
  // check." That was false, and it was the most reassuring of all the skip
  // messages: every other one hands the user a command to run, and this one
  // told them there was nothing to do. check-registry.md's rule is that a
  // skipped check must never read as passed; this went further and asserted
  // there was nothing to look at.
  {
    const sub = emptyRepo('reg-dep-subdirs');
    for (const d of ['server', 'web']) {
      fs.mkdirSync(path.join(sub, d));
      fs.writeFileSync(path.join(sub, d, 'package.json'), '{"name":"' + d + '","dependencies":{"x":"^1"}}\n');
    }
    const d1 = runGate(sub).checks.find((c) => c.id === 'dependency-vulns');
    check('a project whose manifests are all in subdirectories is never told there is nothing to check',
      !/nothing to check/.test(d1.reason || ''), JSON.stringify(d1));
    if (d1.status === 'skipped') {
      check('...the skip names the manifests it found instead',
        /server\/package\.json/.test(d1.reason) && /web\/package\.json/.test(d1.reason), d1.reason);
      check('...and the command it gives says which folders to run it in',
        d1.steps.some((x) => /npm install/.test(x) && /server/.test(x) && /web/.test(x)),
        (d1.steps || []).join(' | '));
    }

    // With lockfiles present the check must actually run, not stay skipped.
    for (const d of ['server', 'web']) {
      fs.writeFileSync(path.join(sub, d, 'package-lock.json'),
        '{"lockfileVersion":3,"name":"' + d + '","packages":{}}\n');
    }
    const d2 = runGate(sub).checks.find((c) => c.id === 'dependency-vulns');
    check('lockfiles in subdirectories make the check run rather than skip',
      d2.status !== 'skipped', JSON.stringify(d2));
    fs.rmSync(sub, { recursive: true, force: true });

    // Mixed: auditing one lockfile must not stand in for the whole project.
    const mixed = emptyRepo('reg-dep-mixed');
    fs.mkdirSync(path.join(mixed, 'server'));
    fs.mkdirSync(path.join(mixed, 'web'));
    fs.writeFileSync(path.join(mixed, 'server', 'package.json'), '{"name":"server","dependencies":{}}\n');
    fs.writeFileSync(path.join(mixed, 'server', 'package-lock.json'), '{"lockfileVersion":3,"name":"server","packages":{}}\n');
    fs.writeFileSync(path.join(mixed, 'web', 'package.json'), '{"name":"web","dependencies":{"x":"^1"}}\n');
    const gm = runGate(mixed);
    const dm = gm.checks.find((c) => c.id === 'dependency-vulns');
    if (dm.status !== 'skipped') {
      check('a manifest with no lockfile beside it is named, not quietly left out',
        gm.notes.some((n) => /web\/package\.json/.test(n) && /not checked/.test(n)),
        JSON.stringify(gm.notes));
    }
    fs.rmSync(mixed, { recursive: true, force: true });

    // The fallthrough is still reachable, and still correct when it is true.
    const bare = emptyRepo('reg-dep-bare');
    const db = runGate(bare).checks.find((c) => c.id === 'dependency-vulns');
    if (db.status === 'skipped') {
      check('a project with genuinely no manifest anywhere still says so',
        /nothing to check/.test(db.reason), db.reason);
    }
    fs.rmSync(bare, { recursive: true, force: true });

    // node_modules holds thousands of package.json files; none of them is the
    // project's own, and auditing each would turn one check into hundreds of
    // subprocesses.
    const nm = emptyRepo('reg-dep-nodemodules');
    fs.mkdirSync(path.join(nm, 'node_modules', 'left-pad'), { recursive: true });
    fs.writeFileSync(path.join(nm, 'node_modules', 'left-pad', 'package.json'), '{"name":"left-pad"}\n');
    fs.writeFileSync(path.join(nm, 'node_modules', 'left-pad', 'package-lock.json'), '{"lockfileVersion":3}\n');
    const dn = runGate(nm).checks.find((c) => c.id === 'dependency-vulns');
    check('a manifest inside node_modules is not mistaken for the project\'s own',
      dn.status === 'skipped' && /nothing to check/.test(dn.reason || ''), JSON.stringify(dn));
    fs.rmSync(nm, { recursive: true, force: true });
  }

  // gitleaks was invoked with an absolute source dir, so it reported File as
  // an absolute path. ShipClear handled that fine internally — but a user's
  // own .gitleaks.toml allowlist is anchored against a repo-relative path,
  // the way gitleaks' own docs describe, so the obvious config never matched
  // and nothing said so: the config looked right and the gate stayed red.
  // Same class as optional-tools-are-untested-paths — the optional tool's
  // *configuration* surface is a path nothing exercised.
  {
    const SECRET = 'A9f3Kd7Lq2Wz8Xc1Vb5Nm' + '4Jh6Gy0Tr3Us7Ip9Oe';
    const r = emptyRepo('reg-gitleaks-config');
    fs.writeFileSync(path.join(r, 'notes.txt'), `API_KEY=${SECRET}\n`);
    const g0 = runGate(r);
    const deep0 = g0.checks.find((c) => c.id === 'deep-secret-scan');
    if (deep0.status !== 'skipped') {
      check('gitleaks reports a repo-relative path, so findings are attributed to it',
        g0.findings.some((f) => f.file === 'notes.txt'),
        JSON.stringify(g0.findings.map((f) => f.file)));

      // The allowlist a user would actually write, straight from the docs.
      // Triple-quoted TOML literal, assembled so this file holds no stray
      // delimiter run.
      const Q = "'".repeat(3);
      fs.writeFileSync(path.join(r, '.gitleaks.toml'),
        `[extend]\nuseDefault = true\n\n[[allowlists]]\npaths = [${Q}^notes\\.txt$${Q}]\n`);
      const g1 = runGate(r);
      check("a user's own .gitleaks.toml path allowlist actually applies",
        !g1.findings.some((f) => f.file === 'notes.txt' && /gitleaks/.test(f.detail || '')),
        JSON.stringify(g1.findings.map((f) => `${f.file}: ${f.detail}`)));
    }
    fs.rmSync(r, { recursive: true, force: true });
  }

  // A quick scan runs a deliberate subset; saying so is the whole point.
  const q = emptyRepo('reg-quick');
  const quick = runGate(q, { quick: true }).checks;
  check('a quick scan still reports every check, skipped ones included', quick.length === REGISTRY.length);
  check('a quick scan skips the full-gate checks with a reason naming `shipclear ship`',
    quick.filter((c) => c.status === 'skipped').some((c) => /shipclear ship/.test(c.reason)));
  check('a quick scan runs fewer checks than the full gate',
    quick.filter((c) => c.status !== 'skipped').length < REGISTRY.length);
  fs.rmSync(q, { recursive: true, force: true });

  // onCheck is what lets the CLI print progress as it happens.
  const live = emptyRepo('reg-live');
  const seen = [];
  runGate(live, { onCheck: (r) => seen.push(r.id) });
  check('onCheck fires once per check, in registry order', seen.join(',') === REGISTRY.map((c) => c.id).join(','));
  fs.rmSync(live, { recursive: true, force: true });
}

// --- the ship report's own output ---
console.log('\nship report output');
{
  const CHECKS = [
    { id: 'a', label: 'Check A', status: 'passed', count: 0 },
    { id: 'b', label: 'Check B', status: 'findings', count: 2 },
    { id: 'c', label: 'Check C', status: 'skipped', count: 0, reason: 'no package-lock.json, so your dependencies were not checked' },
  ];
  const render = (verdict, extra = {}) => renderTerminal({
    findings: [], notes: [], verdict, version: '9.9.9', checks: CHECKS, ...extra,
  });

  // The banner version is read at runtime, never written down.
  check('the banner prints the version it was given', banner('4.5.6').includes('v4.5.6'));
  check('the banner says where this runs', /runs on your machine/.test(banner('1.0.0')));
  // The wordmark is for a person at a terminal. A pipe, a CI log or a narrow
  // window gets the one-line form instead of block capitals folded in half.
  const wide = banner('4.5.6', { tty: true, columns: 100 });
  check('a wide terminal gets the wordmark in a box', wide.includes('████') && wide.includes('+---'));
  check('...carrying the running version, not a hardcoded one', wide.includes('v4.5.6'));
  check('a pipe gets the plain one-line banner', !banner('4.5.6', { tty: false, columns: 100 }).includes('████'));
  check('a narrow terminal gets the plain one-line banner too',
    !banner('4.5.6', { tty: true, columns: 40 }).includes('████'));
  check('the check stream is introduced as checks', /Running 25 checks/.test(checksHeading(25)));

  check('a passed check is marked with a tick', checkLine(CHECKS[0]).includes('[✓]'));
  check('a check that found something is marked, and says how many',
    checkLine(CHECKS[1]).includes('[✗]') && /2 to look at/.test(checkLine(CHECKS[1])));
  check('a skipped check is marked apart from both', checkLine(CHECKS[2]).includes('[–]'));
  check('the tally counts what ran, not what exists', tallyLine(CHECKS) === '  2 of 3 checks ran · 1 skipped');

  // The honesty requirements, verdict by verdict.
  const cleared = render('CLEARED');
  check('a clear verdict says there is work still to do', cleared.includes('CLEARED TO SHIP — with work still to do'));
  check('...and names what the automated checks cannot see', /whether every route checks who you are/.test(cleared));
  check('...and counts the outstanding semantic questions from the list itself',
    cleared.includes(`${SEMANTIC_CHECKS.length} security questions remain`), cleared);
  // "15 checks are still outstanding" sat ten lines under "25 of 25 checks
  // ran", so the honest reading was that 15 had been skipped. A user asked
  // which ones. The word must not be reused for the semantic list.
  check('...and does not call them checks, which would collide with the gate\'s own tally',
    !/\d+ checks are still outstanding/.test(cleared) && !/checks are still outstanding/.test(cleared),
    cleared);
  // The old text said "listed at the end of SHIP-REPORT.md" while the
  // next-steps block and the disclaimer came after them. A position is a
  // claim about a file nothing was checking; a heading is greppable.
  check('...and points at the checklist by its heading, not by a position',
    cleared.includes('"Semantic checks" list in SHIP-REPORT.md')
    && !/at the end of SHIP-REPORT\.md/.test(cleared), cleared);
  check('...and still offers the badge', cleared.includes('shipclear badge'));

  for (const verdict of ['CLEARED', 'SHIP_WITH_FIXES', 'DO_NOT_SHIP']) {
    const out = render(verdict);
    check(`${verdict}: the tally is printed with the verdict`, out.includes('2 of 3 checks ran'));
    check(`${verdict}: what was not checked is repeated next to the verdict`,
      out.includes('Not checked here:') && out.includes('dependencies were not checked'));
    check(`${verdict}: the disclaimer prints`, out.includes(DISCLAIMER[0]));
    check(`${verdict}: the disclaimer is labelled as one`, /Disclaimer: /.test(out));
    check(`${verdict}: the next steps heading is boxed`,
      /\+-{5,}\+\n\s+\|\s+WHAT TO DO NEXT\s+\|\n\s+\+-{5,}\+/.test(out));
    check(`${verdict}: the disclaimer calls ShipClear a supplement, not a substitute`,
      /supplement to a\s+security review, not a substitute/.test(out.replace(/\n\s*/g, ' ')));
  }

  // Next steps, and the guardrail that has to survive a copy-paste.
  // Rendered with a credential finding, because the rotation step is
  // conditional on one being present — see the dependency-only case below.
  const bad = render('DO_NOT_SHIP', {
    findings: [{ id: 'secret-in-code', severity: 'critical', file: 'server.js', line: 7 }],
  });
  check('a blocking verdict puts key rotation first', /1\. Rotate the keys/.test(bad));
  // A critical dependency vulnerability blocks the verdict with no key
  // anywhere in the report. "Rotate the keys listed above" then points at a
  // list that does not exist — the same defect 1.6.1 shipped to fix in the
  // cleared verdict, in the other branch.
  {
    const depOnly = render('DO_NOT_SHIP', {
      findings: [{
        id: 'dependency-vulns',
        severity: 'critical',
        file: 'package-lock.json',
        vuln: {
          package: 'minimist', installed: '0.0.8', npmSeverity: 'critical', dev: false,
          advisories: [{ id: 'GHSA-xvch-5gv4-984h', url: 'https://github.com/advisories/GHSA-xvch-5gv4-984h', severity: 'critical' }],
          through: [], fixClass: 'breaking', fixVersion: '1.2.8', fixPackage: 'minimist',
          lockfile: 'package-lock.json',
        },
      }],
    });
    check('a dependency-only block never tells you to rotate keys that are not there',
      !/Rotate the keys/.test(depOnly), depOnly);
    check('...and still opens with something to do', /1\. Fix the findings/.test(depOnly), depOnly);
    // The staged fix is the actionable part of a dependency block, so the
    // pending upgrade has to reach the next steps by name — but through the
    // one prompt already printed above it, not a second quoted block.
    check('...and names the package waiting on a decision',
      /minimist/.test(depOnly) && /ask you about these first/.test(depOnly), depOnly);
    check('...and offers exactly one prompt to paste, not two',
      (depOnly.match(/"Read SHIP-REPORT\.md/g) || []).length === 1
      && !/"Upgrade minimist/.test(depOnly), depOnly);
    check('...with that one prompt covering the dependency upgrades',
      /apply the safe upgrades with/.test(depOnly)
      && /ask me before any that need --force/.test(depOnly), depOnly);
  }
  // A reader who has installed nothing can only run it through npx, so every
  // instruction to re-run has to say so.
  check('every instruction to re-run the gate uses npx', (() => {
    const all = [render('CLEARED'), render('SHIP_WITH_FIXES'), bad, render('CLEARED', { quick: true })].join('\n');
    const bare = all.split('\n').filter((l) => /(?<!npx )shipclear (ship|badge)/.test(l));
    return bare.length === 0;
  })(), 'a line tells the reader to run shipclear without npx');
  check('...and hands over a prompt for the user\'s AI', bad.includes('Read SHIP-REPORT.md in this project'));
  check('...told plainly where to paste it', /paste the following into\n\s+the project AI chat/.test(bad));
  // Blank lines either side so the prompt is findable and selectable at a
  // glance rather than reading as part of the sentence above it.
  check('...with a blank line either side of the prompt', (() => {
    const lines = bad.split('\n');
    const first = lines.findIndex((l) => l.includes('"Read SHIP-REPORT.md'));
    const last = lines.findIndex((l) => l.includes('run it myself."'));
    return first > 0 && lines[first - 1].trim() === '' && lines[last + 1].trim() === '';
  })());
  // A box around the whole block would put a `|` down the side of that
  // prompt; it exists to be selected and copied.
  check('...and no box character on the prompt lines', (() => {
    const lines = bad.split('\n');
    const first = lines.findIndex((l) => l.includes('"Read SHIP-REPORT.md'));
    const last = lines.findIndex((l) => l.includes('run it myself."'));
    return lines.slice(first, last + 1).every((l) => !l.includes('|'));
  })());
  check('...with the guardrail inside the quoted prompt, where a copy will take it', (() => {
    const quoted = bad.slice(bad.indexOf('"Read SHIP-REPORT.md'), bad.indexOf('run it myself."'));
    // Each flag asserted on its own, not as one joined string: pinning the
    // punctuation between them makes every future addition look like a
    // regression.
    //
    // --fix-history and --probe stay forbidden outright. --force is different:
    // the agent may run it, but only after asking — so the guardrail the copy
    // has to carry is the asking, not a prohibition.
    const flat = quoted.replace(/\n\s*/g, ' ');
    return /Don't rewrite git history/.test(flat)
      && /--fix-history/.test(flat) && /--probe/.test(flat)
      && /ask me before any that need --force/.test(flat)
      && /If I say yes and something breaks, fix it/.test(flat);
  })());
  // `cat` is not a command in cmd.exe; PowerShell aliases both, so `type` is
  // the one that works in either Windows shell.
  check('the report says how to read it, with a command this platform has', (() => {
    const out = render('CLEARED');
    const want = process.platform === 'win32' ? 'type SHIP-REPORT.md' : 'cat SHIP-REPORT.md';
    return out.includes(`View the full report by running \`${want}\``);
  })());
  check('a quick scan tells you to run the full gate', /shipclear ship/.test(render('CLEARED', { quick: true })));
  check('a quick scan never claims work is finished', !/with work still to do/.test(render('CLEARED', { quick: true })));

  // Install steps belong under a check that did not run, and nowhere else.
  const withSteps = [{ id: 'd', label: 'Known-vulnerable dependencies', status: 'skipped', count: 0,
    reason: 'no package-lock.json, so your dependencies were not checked for known vulnerabilities.',
    steps: ['Create the file npm reads, which also installs your packages: `npm install`', 'Then run `shipclear ship` again.'] }];
  const stepped = renderTerminal({ findings: [], notes: [], verdict: 'CLEARED', version: '1.0.0', checks: withSteps });
  check('a skipped check prints the steps that would turn it on', stepped.includes('To check them:'));
  check('...including the literal command', stepped.includes('`npm install`'));
  check('...unbroken by the line wrapper, so it can be copied',
    stepped.split('\n').some((l) => l.includes('`npm install`')), 'command was split across lines');
  check('a check that ran prints no install steps', !renderTerminal({
    findings: [], notes: [], verdict: 'CLEARED', version: '1.0.0',
    checks: [{ id: 'd', label: 'Known-vulnerable dependencies', status: 'passed', count: 0 }],
  }).includes('To check them:'));
  check('the markdown report carries the steps too', renderMarkdown({
    findings: [], notes: [], verdict: 'CLEARED', version: '1.0.0', checks: withSteps,
  }).includes('To check them:'));

  // Colour: markers and the verdict line only. Everything else stays plain so
  // a pipe, a CI job and an AI reading stdout all see the same bytes.
  const wasTTY = process.stdout.isTTY;
  process.stdout.isTTY = true;
  try {
    const tinted = render('DO_NOT_SHIP');
    const lines = tinted.split('\n');
    const ansiLines = lines.filter((l) => /\x1b\[/.test(l));
    check('the verdict line is tinted', ansiLines.filter((l) => l.includes('DO NOT SHIP')).length === 1,
      ansiLines.join(' | '));
    // The skipped block is yellow throughout, matching the [–] markers it
    // explains — it is what the verdict has to be weighed against.
    check('the not-checked-here block is yellow throughout', (() => {
      const start = lines.findIndex((l) => l.includes('Not checked here'));
      if (start === -1) return false;
      const rest = lines.slice(start);
      // The block ends where the boxed next-steps heading begins.
      const end = rest.findIndex((l, i) => i > 0 && /\+-{5,}\+/.test(l));
      const block = rest.slice(0, end === -1 ? rest.length : end).filter((l) => l.trim());
      return block.length >= 2 && block.every((l) => l.includes('\x1b[33m'));
    })());
    // Still the guard it always was: nothing else may be coloured.
    check('nothing outside the verdict and that block is tinted',
      ansiLines.every((l) => l.includes('\x1b[33m') || l.includes('DO NOT SHIP')),
      ansiLines.filter((l) => !l.includes('\x1b[33m') && !l.includes('DO NOT SHIP')).join(' | '));
    check('the findings and the disclaimer stay plain',
      !/\x1b\[/.test(lines.filter((l) => /Disclaimer:|why it matters:/.test(l)).join('\n')));
    check('check markers are coloured', /\x1b\[32m/.test(checkLine(CHECKS[0])) && /\x1b\[33m/.test(checkLine(CHECKS[2])));
    check('a check that found something is red', /\x1b\[31m/.test(checkLine(CHECKS[1])));
  } finally {
    process.stdout.isTTY = wasTTY;
  }
  check('with no terminal attached nothing is coloured', !/\x1b\[/.test(render('DO_NOT_SHIP')));

  // The markdown report has to agree with the terminal, because it is the
  // artifact people forward to someone else.
  const md = renderMarkdown({ findings: [], notes: [], verdict: 'CLEARED', version: '9.9.9', checks: CHECKS });
  check('the report carries the same verdict wording', md.includes('CLEARED TO SHIP — with work still to do'));
  check('the report lists every check with its result', md.includes('**2 of 3 checks ran**') && md.includes('| – | Check C | not run |'));
  check('the report repeats why a check did not run', md.includes('### Not checked here'));
  check('the report carries the next steps', md.includes('## What to do next'));
  check('...without the terminal rules leaking into the markdown', !md.includes('────'));
  check('the report carries the full disclaimer', /not a substitute for review by a qualified security professional/.test(md));
  check('the semantic checklist comes from the shared list',
    SEMANTIC_CHECKS.every((item) => md.includes(`- [ ] ${item}`)));
  // The number the user is told remains must equal the number of things the
  // report actually lists. Counting the report-merge instruction made the
  // headline say 15 over a list of 14 security questions and one
  // bookkeeping step.
  check('the report lists exactly as many checkboxes as the headline counts',
    (md.match(/^- \[ \] /gm) || []).length === SEMANTIC_CHECKS.length,
    `${(md.match(/^- \[ \] /gm) || []).length} boxes vs ${SEMANTIC_CHECKS.length} counted`);
  check('...and the report-merge step is present but not one of them',
    md.includes(SEMANTIC_REPORT_STEP) && !md.includes(`- [ ] ${SEMANTIC_REPORT_STEP}`));
  // The regression test for the bug class, not just the bug: the next-steps
  // text names a heading, so that heading has to exist, and the checklist has
  // to be the last section before the disclaimer so "at the end" is also true
  // for anyone who scrolls rather than greps.
  check('the heading the next steps name actually exists in the report',
    md.includes('## Semantic checks — for your AI assistant'));
  check('the checklist is the last section before the disclaimer',
    md.lastIndexOf('## Semantic checks') > md.lastIndexOf('## What to do next')
    && md.lastIndexOf('## Semantic checks') < md.lastIndexOf('---'),
    (md.match(/^## .*$/gm) || []).join(' | '));
}

// --- the docs may not claim a number the code does not report ---
//
// The README said 22 and the wiki said 23, both hand-counted, neither
// matching anything enumerable. These read the real values.
console.log('\ndocumented counts');
{
  const readme = fs.readFileSync(path.join(here, '../README.md'), 'utf8');
  check(`the README's check count matches the registry (${REGISTRY.length})`,
    readme.includes(`${REGISTRY.length} deterministic checks`),
    (readme.match(/\d+ deterministic checks/) || ['not found'])[0]);
  const version = JSON.parse(fs.readFileSync(path.join(here, '../package.json'), 'utf8')).version;
  check(`the README's sample output shows the current version (${version})`,
    readme.includes(`v${version} — ship report`),
    (readme.match(/v[\d.]+ — ship report/) || ['not found'])[0]);
  check(`the README's semantic count matches the checklist (${SEMANTIC_CHECKS.length})`,
    readme.includes(`${SEMANTIC_CHECKS.length}-point semantic checklist`),
    (readme.match(/[\w-]+-point semantic checklist/) || ['not found'])[0]);
}


// The dependency story: npm audit read into named packages with a named
// remedy, and the staged fix built on that classification.
//
// The parser is tested against captured `npm audit --json` payloads rather
// than live output. A test that needs the network and a current advisory
// database tells you nothing on the day either one moves, and this project
// has already shipped a scanner whose runner no CI job ever executed
// (wiki/gotchas/optional-tools-are-untested-paths.md).
console.log('\ndependency audit parsing');
{
  // Shape taken verbatim from `npm audit --json` on npm 10, trimmed to the
  // fields the parser reads.
  const payload = {
    auditReportVersion: 2,
    vulnerabilities: {
      minimist: {
        name: 'minimist', severity: 'critical', isDirect: true,
        via: [
          { source: 1096466, name: 'minimist', title: 'Prototype Pollution in minimist', url: 'https://github.com/advisories/GHSA-vh95-rmgr-6w4m', severity: 'moderate', range: '<0.2.1' },
          { source: 1097677, name: 'minimist', title: 'Prototype Pollution in minimist', url: 'https://github.com/advisories/GHSA-xvch-5gv4-984h', severity: 'critical', range: '<0.2.4' },
        ],
        effects: [], range: '<=0.2.3', nodes: ['node_modules/minimist'],
        fixAvailable: { name: 'minimist', version: '1.2.8', isSemVerMajor: true },
      },
      'tar-fs': {
        name: 'tar-fs', severity: 'high', isDirect: true,
        via: [{ source: 1105196, name: 'tar-fs', title: 'tar-fs path traversal', url: 'https://github.com/advisories/GHSA-pq67-2wwv-3xjx', severity: 'high', range: '<2.1.3' }],
        effects: [], range: '2.0.0 - 2.1.3', nodes: ['node_modules/tar-fs'],
        fixAvailable: { name: 'tar-fs', version: '2.1.6', isSemVerMajor: false },
      },
      esbuild: {
        name: 'esbuild', severity: 'moderate', isDirect: false,
        via: [{ source: 1102341, name: 'esbuild', title: 'esbuild dev server request', url: 'https://github.com/advisories/GHSA-67mh-4wv8-2f99', severity: 'moderate', range: '<=0.24.2' }],
        effects: ['vite'], range: '<=0.24.2', nodes: ['node_modules/esbuild'],
        fixAvailable: { name: 'esbuild', version: '0.25.0', isSemVerMajor: false },
      },
      cookie: {
        name: 'cookie', severity: 'low', isDirect: true,
        via: [{ source: 1103907, name: 'cookie', title: 'cookie accepts out-of-bounds characters', url: 'https://github.com/advisories/GHSA-pxg6-pf52-xh8x', severity: 'low', range: '<0.7.0' }],
        effects: [], range: '<0.7.0', nodes: ['node_modules/cookie'],
        fixAvailable: { name: 'cookie', version: '2.0.2', isSemVerMajor: true },
      },
      vite: {
        name: 'vite', severity: 'moderate', isDirect: true,
        via: ['esbuild'],
        effects: [], range: '0.11.0 - 6.1.6', nodes: ['node_modules/vite'],
        fixAvailable: false,
      },
    },
  };
  // What package-lock.json says is installed at each of those node paths.
  const index = new Map([
    ['node_modules/minimist', { version: '0.0.8', dev: false }],
    ['node_modules/tar-fs', { version: '2.1.1', dev: false }],
    ['node_modules/esbuild', { version: '0.21.5', dev: true }],
    ['node_modules/vite', { version: '5.4.0', dev: false }],
    ['node_modules/cookie', { version: '0.5.0', dev: false }],
  ]);

  const byName = (vs) => Object.fromEntries(vs.map((v) => [v.package, v]));

  // No dry-run data: the classifier falls back to npm's isSemVerMajor.
  const plain = byName(parseAudit(payload, { index }));

  check('every vulnerable package becomes its own finding, not a count',
    Object.keys(plain).length === 5, Object.keys(plain).join(', '));
  // The old check dropped moderate and low on the floor and reported a count
  // of high/critical. All four of npm's real severities must survive into a
  // named finding with a named remedy — reporting only the loud ones is how a
  // project ships believing its dependencies were looked at.
  for (const [pkgName, npmSev] of [['minimist', 'critical'], ['tar-fs', 'high'], ['vite', 'moderate'], ['cookie', 'low']]) {
    check(`an npm ${npmSev} is reported, named, with its advisory`,
      plain[pkgName] && plain[pkgName].npmSeverity === npmSev
      && plain[pkgName].installed
      && (plain[pkgName].advisories.length > 0 || plain[pkgName].through.length > 0),
      JSON.stringify(plain[pkgName] && { s: plain[pkgName].npmSeverity, i: plain[pkgName].installed }));
  }
  // And the fix classification is severity-blind: `npm audit fix` upgrades
  // whatever it can, so a low with a published fix is as fixable as a
  // critical, and must be offered rather than quietly left behind.
  check('fix availability is independent of severity',
    plain.cookie.fixClass === 'breaking' && plain.cookie.fixVersion === '2.0.2',
    `${plain.cookie.fixClass} ${plain.cookie.fixVersion}`);
  check('the installed version comes from the lockfile, not the vulnerable range',
    plain.minimist.installed === '0.0.8', plain.minimist.installed);
  check('the advisory kept is the worst one, matching the package severity',
    plain.minimist.advisories.some((a) => a.id === 'GHSA-xvch-5gv4-984h'),
    plain.minimist.advisories.map((a) => a.id).join(', '));
  check('the advisory carries a URL a reader can open',
    /^https:\/\/github\.com\/advisories\/GHSA-/.test(plain['tar-fs'].advisories[0].url),
    plain['tar-fs'].advisories[0].url);
  // A transitive vulnerability has no advisory of its own. Naming the package
  // it arrives through is the difference between a line you can act on and a
  // dead end.
  check('a package vulnerable only through a dependency names that dependency',
    plain.vite.advisories.length === 0 && plain.vite.through.includes('esbuild'),
    JSON.stringify(plain.vite.through));
  check('a dev-only dependency is marked as one', plain.esbuild.dev === true);
  check('...and a production dependency is not', plain.minimist.dev === false);

  // The severity mapping, which decides the verdict. npm's words are not
  // ShipClear's: see the table in cli/lib/audit.js.
  check('a critical in a production dependency is critical, so the verdict blocks',
    plain.minimist.severity === 'critical', plain.minimist.severity);
  check('a high in a production dependency is high', plain['tar-fs'].severity === 'high');
  // Nearly every real tree has a moderate. Mapping them to medium would make
  // SHIP WITH FIXES the resting state of every project, and a verdict that is
  // always yellow carries no information.
  check('a moderate is reported but does not move the verdict',
    plain.vite.severity === 'low' && verdictOf([{ id: 'dependency-vulns', severity: plain.vite.severity }]) === 'CLEARED',
    plain.vite.severity);
  check('a moderate in a dev-only dependency is softer still',
    plain.esbuild.severity === 'info', plain.esbuild.severity);

  check('a package with no published fix is classed as such',
    plain.vite.fixClass === 'none', plain.vite.fixClass);
  check('a major version bump is classed as breaking',
    plain.minimist.fixClass === 'breaking', plain.minimist.fixClass);

  // The bug this classification exists to prevent. npm reports
  // isSemVerMajor:false for the tar-fs fix, so trusting that flag reported it
  // as "fixable now, safely" — and then `npm audit fix` refused it, because
  // the project pins "2.1.1" and 2.1.6 is outside the stated range. The gate
  // claimed to have handled something it had not.
  {
    // What `npm audit fix --dry-run` says it would install: tar-fs is absent,
    // because the pin excludes it.
    const dryRun = new Map([['esbuild', new Set(['0.25.0'])]]);
    const withDryRun = byName(parseAudit(payload, { index, fixable: dryRun }));
    check('a fix npm will actually apply is classed in-range',
      withDryRun.esbuild.fixClass === 'in-range', withDryRun.esbuild.fixClass);
    check('a non-major fix npm refuses is classed pinned, never "safe"',
      withDryRun['tar-fs'].fixClass === 'pinned', withDryRun['tar-fs'].fixClass);
    check('...and is never reported as applied by the safe stage',
      withDryRun['tar-fs'].fixClass !== 'in-range');
    check('a major bump stays breaking even when the dry-run skips it',
      withDryRun.minimist.fixClass === 'breaking', withDryRun.minimist.fixClass);
  }

  // What the user is told after an upgrade must describe what landed, not
  // which flag was typed. --force applies pin-blocked fixes too, and those
  // are small steps inside the same main version. Both branches tested here
  // because the major one needs a network fixture to reach otherwise.
  {
    const pinOnly = upgradeSummary(['ws 8.17.0 → 8.23.2 (high)'], false);
    check('a pin-blocked upgrade is not described as a new main version',
      !/new main version/.test(pinOnly) && /Start the app once to see it still runs/.test(pinOnly), pinOnly);
    const major = upgradeSummary(['minimist 0.0.8 → 1.2.8 (critical)'], true);
    check('a real major bump says so, and says what to go and try',
      /new main version/.test(major) && /use the parts that depend on these packages/.test(major), major);
    check('...and both name the package and both versions',
      /ws 8\.17\.0 → 8\.23\.2/.test(pinOnly) && /minimist 0\.0\.8 → 1\.2\.8/.test(major));
    check('...with the count agreeing with the list',
      /Upgraded 2 vulnerable packages: a, b\./.test(upgradeSummary(['a', 'b'], false)),
      upgradeSummary(['a', 'b'], false));
  }

  // npm 10 ignores `--json` for `audit fix` and prints its plan as plain
  // lines. Node 20 ships npm 10, so this was the majority of supported
  // installs — and reading only the JSON shape meant every one of those users
  // fell back to the isSemVerMajor guess, which is the false "fixable now,
  // safely" promise this classification exists to prevent. CI caught it only
  // because the runner is older than the development machine.
  {
    const npm10 = parsePlanLines([
      'add tar-fs 2.1.6',
      'add wrappy 1.0.2',
      'change lodash 4.17.11 4.17.21',
      'remove leftpad 1.0.0',
    ].join('\n'));
    check("npm 10's line-format plan is read as well as npm 11+'s JSON",
      npm10 && npm10.get('tar-fs')?.has('2.1.6'), JSON.stringify([...(npm10 || new Map())]));
    // `change` names the old version first and the new one second; the fix is
    // the one being moved to.
    check('...taking the new version from a change line, not the old one',
      npm10.get('lodash')?.has('4.17.21') && !npm10.get('lodash')?.has('4.17.11'),
      JSON.stringify([...npm10.get('lodash') || []]));
    check('...and output with no plan in it is unknown, not an empty plan',
      parsePlanLines('up to date, audited 20 packages') === null);
  }

  // Not executable on Linux, so asserted at the source level — the same way
  // the adapter rules are. On Windows `npm` is `npm.cmd`, which Node has
  // refused to spawn without a shell since 20.12, so `execFileSync('npm', …)`
  // throws EINVAL and every Windows user would be told their dependencies
  // could not be checked on a machine where npm works fine.
  for (const rel of ['cli/lib/audit.js', 'cli/lib/fix.js']) {
    const src = fs.readFileSync(path.join(here, '..', rel), 'utf8');
    check(`${rel} spawns npm by a name Windows can actually run`,
      /process\.platform === 'win32' \? 'npm\.cmd' : 'npm'/.test(src), rel);
    // Comments stripped first: these files explain the trap by quoting the
    // broken call, and matching the explanation would be a false positive.
    const code = src.split('\n').filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l)).join('\n');
    check(`${rel} never spawns the bare string 'npm'`,
      !/execFileSync\(\s*'npm'/.test(code), rel);
  }

  // npm 6 produced a different shape entirely. Returning "no vulnerabilities"
  // for a payload we cannot read would be a false all-clear, so it throws and
  // the caller reports the check as skipped.
  let threw = false;
  try { parseAudit({ advisories: {} }); } catch { threw = true; }
  check('an unreadable audit payload throws rather than reporting clean', threw);
}

console.log('\ndependency report section');
{
  const vuln = (over = {}) => ({
    package: 'pkg', installed: '1.0.0', range: '<1.0.1', npmSeverity: 'high',
    severity: 'high', dev: false, direct: true, through: [],
    advisories: [{ id: 'GHSA-aaaa-bbbb-cccc', url: 'https://github.com/advisories/GHSA-aaaa-bbbb-cccc', severity: 'high' }],
    lockfile: 'package-lock.json', fixClass: 'in-range', fixVersion: '1.0.1', fixPackage: 'pkg',
    ...over,
  });
  const finding = (v) => ({ id: 'dependency-vulns', severity: v.severity, file: v.lockfile, vuln: v });

  const all = [
    finding(vuln({ package: 'safe-one', fixClass: 'in-range', fixVersion: '1.0.1' })),
    finding(vuln({ package: 'major-one', fixClass: 'breaking', fixVersion: '3.0.0' })),
    finding(vuln({ package: 'pinned-one', fixClass: 'pinned', fixVersion: '1.0.9' })),
    finding(vuln({ package: 'stuck-one', fixClass: 'none', fixVersion: null })),
  ];
  const md = renderMarkdown({ findings: all, notes: [], verdict: 'SHIP_WITH_FIXES', version: '9.9.9', checks: [] });

  check('the report gives dependencies their own section', md.includes('## Dependencies'), md.slice(0, 200));
  // Grouped by what can be done, because that is the only grouping a reader
  // can act on.
  // Headings are deliberately jargon-free: a reader with no technical
  // background has to be able to tell which group applies to them.
  check('...grouped by what can be done, in plain language',
    md.includes('### Safe to fix right now (1)')
    && md.includes('### Needs a bigger upgrade (1) — your decision')
    && md.includes('### Your own settings are blocking the fix (1) — your decision')
    && md.includes('### Nobody has published a fix yet (1) — your decision'), md);
  check('...with no jargon left in the headings',
    !/^###.*(semver|major version bump|dependency range|transitive)/im.test(md),
    (md.match(/^###.*$/gm) || []).join(' | '));
  check('...naming every package, its version and its advisory link',
    ['safe-one', 'major-one', 'pinned-one', 'stuck-one'].every((p) => md.includes(`\`${p}\``))
    && md.includes('https://github.com/advisories/GHSA-aaaa-bbbb-cccc'));
  check('...with the command for each stage', md.includes('npx shipclear ship --fix-deps\n')
    && md.includes('npx shipclear ship --fix-deps=force'));
  // The whole reason there is no acceptance file: nothing may make a finding
  // disappear in a tool whose worst failure is a false all-clear.
  check('...and says plainly that an unfixable one will keep reappearing',
    /keep appearing every time you run ShipClear/.test(md)
    && /no way to hide a finding/.test(md), md.slice(md.indexOf('### Nobody has published')));

  // A dozen vulnerable packages as a dozen What/Why/Fix entries bury the one
  // hardcoded secret that actually needs a person.
  check('dependency findings stay out of the main findings list',
    !md.includes('## Findings ('), md.slice(0, 400));
  check('...and the report says where they went instead, by heading name',
    md.includes('"Dependencies" section'), md);

  const term = renderTerminal({ findings: all, notes: [], verdict: 'SHIP_WITH_FIXES', version: '9.9.9', checks: [] });
  check('the terminal gets a tally and the commands, not every package',
    term.includes('Dependencies — 4 vulnerable packages')
    && term.includes('1 safe to fix now')
    && !term.includes('why it matters'), term);
  // The two groups that need --force are one line, because from the reader's
  // side they are one decision: the upgrades ShipClear will not make alone.
  check('...with the two forced groups counted together as one decision',
    /2 need a bigger upgrade, your decision/.test(term), term);
  check('...and points at the report section by its heading',
    term.includes('"Dependencies" section of SHIP-REPORT.md'), term);
  // 1.6.1 shipped because a pointer named a position the content was not at.
  check('...and that heading actually exists in the report', md.includes('## Dependencies'));

  // The paste-ready prompt carries only the upgrades that need code changes.
  // The safe ones ShipClear applies itself a keystroke later, and two agents
  // editing one lockfile is a conflict rather than a fix.
  check('the report names the packages needing a decision',
    /major-one/.test(md) && /pinned-one/.test(md), md.slice(md.indexOf('## Dependencies')));
  // A cleared verdict prints no agent prompt of its own, so the breaking
  // upgrade is the only thing there is to hand over — and it carries the real
  // versions and the instruction to update the call sites.
  {
    const clearedMd = renderMarkdown({
      findings: [finding(vuln({ package: 'major-one', severity: 'low', npmSeverity: 'moderate', fixClass: 'breaking', fixVersion: '3.0.0' }))],
      notes: [], verdict: 'CLEARED', version: '9.9.9', checks: [],
    });
    check('a cleared verdict still hands over the breaking upgrade as a prompt',
      /Upgrade major-one from 1\.0\.0 to 3\.0\.0/.test(clearedMd), clearedMd.slice(clearedMd.indexOf('What to do next')));
    check('...telling the AI to update the call sites',
      /update every call site/.test(clearedMd));
    check('...and not the safe upgrades, which ShipClear applies itself',
      !/Upgrade safe-one/.test(clearedMd));
  }
  // The prompt may be pasted into a chat that never saw the adapter rules, so
  // the whole dependency protocol has to travel inside the quoted text: do the
  // safe ones, ask before the forced ones, repair the fallout, and explain it
  // in plain words at the end.
  check('the copy-paste guardrail carries the dependency protocol',
    /apply the safe upgrades with/.test(md)
    && /ask me before any that need --force/.test(md)
    && /plain words what might stop working/.test(md)
    && /without being technical/.test(md), md.slice(md.indexOf('Read SHIP-REPORT.md'), md.indexOf('Read SHIP-REPORT.md') + 800));
}


// The staged fix, end to end. These need npm and the network: a lockfile has
// to be resolved and `npm audit` has to reach the advisory database. When
// that is unavailable the fixture cannot be built, and the block reports that
// rather than passing vacuously — the same shape as the gitleaks-gated tests
// above, where the count difference between CI jobs is what proves they ran.
console.log('\nstaged dependency fix (needs npm + network)');
{
  const bin = path.join(here, '../cli/bin/shipclear.js');
  // Two vulnerable packages, not one, with caret ranges so the fixes are
  // in-range and plain `npm audit fix` will apply them. Two matters: with a
  // single package, a count of findings and a count of packages are the same
  // number, so the count assertions below cannot tell a correct
  // implementation from the aggregate-finding bug they exist to catch.
  const dir = emptyRepo('dep-staged');
  let built = false;
  let buildError = '';
  try {
    // `npm` is `npm.cmd` on Windows, which Node will not spawn without a shell
    // since 20.12 — the same trap cli/lib/audit.js names.
    execFileSync(process.platform === 'win32' ? 'npm.cmd' : 'npm',
      ['install', 'tar-fs@2.1.1', 'js-yaml@3.13.0', '--package-lock-only', '--no-audit', '--no-fund'],
      { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'], encoding: 'utf8', timeout: 120000,
        shell: process.platform === 'win32' });
    const pkg = path.join(dir, 'package.json');
    // Widen the exact versions npm wrote into carets, so the fixes land in
    // the safe group rather than the pin-blocked one.
    fs.writeFileSync(pkg, fs.readFileSync(pkg, 'utf8').replace(/"(\d)/g, '"^$1'));
    built = fs.existsSync(path.join(dir, 'package-lock.json'));
  } catch (err) {
    built = false;
    // Printed, because the first time this failed in CI the reason was
    // nowhere in the log and it cost a round trip to find out.
    buildError = `${err.code || ''} ${String(err.stderr || err.message).slice(0, 300)}`.trim();
  }

  const vulnsOf = (d) => runGate(d).findings.filter((f) => f.id === 'dependency-vulns' && f.vuln).map((f) => f.vuln);

  if (!built || vulnsOf(dir).length === 0) {
    // A silent skip in CI is how this project shipped a scanner runner that
    // had never executed — twice. On a developer machine with no network
    // this block genuinely cannot run; in CI, where the network is expected,
    // not running is itself the failure.
    if (process.env.CI) {
      check('the staged-fix fixture builds in CI, so this path is not shipping unrun', false,
        `npm could not build a vulnerable fixture (built=${built}): ${buildError || 'no error reported; npm ran but produced no lockfile'}`);
    } else {
      console.log('  – skipped: npm could not build a vulnerable fixture here (offline?)');
    }
  } else {
    check('the gate finds the vulnerable package and says a safe fix exists',
      vulnsOf(dir).some((v) => v.package === 'tar-fs' && v.fixClass === 'in-range'),
      JSON.stringify(vulnsOf(dir).map((v) => [v.package, v.fixClass])));

    // The progress line reads "Dependency fixes you have not applied — N to
    // look at", and a reader takes N to be a number of packages. It was the
    // number of *findings*, and an aggregate finding made it say 1 over a
    // report listing two packages. Same defect as 1.6.1's, in a third place:
    // a number the output states and nothing compares to the output itself.
    {
      const gate = runGate(dir);
      const packages = gate.findings.filter((f) => f.id === 'dependency-vulns' && !f.resolved).length;
      const fixable = gate.findings.filter((f) => f.id === 'dependency-vulns' && f.vuln && f.vuln.fixClass !== 'none').length;
      const vulnCheck = gate.checks.find((c) => c.id === 'dependency-vulns');
      const fixCheck = gate.checks.find((c) => c.id === 'dependency-fixes-available');
      check('the vulnerability check counts packages, not something else',
        vulnCheck.count === packages, `${vulnCheck.count} vs ${packages}`);
      check('the fixes check counts packages too, so the two lines agree',
        fixCheck.count === fixable, `${fixCheck.count} vs ${fixable}`);
      // The report is written from the same findings, so if the counts above
      // are right this holds — but it is the sentence the user actually
      // compares the progress line against, so assert it rather than infer it.
      const md = renderMarkdown({ ...gate, verdict: verdictOf(gate.findings), version: '9.9.9' });
      check('...and the report says the same number out loud',
        md.includes(`**${packages} vulnerable package`), (md.match(/\*\*\d+ vulnerable package[^*]*\*\*/) || ['not found'])[0]);
    }
    // The version the user is moved TO is the most useful number in the row,
    // and npm omits it in exactly this case (`fixAvailable: true`), so it has
    // to come from the dry-run plan.
    check('...naming the version it would move to',
      vulnsOf(dir).some((v) => v.package === 'tar-fs' && /^2\.1\.[2-9]/.test(v.fixVersion || '')),
      JSON.stringify(vulnsOf(dir).map((v) => [v.package, v.fixVersion])));

    const lockPath = path.join(dir, 'package-lock.json');
    const pkgPath = path.join(dir, 'package.json');
    const lockBefore = fs.readFileSync(lockPath, 'utf8');
    const pkgBefore = fs.readFileSync(pkgPath, 'utf8');

    // THE safety property: a plain `ship` reports and upgrades nothing. It
    // does not stop to ask either — the gate's job is to produce a report,
    // and a question in the middle of a run was what made 1.7.0 feel unlike
    // the release before it. The decision lives in SHIP-REPORT.md, where the
    // user or their AI assistant meets it afterwards.
    const quiet = spawnSync('node', [bin, 'ship'], { cwd: dir, encoding: 'utf8', timeout: 300000 });
    check('a plain ship changes no lockfile',
      fs.readFileSync(lockPath, 'utf8') === lockBefore);
    check('...and no package.json', fs.readFileSync(pkgPath, 'utf8') === pkgBefore);
    check('...and never blocks waiting for an answer',
      quiet.status !== null && !/Choose \[/.test(quiet.stdout), quiet.stdout.slice(-300));
    check('...and the report carries the decision instead',
      fs.readFileSync(path.join(dir, 'SHIP-REPORT.md'), 'utf8').includes('## Dependencies'));
    check('...naming the command for the safe group',
      /npx shipclear ship --fix-deps\n/.test(fs.readFileSync(path.join(dir, 'SHIP-REPORT.md'), 'utf8')));

    // --no-fix means "do not touch my project", and a lockfile rewrite is the
    // largest touch ShipClear has.
    const noFix = spawnSync('node', [bin, 'ship', '--no-fix', '--fix-deps'], { cwd: dir, encoding: 'utf8', timeout: 300000 });
    check('--no-fix suppresses the dependency upgrade even when --fix-deps is passed',
      fs.readFileSync(lockPath, 'utf8') === lockBefore, noFix.stdout.slice(-400));

    // And the flag does apply it, which is the other half of the contract.
    const applied = spawnSync('node', [bin, 'ship', '--fix-deps'], { cwd: dir, encoding: 'utf8', timeout: 300000 });
    // "No findings. Nice." sitting directly above "Fixed for you: upgraded 2
    // packages" reads as though nothing had been wrong.
    check('...without claiming there was nothing to find',
      !/No findings\. Nice\./.test(applied.stdout)
      && /everything found was fixed for you/.test(applied.stdout),
      applied.stdout.slice(-500));
    check('--fix-deps applies the safe upgrade',
      fs.readFileSync(lockPath, 'utf8') !== lockBefore, applied.stdout.slice(-600));
    check('...and reports which packages moved, and to where',
      /Upgraded 2 vulnerable packages:/.test(applied.stdout)
      && /tar-fs 2\.1\.1 → 2\.1\.\d/.test(applied.stdout)
      && /js-yaml 3\.13\.0 → 3\.\d/.test(applied.stdout),
      applied.stdout.slice(applied.stdout.indexOf('Fixed for you'), applied.stdout.indexOf('Fixed for you') + 400));
    check('...and the vulnerabilities are actually gone afterwards',
      vulnsOf(dir).every((v) => v.package !== 'tar-fs' && v.package !== 'js-yaml'),
      JSON.stringify(vulnsOf(dir).map((v) => v.package)));
    // A fix that cannot break the app still must not claim more than it did.
    // The closing advice keys off what landed, not off which flag was typed:
    // --force also applies pin-blocked fixes, which are small steps within
    // the same main version, and warning about a new main version after one
    // of those describes something that did not happen.
    check('...without claiming a bigger upgrade than it made',
      !/new main version/.test(applied.stdout)
      && /Start the app once to see it still runs/.test(applied.stdout),
      applied.stdout.slice(applied.stdout.indexOf('Upgraded'), applied.stdout.indexOf('Upgraded') + 300));
  }
  fs.rmSync(dir, { recursive: true, force: true });
}

console.log(`\n${passed} passed, ${failures.length} failed\n`);
if (failures.length) process.exit(1);
