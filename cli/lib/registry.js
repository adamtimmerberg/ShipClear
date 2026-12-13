// The list of checks the gate runs, and the single source of how many there
// are. Nothing here hardcodes a count: the banner, the tally, the report and
// the docs test all read REGISTRY.length, so adding a check below is the
// whole job of adding a check.
//
// Pure data and predicates on purpose — it imports nothing from checks.js, so
// the drift test can read it without pulling in the scanner.
import fs from 'node:fs';
import path from 'node:path';
import { findManifestDirs } from './scan.js';

// Every branch below used to resolve against ctx.root alone. A project with
// server/package.json + web/package.json and no root manifest — one of the
// most common shapes for the apps this tool is for — fell past all of them to
// "no dependency manifest found in this project, so there is nothing to
// check", which was false, and was the one skip message that tells the user
// there is nothing to do rather than handing them a command. So manifests are
// discovered through the tree, and a reason that names a path says where.
const manifestDirs = (ctx, ...names) => findManifestDirs(ctx.root, names);

// "package-lock.json" / "server/package-lock.json and web/package-lock.json"
const nameList = (dirs, file) => {
  const paths = dirs.map((d) => (d ? `${d}/${file}` : file));
  if (paths.length === 1) return `\`${paths[0]}\``;
  const last = paths.pop();
  return `\`${paths.join('`, `')}\` and \`${last}\``;
};

// Where to run a command — appended only when that is not simply "here", so
// the common single-root project keeps the shorter sentence.
const inEach = (dirs) => (dirs.length === 1 && !dirs[0]
  ? ''
  : ` in ${dirs.length === 1 ? '' : 'each of '}${nameList(dirs, '').replace(/\/`/g, '`')}`);

const NEEDS_GIT = (ctx) =>
  (ctx.inGit ? null : 'this folder is not a git repository yet, so nothing is tracked');

// Which package manager's lockfile is present decides whether the built-in
// dependency check can run at all. Telling a pnpm or yarn project to run
// `npm install` would create a second, competing lockfile in their repo, so
// those get pointed at osv-scanner instead.
const ALT_LOCKFILES = {
  'pnpm-lock.yaml': 'pnpm',
  'yarn.lock': 'yarn',
  'bun.lockb': 'bun',
  'bun.lock': 'bun',
};
const PY_MANIFESTS = ['requirements.txt', 'Pipfile', 'pyproject.toml', 'poetry.lock'];
const OTHER_MANIFESTS = {
  'Gemfile': 'bundler-audit',
  'go.mod': 'govulncheck',
  'Cargo.toml': 'cargo audit',
  'composer.json': 'composer audit',
};

// Installing osv-scanner is the one move that fixes every ecosystem at once:
// ShipClear picks it up automatically on the next run, no flags, no config.
// Three routes because the audience spans a Mac with Homebrew, a Go
// developer, and someone on Windows who has never installed a binary.
const OSV_INSTALL = [
  'Or install osv-scanner once and ShipClear checks your dependencies every run from then on:',
  '  • macOS or Linux with Homebrew: `brew install osv-scanner`',
  '  • If you have Go: `go install github.com/google/osv-scanner/cmd/osv-scanner@latest`',
  '  • Windows, or neither of those: download it from',
  '    https://github.com/google/osv-scanner/releases and put it somewhere on your PATH',
];
const THEN_RERUN = 'Then run `npx shipclear ship` again — the check will be in the list.';

// What the user can actually type, per situation. Printed only when the
// check did not run, because a list of install steps under a check that
// already ran is noise.
const AUDIT_COMMAND = {
  pnpm: '`pnpm audit`',
  yarn: '`yarn npm audit` (on Yarn 1, it is `yarn audit`)',
  bun: '`bun audit`, if your version of Bun has it',
};

function dependencySkip(ctx) {
  if (ctx.has('osv-scanner')) return null;
  // Anywhere in the tree, not just the root: the runner audits each of them.
  if (manifestDirs(ctx, 'package-lock.json').length) return null;

  const altDirs = manifestDirs(ctx, ...Object.keys(ALT_LOCKFILES));
  if (altDirs.length) {
    const found = Object.keys(ALT_LOCKFILES)
      .find((f) => altDirs.some((d) => fs.existsSync(path.join(ctx.root, d, f))));
    const manager = ALT_LOCKFILES[found];
    return {
      reason: `this project uses ${manager} (${nameList(altDirs, found)}), and ShipClear's built-in dependency check reads npm's package-lock.json only — so your dependencies were not checked for known vulnerabilities. (Do not run \`npm install\` to create a package-lock.json here: it would add a second, competing lockfile to a ${manager} project.)`,
      steps: [
        `Right now, with nothing to install: ${AUDIT_COMMAND[manager]}${inEach(altDirs)}`,
        ...OSV_INSTALL,
        THEN_RERUN,
      ],
    };
  }
  const pkgDirs = manifestDirs(ctx, 'package.json');
  if (pkgDirs.length) {
    return {
      // A single root manifest keeps the original sentence: naming the path
      // only helps when the path is the surprising part.
      reason: (pkgDirs.length === 1 && !pkgDirs[0])
        ? 'no package-lock.json, so your dependencies were not checked for known vulnerabilities.'
        : `${nameList(pkgDirs, 'package.json')} ${pkgDirs.length === 1 ? 'has' : 'have'} no package-lock.json next to ${pkgDirs.length === 1 ? 'it' : 'them'}, so your dependencies were not checked for known vulnerabilities.`,
      steps: [
        `Create the file npm reads, which also installs your packages: \`npm install\`${inEach(pkgDirs)}`,
        'Then run `npx shipclear ship` again — the check runs on its own from then on.',
        '(If a package.json has no "dependencies" section, there is genuinely nothing to check in it.)',
      ],
    };
  }
  const pyDirs = manifestDirs(ctx, ...PY_MANIFESTS);
  if (pyDirs.length) {
    return {
      reason: "this looks like a Python project and ShipClear's built-in dependency check is npm-only, so your packages were not checked for known vulnerabilities.",
      steps: [
        `Right now: \`pip install pip-audit\` then \`pip-audit\`${inEach(pyDirs)}`,
        ...OSV_INSTALL,
        THEN_RERUN,
      ],
    };
  }
  const otherDirs = manifestDirs(ctx, ...Object.keys(OTHER_MANIFESTS));
  if (otherDirs.length) {
    const manifest = Object.keys(OTHER_MANIFESTS)
      .find((f) => otherDirs.some((d) => fs.existsSync(path.join(ctx.root, d, f))));
    return {
      reason: `ShipClear's built-in dependency check is npm-only, so the packages in ${nameList(otherDirs, manifest)} were not checked for known vulnerabilities.`,
      steps: [
        `Right now: \`${OTHER_MANIFESTS[manifest]}\`${inEach(otherDirs)}`,
        ...OSV_INSTALL,
        THEN_RERUN,
      ],
    };
  }
  return 'no dependency manifest found anywhere in this project, so there is nothing to check.';
}

// The remediation half of the dependency story. It needs npm's own fix
// data, which only `npm audit` produces — so unlike the check above, having
// osv-scanner installed does not stand in for it.
function dependencyFixSkip(ctx) {
  if (manifestDirs(ctx, 'package-lock.json').length) return null;

  const altDirs = manifestDirs(ctx, ...Object.keys(ALT_LOCKFILES));
  if (altDirs.length) {
    const found = Object.keys(ALT_LOCKFILES)
      .find((f) => altDirs.some((d) => fs.existsSync(path.join(ctx.root, d, f))));
    const manager = ALT_LOCKFILES[found];
    return {
      reason: `this project uses ${manager}, and ShipClear reads npm's remediation data (\`npm audit\`) to work out which upgrades are safe — so it cannot offer to apply them here. (Do not run \`npm install\` to create a package-lock.json: it would add a second, competing lockfile to a ${manager} project.)`,
      steps: [
        `See what ${manager} can fix: ${AUDIT_COMMAND[manager]}${inEach(altDirs)}`,
        `Then upgrade with ${manager}'s own command, and re-test your app before you ship.`,
      ],
    };
  }
  const pkgDirs = manifestDirs(ctx, 'package.json');
  if (pkgDirs.length) {
    return {
      reason: 'there is no package-lock.json, so npm has no remediation data to read and ShipClear cannot tell which upgrades are safe to apply.',
      steps: [
        `Create the file npm reads, which also installs your packages: \`npm install\`${inEach(pkgDirs)}`,
        THEN_RERUN,
      ],
    };
  }
  return 'no npm project found here, so there are no npm dependency fixes to apply.';
}

/**
 * One entry per check.
 *   id     — stable key; also the key of its runner in checks.js
 *   label  — what the user sees on the progress line
 *   skip   — null, a reason string, or { reason, steps } where steps are the
 *            literal commands that would turn this check on. Steps print only
 *            when the check did not run.
 *   emits  — every finding id this check can raise (pinned by a drift test
 *            against report.js's EXPLAIN, so a new finding cannot be added
 *            without being attributed to a check)
 *   quick  — also runs in `shipclear scan`; everything else is full-gate only
 *   skip   — reason string when this check cannot run here, else null
 */
// Order matters in one place: hardcoded-logins runs before secrets-in-code,
// so the secret check can suppress a generic-secret on a line the login
// check has already explained better. Doing it afterwards left the check
// reporting a count it no longer had.
export const REGISTRY = [
  { id: 'hardcoded-logins', label: 'Logins hardcoded in your code', emits: ['test-account'] },
  { id: 'secrets-in-code', label: 'Secrets written in your code', emits: ['secret-in-code', 'generic-secret'], quick: true },
  { id: 'tls-verification-off', label: 'Certificate checking switched off', emits: ['tls-verification-off'] },
  { id: 'debug-mode-on', label: 'Debug mode left on', emits: ['debug-mode-on'] },
  { id: 'personal-paths', label: 'Your own file paths leaking into the repo', emits: ['personal-path'] },
  { id: 'committed-env-files', label: 'Committed .env files', emits: ['env-tracked'], quick: true, skip: NEEDS_GIT },
  { id: 'committed-key-files', label: 'Committed private key files', emits: ['key-file-tracked'], quick: true, skip: NEEDS_GIT },
  { id: 'committed-test-logins', label: "ShipClear's test-login store, committed", emits: ['test-account'], quick: true, skip: NEEDS_GIT },
  { id: 'agent-artifacts', label: 'AI session files in the repo', emits: ['agent-artifact'], quick: true, skip: NEEDS_GIT },
  { id: 'uncommitted-key-files', label: 'Key files your next commit would sweep in', emits: ['key-file-uncommitted'], quick: true },
  { id: 'gitignore-coverage', label: '.gitignore protects your .env', emits: ['gitignore-incomplete'], quick: true },
  { id: 'env-example-leak', label: 'Real values in .env.example', emits: ['env-example-leak'] },
  { id: 'pii-data-files', label: 'Personal data in data files', emits: ['pii-data-file'] },
  {
    id: 'secrets-in-history',
    label: 'Secrets anywhere in your git history',
    emits: ['secret-in-history'],
    skip: (ctx) => NEEDS_GIT(ctx) || (ctx.hasCommits ? null : 'this repository has no commits yet, so there is no history to scan'),
  },
  { id: 'credential-in-use-is-public', label: 'Live credentials that are public knowledge', emits: ['credential-in-use-is-public'] },
  { id: 'secret-default-fallback', label: 'Secrets that fall back to a known value', emits: ['secret-default-fallback'] },
  { id: 'public-bucket', label: 'Storage anyone can read or list', emits: ['public-bucket'] },
  { id: 'proxy-exposes-service', label: 'Public routes into a backing service', emits: ['proxy-exposes-service'] },
  { id: 'debug-route-public', label: 'Debug and metrics pages with no login', emits: ['debug-route-public'] },
  { id: 'headers-html-uncovered', label: 'Security headers on your pages, not just your API', emits: ['headers-html-uncovered'] },
  { id: 'ssrf-unchecked-fetch', label: 'A server that will fetch any address it is given', emits: ['ssrf-unchecked-fetch'] },
  { id: 'test-registry-present', label: 'Generated test logins awaiting cleanup', emits: ['test-registry-present'] },
  { id: 'env-example-missing', label: 'An .env.example template for collaborators', emits: ['env-example-missing'] },
  {
    id: 'deep-secret-scan',
    label: 'Deeper secret scan (gitleaks)',
    emits: ['secret-in-code'],
    skip: (ctx) => (ctx.has('gitleaks') ? null : {
      reason: "gitleaks is not installed. It is optional — ShipClear's own secret scan ran either way; gitleaks would add a second, deeper pass on top of it.",
      stepsLabel: 'To add it:',
      steps: [
        '  • macOS or Linux with Homebrew: `brew install gitleaks`',
        '  • If you have Go: `go install github.com/zricethezav/gitleaks/v8@latest`',
        '  • Windows, or neither of those: download it from',
        '    https://github.com/gitleaks/gitleaks/releases and put it somewhere on your PATH',
        THEN_RERUN,
      ],
    }),
  },
  {
    id: 'dependency-vulns',
    label: 'Known-vulnerable dependencies',
    emits: ['dependency-vulns'],
    skip: dependencySkip,
  },
  {
    id: 'dependency-fixes-available',
    label: 'Dependency fixes you have not applied',
    emits: ['dependency-fix-available'],
    skip: dependencyFixSkip,
  },
];

export const QUICK_SKIP_REASON =
  'this is the quick scan; the check needs the full gate — run `npx shipclear ship`';

export const byId = (id) => REGISTRY.find((c) => c.id === id);
