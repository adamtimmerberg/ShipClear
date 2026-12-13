// Reading `npm audit --json` into something a person or an AI can act on.
//
// The old dependency check reported a bare count of high/critical — no
// package, no advisory, no fixing version — so a report that said "3 high
// vulnerabilities" gave its reader nothing to do. Everything here exists to
// turn that count into named packages with a named remedy.
//
// Two sources are needed, because npm audit alone cannot answer "what do I
// have installed?". The audit names vulnerable *ranges* and the node paths
// they live at; package-lock.json holds the version at each of those paths,
// and whether it is a development-only dependency. Both are read locally;
// nothing here uploads anything.
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

// npm's severity words are not ShipClear's, and mapping them one-to-one
// would wreck the verdict's meaning in both directions.
//
// Downward: npm reports "moderate" on a large share of real dependency
// trees. Mapping moderate to medium would make 🟡 SHIP WITH FIXES the
// resting state of almost every project, and a verdict that is always
// yellow carries no information. They are reported at `low` — listed in the
// report, visible, but not moving the verdict.
//
// Upward: a critical in a dependency the app actually runs is a published
// hole with a public write-up, which is DO NOT SHIP. That is stricter than
// this check used to be (it capped everything at high) and is the one
// deliberate tightening here.
//
// Dev-only dependencies sit one step softer throughout: a vulnerability in
// a test runner or a bundler is real, but it is not reachable by anyone
// attacking the deployed app, and blocking a ship on it would train users
// to ignore the verdict.
const PROD_SEVERITY = {
  critical: 'critical', high: 'high', moderate: 'low', low: 'info', info: 'info',
};
const DEV_SEVERITY = {
  critical: 'high', high: 'medium', moderate: 'info', low: 'info', info: 'info',
};

/**
 * How a vulnerability can be fixed, which is the distinction the whole
 * staged fix is built on:
 *   in-range — npm can fix it within the version ranges already declared.
 *              `npm audit fix` applies it; it cannot change any API the
 *              project calls, so it is safe to apply without asking.
 *   breaking — the fix is a major version bump. `npm audit fix --force`
 *              applies it, and it can break the app. Always a human call.
 *   pinned   — a fix exists and is not a major bump, but package.json pins a
 *              version that excludes it, so plain `npm audit fix` refuses.
 *              `--force` applies it. The user's own pin is the obstacle, and
 *              the choice is theirs: relax it, or keep it and accept the risk.
 *   none     — no patched version is published. Nothing to apply; the user
 *              accepts the risk knowingly or replaces the package.
 */
export const FIX_IN_RANGE = 'in-range';
export const FIX_BREAKING = 'breaking';
export const FIX_PINNED = 'pinned';
export const FIX_NONE = 'none';

/** Map the node_modules paths npm audit reports to installed versions. */
function lockfileIndex(dirAbs) {
  const file = path.join(dirAbs, 'package-lock.json');
  let lock;
  try {
    lock = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return null;
  }
  // Lockfile v2/v3 keep a flat `packages` map keyed by node path, which is
  // exactly how audit's `nodes` are addressed. v1 only has the nested
  // `dependencies` tree and no node paths at all, so versions are simply
  // unavailable there — the caller renders the vulnerable range instead.
  const packages = lock.packages;
  if (!packages || typeof packages !== 'object') return null;
  const index = new Map();
  for (const [nodePath, meta] of Object.entries(packages)) {
    if (!nodePath || !meta) continue;
    index.set(nodePath, { version: meta.version || null, dev: Boolean(meta.dev || meta.devOptional) });
  }
  return index;
}

/**
 * What is installed at the paths this vulnerability was found at, and
 * whether every one of them is development-only.
 *
 * "Every one" matters: a package pulled in by both a dev tool and the app
 * itself is a production dependency, and treating it as dev-only because
 * one of its two nodes is dev would soften a finding that should not be
 * softened. So prod wins whenever any node is non-dev.
 */
function installedAt(index, nodes) {
  if (!index) return { versions: [], dev: false };
  const versions = new Set();
  let anyProd = false;
  let seen = false;
  for (const node of nodes || []) {
    const meta = index.get(node);
    if (!meta) continue;
    seen = true;
    if (meta.version) versions.add(meta.version);
    if (!meta.dev) anyProd = true;
  }
  // Nothing matched: say nothing rather than claim dev-only, which would
  // quietly downgrade a real finding.
  return { versions: [...versions], dev: seen && !anyProd };
}

/** Advisory objects out of audit's `via`, which mixes them with bare names. */
function advisoriesFrom(via) {
  const out = [];
  for (const entry of via || []) {
    if (typeof entry === 'string' || !entry) continue;
    out.push({
      // GHSA ids live in the URL; `source` is npm's own numeric id, which
      // nothing outside npm can look up, so the URL is what we hand over.
      id: (entry.url && entry.url.match(/GHSA-[a-z0-9-]+/i)?.[0]) || (entry.source ? `npm-${entry.source}` : null),
      title: entry.title || null,
      url: entry.url || null,
      severity: entry.severity || null,
      range: entry.range || null,
    });
  }
  return out;
}

/** The packages a vulnerability arrives through, when it has no advisory of its own. */
const viaNames = (via, self) =>
  [...new Set((via || []).filter((v) => typeof v === 'string' && v !== self))];

/**
 * Which of the four fix paths this vulnerability is on.
 *
 * `isSemVerMajor` is NOT the answer to "will `npm audit fix` apply this",
 * and trusting it produced a false promise: a project pinning
 * `"tar-fs": "2.1.1"` gets `isSemVerMajor: false` for the 2.1.6 fix, so
 * ShipClear reported it as "fixable now, safely" — and then `npm audit fix`
 * refused it, because 2.1.6 is outside the range the project states. The
 * gate said it had handled something it had not.
 *
 * So the authority is npm's own `audit fix --dry-run`: `fixable` is what it
 * says it would install. Anything with a published fix that the dry-run will
 * not touch needs `--force`, and the reason matters to the decision — a
 * major version bump may require code changes, while a pin blocking a patch
 * release is a choice the user made and can unmake.
 */
function classifyFix(name, fixAvailable, fixable, installed) {
  if (!fixAvailable) return { fixClass: FIX_NONE, fixVersion: null, fixPackage: null };
  const fixVersion = fixAvailable === true ? null : (fixAvailable.version || null);
  const fixPackage = fixAvailable === true ? null : (fixAvailable.name || null);
  const isMajor = fixAvailable !== true && Boolean(fixAvailable.isSemVerMajor);
  const target = fixPackage || name;

  // No dry-run data at all — it could not run — so fall back to npm's own
  // major-version flag rather than claiming to know. Keyed on `fixable`
  // itself, NOT on the package being absent from it: absent from a dry-run
  // that DID run means npm will not fix it, which is the opposite
  // conclusion. Conflating the two reported a pin-blocked fix as "fixable
  // now, safely" — the exact false promise this classification exists to
  // prevent.
  if (!fixable) {
    return { fixClass: isMajor ? FIX_BREAKING : FIX_IN_RANGE, fixVersion, fixPackage };
  }
  const offered = fixable.get(target);
  // npm only spells out `{name, version, isSemVerMajor}` when it cannot apply
  // the fix simply; for an ordinary in-range upgrade `fixAvailable` is just
  // `true`. So the version the user is being moved TO — the single most
  // useful number in the row — is absent in the commonest case, and has to
  // come from the dry-run plan, which names it.
  const newVersions = offered ? [...offered].filter((v) => !installed.includes(v)) : [];
  const willApply = Boolean(offered) && (fixVersion ? offered.has(fixVersion) : newVersions.length > 0);

  if (willApply) {
    return { fixClass: FIX_IN_RANGE, fixVersion: fixVersion || newVersions[0] || null, fixPackage };
  }
  return { fixClass: isMajor ? FIX_BREAKING : FIX_PINNED, fixVersion, fixPackage };
}

/**
 * What plain `npm audit fix` would actually install here, as name → versions.
 *
 * Read-only: `--dry-run` resolves the tree and reports, changing nothing.
 * Run only when something has a fix to apply, so a clean project pays
 * nothing for it.
 */
function dryRunFixable(dirAbs, timeout) {
  let json;
  try {
    json = execFileSync('npm', ['audit', 'fix', '--dry-run', '--json'], {
      cwd: dirAbs, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout,
      maxBuffer: 32 * 1024 * 1024,
    });
  } catch (err) {
    json = err.stdout;
  }
  if (!json) return null;
  try {
    const plan = JSON.parse(json);
    const map = new Map();
    // `add` and `change` are both installs as far as the lockfile is
    // concerned; on a project with no node_modules every package lands in
    // `add`, which is why the version is matched and not merely the name.
    for (const entry of [...(plan.add || []), ...(plan.change || [])]) {
      if (!entry || !entry.name || !entry.version) continue;
      if (!map.has(entry.name)) map.set(entry.name, new Set());
      map.get(entry.name).add(entry.version);
    }
    return map;
  } catch {
    return null;
  }
}

/**
 * Parse one `npm audit --json` payload into per-package vulnerabilities.
 *
 * Exported separately from the subprocess call so the parser can be tested
 * against captured npm output without a network or an install — the
 * optional-tool trap this project has already been bitten by twice is code
 * that only ever runs on a machine nobody tests on
 * (gotchas/optional-tools-are-untested-paths.md).
 */
export function parseAudit(json, { index = null, lockfile = 'package-lock.json', fixable = null } = {}) {
  const report = typeof json === 'string' ? JSON.parse(json) : json;
  // auditReportVersion 2 is npm 7+. npm 6 produced a completely different
  // `advisories` shape; it has been end-of-life since 2022 and the richness
  // below cannot be reconstructed from it, so the caller treats an
  // unparseable payload as "the check could not run" rather than as clean.
  const vulnerabilities = report?.vulnerabilities;
  if (!vulnerabilities || typeof vulnerabilities !== 'object') {
    throw new Error('npm audit returned no vulnerabilities map (npm 6 or older?)');
  }
  const out = [];
  for (const [name, v] of Object.entries(vulnerabilities)) {
    if (!v || !v.severity) continue;
    const { versions, dev } = installedAt(index, v.nodes);
    const advisories = advisoriesFrom(v.via);
    const npmSeverity = String(v.severity).toLowerCase();
    const table = dev ? DEV_SEVERITY : PROD_SEVERITY;
    out.push({
      package: name,
      installed: versions.length ? versions.join(', ') : null,
      range: v.range || null,
      npmSeverity,
      severity: table[npmSeverity] || 'info',
      dev,
      direct: Boolean(v.isDirect),
      advisories,
      // A transitive vulnerability carries no advisory of its own — it is
      // vulnerable because something it depends on is. Naming that package
      // is the difference between an actionable line and a dead end.
      through: advisories.length ? [] : viaNames(v.via, name),
      lockfile,
      ...classifyFix(name, v.fixAvailable, fixable, versions),
    });
  }
  // Worst first, then alphabetical: a stable order, so a report diffed
  // between two runs shows real changes rather than map iteration order.
  const rank = { critical: 0, high: 1, moderate: 2, low: 3, info: 4 };
  return out.sort((a, b) =>
    (rank[a.npmSeverity] ?? 9) - (rank[b.npmSeverity] ?? 9) || a.package.localeCompare(b.package));
}

/**
 * Run `npm audit --json` in one directory holding a package-lock.json.
 *
 * Returns { ok: true, vulns } or { ok: false, error }. Never throws: a
 * dependency check that crashes the gate is how v1.5.0 shipped
 * (gotchas/optional-tools-are-untested-paths.md), and a check that cannot
 * read its own input must report as skipped, never as clean.
 */
export function auditDir(root, dir, { timeout = 60000 } = {}) {
  const dirAbs = path.join(root, dir);
  const lockfile = dir ? `${dir}/package-lock.json` : 'package-lock.json';
  let json;
  try {
    json = execFileSync('npm', ['audit', '--json'], {
      cwd: dirAbs, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout,
      // A huge tree's audit JSON can exceed Node's 1 MB default and get
      // truncated, which parses as a syntax error and reads as "offline".
      maxBuffer: 32 * 1024 * 1024,
    });
  } catch (err) {
    // `npm audit` exits non-zero *because* vulnerabilities exist — the JSON
    // is still on stdout. Distinguishing that from a real failure is only
    // possible by trying to parse it (see gotchas/small-traps.md).
    json = err.stdout;
  }
  if (!json) return { ok: false, error: 'npm produced no output', lockfile };
  try {
    const index = lockfileIndex(dirAbs);
    // Classify once with no dry-run data to see whether any fix exists at
    // all; only then is it worth asking npm what it would install.
    const first = parseAudit(json, { index, lockfile });
    const anyFix = first.some((v) => v.fixClass !== FIX_NONE);
    if (!anyFix) return { ok: true, vulns: first, lockfile };
    const fixable = dryRunFixable(dirAbs, timeout);
    return { ok: true, vulns: parseAudit(json, { index, lockfile, fixable }), lockfile };
  } catch (err) {
    return { ok: false, error: err.message, lockfile };
  }
}

/** The same identity used to tell "fixed" from "still there" across a fix run. */
export const vulnKey = (v) => `${v.lockfile}::${v.package}`;
