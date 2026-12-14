import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

// See cli/lib/audit.js: `npm` is `npm.cmd` on Windows, which Node will not
// spawn without a shell since 20.12.
const NPM = process.platform === 'win32' ? 'npm.cmd' : 'npm';
const NPM_SHELL = process.platform === 'win32';
import { hasRemote, branchNames, hasStash, hasIdentity, run as git } from './git.js';
import { auditDir, vulnKey, FIX_IN_RANGE, FIX_BREAKING, FIX_PINNED } from './audit.js';

// Single source for the block both `setup` and the auto-fix append. Ignores
// SHIP-REPORT.md too: a committed report is a map of exactly where the
// findings were ("secret at server.js:7, see commit e6c9969") — the last
// thing to hand a stranger reading a public repo.
export const GITIGNORE_BLOCK = `
# Secrets — added by ShipClear
.env
.env.*
!.env.example
SHIP-REPORT.md
.shipclear/
`;

// The git pre-commit guard. Fails closed when the scan ran and found
// secrets (its output contains "ShipClear blocked"); fails open with a
// warning when the scanner itself couldn't run (offline npx, package not
// installed) — a guard that blocks every commit during an npm outage,
// with a wall of "npm error 404", gets deleted rather than fixed.
export const HOOK_SCRIPT = `#!/bin/sh
# Installed by ShipClear (shipclear setup). Blocks commits containing secrets.
# Remove this file to uninstall.
if [ -x "./node_modules/.bin/shipclear" ]; then
  out=$(./node_modules/.bin/shipclear scan --staged 2>&1); status=$?
else
  out=$(npx --yes shipclear scan --staged 2>&1); status=$?
fi
if [ "$status" -eq 0 ]; then exit 0; fi
case "$out" in
  *"ShipClear blocked"*) printf '%s\\n' "$out" >&2; exit 1 ;;
  *) printf 'ShipClear guard: could not run the staged scan (is shipclear installed / are you online?). Letting this commit through — run "npx shipclear scan --staged" yourself when you can.\\n' >&2; exit 0 ;;
esac
`;

/** Install (or refresh) the commit guard. Returns false if a foreign hook is in the way. */
export function installHook(root) {
  const hookDir = path.join(root, '.git', 'hooks');
  const hookPath = path.join(hookDir, 'pre-commit');
  if (fs.existsSync(hookPath) && !fs.readFileSync(hookPath, 'utf8').includes('ShipClear')) return false;
  fs.mkdirSync(hookDir, { recursive: true });
  fs.writeFileSync(hookPath, HOOK_SCRIPT, { mode: 0o755 });
  return true;
}

function hasOurHook(root) {
  const hookPath = path.join(root, '.git', 'hooks', 'pre-commit');
  return fs.existsSync(hookPath) && fs.readFileSync(hookPath, 'utf8').includes('ShipClear');
}

/** A .env.example built from .env's variable names with every value stripped. */
export function envExampleFrom(envPath) {
  const keys = fs.readFileSync(envPath, 'utf8')
    .split('\n')
    .map((l) => l.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=/))
    .filter(Boolean)
    .map((m) => `${m[1]}=`);
  return '# Copy to .env and fill in real values. Never commit .env.\n' + keys.join('\n') + (keys.length ? '\n' : '');
}

/**
 * Apply the fixes that are safe to do without asking: they only ever add
 * protection, never delete or rewrite anything. Marks the corresponding
 * findings as resolved and returns descriptions of what was done.
 */
export function applyFixes(root, findings) {
  const applied = [];

  for (const finding of findings) {
    if (finding.id === 'gitignore-incomplete') {
      const file = path.join(root, '.gitignore');
      const existing = fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : '';
      fs.writeFileSync(file, existing + GITIGNORE_BLOCK);
      finding.resolved = true;
      applied.push('Added `.env` protection to .gitignore (created it if missing), and kept SHIP-REPORT.md out of git too.');
    }

    if (finding.id === 'env-example-missing') {
      fs.writeFileSync(path.join(root, '.env.example'), envExampleFrom(path.join(root, '.env')));
      finding.resolved = true;
      applied.push('Created .env.example with your variable names and no values.');
    }
  }

  return applied;
}

// Findings the reset itself cures: history is erased, and .env is no longer
// tracked once .gitignore (guaranteed by the implied additive fixes) excludes
// it from the fresh `git add -A`. Everything else that's still open would be
// re-added to the new root commit — baking it into history and forcing a
// second reset. A green verdict on a repo whose only commit holds four SSNs
// is the exact false-GO this project exists to prevent.
const CURED_BY_RESET = new Set(['secret-in-history', 'env-tracked']);

/**
 * The one destructive fix, and the only one that is opt-in
 * (`shipclear ship --fix-history`): erase git history so a leaked secret
 * that was committed then deleted stops living in old commits.
 *
 * Exists because the alternative — telling a first-time user to type
 * `rm -rf .git` by hand — is a real hazard (wrong directory, nothing
 * checking for branches or stashes they'd lose). Running it here means it
 * runs on exactly the folder ShipClear just scanned, and refuses in every
 * situation where "start fresh" would silently destroy something — or
 * silently preserve something it shouldn't.
 *
 * Returns { done } on success or { refused } with a plain-English reason.
 * Never touches the key itself — rotation is still the user's job.
 */
export function resetHistory(root, findings) {
  const targets = findings.filter((f) => f.id === 'secret-in-history' && !f.resolved);
  if (!targets.length) return { refused: 'there are no git-history findings to fix.' };

  const wouldBeBakedIn = findings.filter(
    (f) => !f.resolved && !CURED_BY_RESET.has(f.id) && ['critical', 'high', 'medium'].includes(f.severity)
  );
  if (wouldBeBakedIn.length) {
    const list = [...new Set(wouldBeBakedIn.map((f) => f.file ? `${f.file}` : f.id))].join(', ');
    return { refused: `other findings are still open (${list}). A fresh start saves whatever is in your project right now as the new first commit — so fix those first, then run --fix-history last. Otherwise they'd end up in history and you'd have to do this twice.` };
  }
  if (hasRemote(root)) {
    return { refused: 'this repo has a remote configured (a copy on GitHub or similar), so old commits may already exist somewhere else — erasing local history would not remove them. Use the steps in the "secret exists in your git history" finding above instead: paste its sentence to your AI assistant, or follow the do-it-yourself commands.' };
  }
  const branches = branchNames(root);
  if (branches.length > 1) {
    return { refused: `this repo has ${branches.length} branches (${branches.join(', ')}) and a reset keeps only the current one. Merge or delete the others first, then run this again.` };
  }
  if (hasStash(root)) {
    return { refused: 'this repo has stashed changes (`git stash list`) that a reset would lose. Apply or drop them first, then run this again.' };
  }

  const hadGuard = hasOurHook(root);
  fs.rmSync(path.join(root, '.git'), { recursive: true, force: true });
  git(root, ['init', '-q']);
  let identityNote = '';
  if (!hasIdentity(root)) {
    // Local to this repo only — never touches the user's global git config.
    git(root, ['config', 'user.email', 'you@example.com']);
    git(root, ['config', 'user.name', 'You']);
    identityNote = ' Git had no name/email set, so a placeholder was configured for this project only (optional to change — it only affects how your name shows on commits: `git config user.name "Your Name"`).';
  }
  git(root, ['add', '-A']);
  // Plain message on purpose: this becomes the first line of public history
  // if the repo is pushed, and shouldn't announce that there was a leak.
  git(root, ['commit', '-q', '-m', 'Fresh start']);
  // Keep the branch name the user had (main vs master) — a silent rename
  // would look like something went wrong. Best-effort: cosmetic only.
  if (branches[0]) {
    try { git(root, ['branch', '-M', branches[0]]); } catch { /* fine on any git that refuses */ }
  }
  // rm -rf .git took the commit guard with it. Put it back.
  const guardNote = hadGuard && installHook(root) ? ' The commit guard was reinstalled.' : '';
  for (const f of targets) f.resolved = true;
  return {
    done: `Reset git history to remove the leaked secret from old commits — your files are untouched, only the old commits are gone.${guardNote}${identityNote} You still need to rotate the key.`,
  };
}

/**
 * The staged dependency fix: `npm audit fix`, and on request `--force`.
 *
 * Deliberately NOT part of applyFixes. Every fix in there only ever *adds*
 * protection — a .gitignore line, an .env.example — so it cannot break a
 * working app, which is why it is safe to run unprompted on every `ship`.
 * This one rewrites package-lock.json and node_modules — and with --force,
 * package.json too, which is a file the user commits. The failure mode of
 * getting that wrong is ugly and quiet: the app worked when the user last
 * tested it, ShipClear changed its dependencies, and they deployed.
 *
 * So it is opt-in, it is staged, and `--force` is never reached without the
 * user saying so. Plain `npm audit fix` stays within the ranges the project
 * already declares and cannot change an API; `--force` accepts major version
 * bumps and can.
 *
 * What was actually fixed is established by re-auditing, not by reading
 * npm's exit code — `npm audit fix` exits non-zero when it could not fix
 * everything, having often fixed some of it, so the exit code answers a
 * different question than the one the user asked.
 *
 * Returns { applied, introduced, remaining, failed } — all plain strings
 * ready to print, plus the keys of the vulnerabilities that are gone so the
 * caller can mark their findings resolved.
 */
export function fixDependencies(root, lockDirs, { force = false, timeout = 300000 } = {}) {
  const applied = [];
  const fixedKeys = [];
  const introduced = [];
  const failed = [];
  // Whether any upgrade that actually landed was a new main version. NOT the
  // same as `force`: --force also applies pin-blocked fixes, which are small
  // steps within the same main version. Reporting "a major version bump can
  // change how a package is used" after upgrading js-yaml 3.13.0 to 3.15.3
  // describes something that did not happen, and a warning that does not
  // match what you just did is how people learn to skim warnings.
  let majorApplied = false;

  for (const dir of lockDirs) {
    const before = auditDir(root, dir);
    if (!before.ok) {
      failed.push(`${before.lockfile}: could not read \`npm audit\` before fixing (${before.error}), so nothing was changed here.`);
      continue;
    }
    const args = force ? ['audit', 'fix', '--force'] : ['audit', 'fix'];
    try {
      execFileSync(NPM, args, {
        cwd: path.join(root, dir), encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout,
        maxBuffer: 32 * 1024 * 1024, shell: NPM_SHELL,
      });
    } catch (err) {
      // Non-zero here means "could not fix everything", not "did nothing".
      // The re-audit below is what decides; a hard failure shows up there as
      // nothing having changed.
      // ENOENT: no npm on PATH. EINVAL: Windows refusing a .cmd spawn, which
      // the NPM constant above is meant to prevent — if it still happens, it
      // is not "npm could not fix everything", so do not re-audit and report
      // a result as though the fix had run.
      if (err.code === 'ENOENT' || err.code === 'EINVAL') {
        failed.push(`${before.lockfile}: npm could not be run on this machine (${err.code}), so nothing was changed.`);
        continue;
      }
    }
    const after = auditDir(root, dir);
    if (!after.ok) {
      failed.push(`${before.lockfile}: \`npm audit fix\` ran, but the re-check afterwards could not run (${after.error}) — so ShipClear cannot say what changed. Run \`npm audit\` yourself to see where you stand.`);
      continue;
    }
    const remainingKeys = new Set(after.vulns.map(vulnKey));
    const beforeKeys = new Set(before.vulns.map(vulnKey));
    for (const v of before.vulns) {
      if (remainingKeys.has(vulnKey(v))) continue;
      fixedKeys.push(vulnKey(v));
      if (v.fixClass === FIX_BREAKING) majorApplied = true;
      const from = v.installed ? ` ${v.installed}` : '';
      const to = v.fixVersion ? ` → ${v.fixVersion}` : '';
      applied.push(`${v.package}${from}${to}${v.npmSeverity ? ` (${v.npmSeverity})` : ''}`);
    }
    // An upgrade can pull in a package with a vulnerability of its own. Rare,
    // but silently trading one hole for another under a line that says
    // "fixed" is exactly the kind of false all-clear this tool exists to
    // prevent — so it gets said out loud.
    for (const v of after.vulns) {
      if (!beforeKeys.has(vulnKey(v))) {
        introduced.push(`${v.package}${v.installed ? ` ${v.installed}` : ''} (${v.npmSeverity}) — new, pulled in by this upgrade`);
      }
    }
  }
  return { applied, fixedKeys, introduced, failed, majorApplied };
}

/**
 * The line that reports an upgrade, and the advice that follows it.
 *
 * Split out because the advice depends on what actually landed, not on which
 * flag was typed: `--force` also applies pin-blocked fixes, which are small
 * steps inside the same main version. Warning about a new main version after
 * one of those describes something that did not happen, and a warning that
 * does not match what you just did teaches people to skim warnings.
 */
export function upgradeSummary(applied, majorApplied) {
  const after = majorApplied
    ? ' One of these moved to a new main version, which can work differently from the old one: start the app and use the parts that depend on these packages.'
    : ' Start the app once to see it still runs.';
  return `Upgraded ${applied.length} vulnerable package${applied.length === 1 ? '' : 's'}: ${applied.join(', ')}.${after}`;
}

/**
 * The two stages, as the sets the user is choosing between.
 *
 * `forced` is everything plain `npm audit fix` refuses — major version bumps
 * and fixes a version pin excludes. They need the same flag, so they are one
 * stage, but they are listed apart in the offer: a major bump may need code
 * changes, while a pin is a choice the user already made and can unmake.
 */
export function fixStages(vulns) {
  return {
    safe: vulns.filter((v) => v.fixClass === FIX_IN_RANGE),
    breaking: vulns.filter((v) => v.fixClass === FIX_BREAKING),
    pinned: vulns.filter((v) => v.fixClass === FIX_PINNED),
    forced: vulns.filter((v) => v.fixClass === FIX_BREAKING || v.fixClass === FIX_PINNED),
  };
}
