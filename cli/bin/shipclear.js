#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import readline from 'node:readline/promises';
import { fileURLToPath } from 'node:url';
import { runGate, isEnvFile, isKeyFile } from '../lib/checks.js';
import { applyFixes, resetHistory, installHook, envExampleFrom, GITIGNORE_BLOCK, fixDependencies, fixStages } from '../lib/fix.js';
import { vulnKey, FIX_NONE } from '../lib/audit.js';
import { renderTerminal, renderMarkdown, verdictOf, VERDICT_TEXT, banner, checkLine, checksHeading } from '../lib/report.js';
import { REGISTRY } from '../lib/registry.js';
import { findSecrets, maskSecret, lineOfIndex } from '../lib/patterns.js';
import { isGitRepo, stagedFiles, stagedContent } from '../lib/git.js';
import { installBadge } from '../lib/badge.js';
import { runProbe, normalizeBase } from '../lib/probe.js';
import { loadIgnore } from '../lib/ignore.js';

const pkg = JSON.parse(
  fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), '../../package.json'), 'utf8')
);

const HELP = `
ShipClear v${pkg.version} — the last command before you launch.

Usage:
  shipclear setup          Prepare this project: .env files, .gitignore, commit guard
  shipclear scan           Quick scan for secrets in this project
  shipclear scan --staged  Scan only what's about to be committed (used by the guard)
  shipclear ship           Full safe-to-ship gate → SHIP-REPORT.md + verdict
  shipclear ship --no-fix  Same, but don't apply automatic fixes
  shipclear ship --fix-deps
                           Upgrade vulnerable dependencies that can be fixed
                           within the versions you already allow — these cannot
                           change how a package is used. Without this flag,
                           ship offers the choice when there is a terminal to
                           ask in, and changes nothing when there is not.
  shipclear ship --fix-deps=force
                           Also apply the major version bumps. These can break
                           your app, so re-test it properly afterwards.
  shipclear ship --strict  Same, but treat ANY finding as a failure (exit 1 unless
                           the verdict is CLEARED) — for CI and the README badge
  shipclear ship --probe https://your-app.com
                           Also ask your deployed site what is actually
                           reachable: open debug pages, a storage folder anyone
                           can list, missing page headers. Read-only (GET
                           only), asks you to confirm first, and only ever
                           touches the address you type. Add --yes to skip the
                           confirmation (for scripts).
  shipclear ship --fix-history
                           Also erase git history to remove a leaked secret from
                           old commits (only when nothing was ever pushed; refuses
                           if it would lose branches or stashes)
  shipclear badge          Add a self-updating "cleared to ship" badge to your
                           README, backed by a GitHub Actions run of this gate on
                           every push — so it turns red if an unchecked or failing
                           commit lands
  shipclear --version      Print the version you're running

Everything runs locally and nothing is ever uploaded. The one exception is
opt-in: --probe makes read-only requests to the single address you give it.
Docs: https://github.com/adamtimmerberg/ShipClear
`;

function cmdSetup(root) {
  const done = [];
  const warnings = [];
  const gitignorePath = path.join(root, '.gitignore');
  const gitignore = fs.existsSync(gitignorePath) ? fs.readFileSync(gitignorePath, 'utf8') : '';
  if (!gitignore.split('\n').some((l) => /^(\.env(\.\*)?|\*\.env|\.env\*)\s*$/.test(l.trim()))) {
    fs.writeFileSync(gitignorePath, gitignore + GITIGNORE_BLOCK);
    done.push('.gitignore now excludes .env files and the ShipClear report — this protects future commits; if a secret was already committed earlier, `shipclear ship` will find it');
  }
  const envPath = path.join(root, '.env');
  if (!fs.existsSync(envPath)) {
    fs.writeFileSync(envPath, '# Real values live here. This file is git-ignored — never commit it.\n');
    done.push('created .env (for real values — stays on your machine)');
  }
  if (!fs.existsSync(path.join(root, '.env.example'))) {
    // Same derivation the auto-fix uses: variable names from .env, values stripped.
    const example = envExampleFrom(envPath);
    fs.writeFileSync(path.join(root, '.env.example'), example);
    done.push(example.includes('=')
      ? 'created .env.example (your variable names, no values — safe to share)'
      : 'created .env.example (a safe-to-share template — add a line per setting as you add them to .env)');
  }
  const inGit = isGitRepo(root);
  if (inGit) {
    if (installHook(root)) {
      done.push('installed the commit guard (secrets can no longer be committed)');
    } else {
      warnings.push('this project already has a pre-commit hook, so ShipClear left it alone — your commits are NOT yet protected. Add `shipclear scan --staged` as a line in that existing hook to turn protection on.');
    }
  } else {
    warnings.push("this folder isn't set up with git yet, so ShipClear couldn't install the commit guard — the safety net that stops a secret from ever being committed. Run `git init` in this folder, then run `shipclear setup` again.");
  }

  console.log(warnings.length ? '\n  ShipClear setup finished — but read this first:' : '\n  ShipClear setup complete.');
  for (const d of done) console.log(`   ✔ ${d}`);
  if (!done.length && !warnings.length) console.log('   ✔ everything was already in place');
  for (const w of warnings) console.log(`   ⚠ ${w}`);
  // The files above sit uncommitted otherwise, and "commit" is not an
  // instruction to someone who has never run git — give the command.
  if (inGit && done.length) console.log('\n  These changes aren\'t saved into git yet — run: git add -A && git commit -m "add ShipClear protection"');
  console.log('\n  Before you launch or go public: shipclear ship\n');
}

function cmdScanStaged(root, quiet) {
  if (!isGitRepo(root)) {
    console.error('Not a git repository.');
    return 0;
  }
  const ignored = loadIgnore(root);
  const blockers = [];
  for (const rel of stagedFiles(root)) {
    // The identity guards run first and do not consult .shipclearignore.
    // A path cannot be a false positive for "is this a .env" — it either is
    // or it is not — so there is nothing here a user could need to silence,
    // and the ignore check used to sit above these: putting `.env` in
    // .shipclearignore to quiet a pattern false positive also stopped this
    // hook from blocking a staged .env. The ignore file silences content
    // pattern matching, below, which is the only thing it can be right about.
    if (isEnvFile(rel)) {
      blockers.push({ rel, reason: 'this is a .env secrets file — it must never be committed' });
      continue;
    }
    // Key files by identity too. A .p12 or .pfx is binary, so stagedContent
    // returns null and the content scan below never saw it — a private key
    // could be committed with nothing printed. A .pem was caught only if its
    // base64 body happened to match, which is a weaker test than its name.
    if (isKeyFile(rel)) {
      blockers.push({ rel, reason: 'this is a private key file — it must never be committed' });
      continue;
    }
    if (ignored(rel)) continue;
    const content = stagedContent(root, rel);
    if (content === null) continue;
    for (const hit of findSecrets(content, { includeGeneric: false })) {
      blockers.push({
        rel: `${rel}:${lineOfIndex(content, hit.index)}`,
        reason: `${hit.name} (\`${maskSecret(hit.match)}\`)`,
      });
    }
  }
  if (blockers.length === 0) {
    if (!quiet) console.log('ShipClear: staged changes are clean.');
    return 0;
  }
  console.error('\n🛑 ShipClear blocked this commit — it contains secrets:\n');
  for (const b of blockers) console.error(`   • ${b.rel} — ${b.reason}`);
  console.error('\nMove secrets to .env, restage, and commit again.');
  // Scoped deliberately. This advice used to read as "add the path and the
  // problem goes away", and for a .env it did: the path also dropped out of
  // the committed-secrets checks and this hook. It silences pattern matches
  // on code, and nothing else — say so, and say what it will not do.
  console.error('(If a line above is a confirmed false positive, add that code file to');
  console.error(' .shipclearignore — it stops ShipClear pattern-matching that file\'s contents.');
  console.error(' It will not let you commit a .env or a private key: that is never a false');
  console.error(' positive, and those are always blocked.)\n');
  return 1;
}

function cmdScan(root) {
  process.stdout.write(banner(pkg.version, { quick: true }));
  console.log(checksHeading(REGISTRY.length));
  const { findings, notes, checks } = runGate(root, {
    quick: true,
    onCheck: (r) => console.log(checkLine(r)),
  });
  const verdict = verdictOf(findings);
  console.log(renderTerminal({ findings, notes, verdict, version: pkg.version, quick: true, checks }));
  return findings.some((f) => f.severity === 'critical') ? 1 : 0;
}

// The probe reaches out to the network, which nothing else in ShipClear does.
// So it is opt-in per run, it says exactly what it will do, and it asks —
// unless the user passed --yes, or there is no terminal to ask in (a CI job),
// where it declines rather than guessing.
async function confirmProbe(url) {
  const { base, error } = normalizeBase(url);
  if (error) {
    console.error(`\n  ${error}\n`);
    return null;
  }
  if (!process.stdin.isTTY) {
    return { base, confirmed: false, why: 'there is no terminal here to confirm in — re-run it yourself, or add --yes if you are scripting this' };
  }
  console.log('');
  console.log(`  --probe will make read-only requests to ${base}:`);
  console.log('    • GET only. Nothing is written, changed or deleted.');
  console.log('    • No logins, no passwords, no attempts to get past anything.');
  console.log('    • Only that address and paths under it — nowhere else.');
  console.log('    • It checks for open debug pages, a storage folder anyone can list,');
  console.log('      and whether your home page sends the headers that protect pages.');
  console.log('  Only do this against a site you own.');
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  const answer = await rl.question(`\n  Probe ${base}? (y/N) `);
  rl.close();
  return { base, confirmed: /^y(es)?$/i.test(answer.trim()), why: 'you answered no' };
}

/**
 * Which stage of the dependency fix the flags asked for.
 *   'ask'   — no flag: offer the choice if there is a terminal to offer in
 *   'safe'  — --fix-deps: in-range upgrades only
 *   'force' — --fix-deps=force: also the major version bumps
 */
function depFixMode(args) {
  const flag = args.find((a) => a === '--fix-deps' || a.startsWith('--fix-deps='));
  if (!flag) return 'ask';
  const value = flag.includes('=') ? flag.slice(flag.indexOf('=') + 1).toLowerCase() : 'safe';
  if (value === 'force') return 'force';
  if (value === 'safe' || value === '') return 'safe';
  return 'invalid';
}

/** `tar-fs 2.1.1 → 2.1.3 (high)` */
const depLine = (v) =>
  `${v.package}${v.installed ? ` ${v.installed}` : ''}${v.fixVersion ? ` → ${v.fixVersion}` : ''}`
  + ` (${v.npmSeverity}${v.dev ? ', dev only' : ''})`;

/**
 * Offer the staged dependency fix.
 *
 * Same contract as --probe, for the same reason: this changes something
 * outside ShipClear's own output, so it is never reached by accident. The
 * safe stage is pre-selected because it cannot break the app — a user who
 * presses Enter gets the thing that is always correct to do. The breaking
 * stage names the majors before it is chosen, never after.
 *
 * With no terminal — a CI job, or an AI assistant invoking the gate as a
 * tool — it mutates nothing and reports the flags instead. That is what
 * makes the same command safe for both audiences: the distinction is about
 * consequences, not about who is typing.
 */
async function offerDepFix(vulns) {
  const { safe, breaking, pinned, forced } = fixStages(vulns);
  if (!safe.length && !forced.length) return { stage: null };
  if (!process.stdin.isTTY) {
    const forcedWhy = [
      breaking.length ? `${breaking.length} needing a major version bump` : null,
      pinned.length ? `${pinned.length} blocked by a version pin` : null,
    ].filter(Boolean).join(' and ');
    const flags = [
      safe.length ? `\`npx shipclear ship --fix-deps\` applies the ${safe.length} safe one${safe.length === 1 ? '' : 's'}` : null,
      forced.length ? `\`npx shipclear ship --fix-deps=force\` also applies the ${forcedWhy}` : null,
    ].filter(Boolean);
    return { stage: null, why: `there is no terminal here to ask in, so nothing was changed. ${flags.join('; ')}.` };
  }

  console.log('');
  console.log(`  ${safe.length + forced.length} vulnerable ${safe.length + forced.length === 1 ? 'package has' : 'packages have'} a fix available.`);
  console.log('');
  let n = 1;
  const choices = {};
  if (safe.length) {
    choices[String(n)] = 'safe';
    console.log(`    ${n++}) Safe fixes only — ${safe.length} package${safe.length === 1 ? '' : 's'}`);
    for (const v of safe.slice(0, 8)) console.log(`       ${depLine(v)}`);
    if (safe.length > 8) console.log(`       …and ${safe.length - 8} more`);
    console.log('       Within the versions you already allow — this cannot change how any');
    console.log('       package is used. Re-test afterwards anyway; it is still a change.');
    console.log('');
  }
  if (forced.length) {
    choices[String(n)] = 'force';
    console.log(`    ${n++}) ${safe.length ? 'Also the ' : 'The '}${forced.length} npm will not apply on its own — ${safe.length ? 'and ' : ''}your call`);
    // Listed apart because the decision differs. A major bump may need code
    // changes; a pin is something the user chose and can unchoose.
    for (const v of breaking.slice(0, 6)) console.log(`       ${depLine(v)}  ← MAJOR, may require changes to your code`);
    if (breaking.length > 6) console.log(`       …and ${breaking.length - 6} more major bumps`);
    for (const v of pinned.slice(0, 6)) console.log(`       ${depLine(v)}  ← not a major bump; your package.json pin excludes it`);
    if (pinned.length > 6) console.log(`       …and ${pinned.length - 6} more blocked by a pin`);
    if (breaking.length) {
      console.log('       A major version can change how a package is used, so this can break');
      console.log('       your app. Re-test it properly: run it, and use the features that');
      console.log('       depend on these packages.');
    }
    if (pinned.length) {
      console.log('       The pinned ones are small version steps that npm refuses only because');
      console.log('       your package.json asks for a version that excludes them. Taking the fix');
      console.log('       overrides that pin.');
    }
    // Said at the moment of the decision, because it is the part people do
    // not expect: --force rewrites package.json as well as the lockfile, and
    // package.json is a file you commit.
    console.log('       This rewrites package.json as well as package-lock.json — package.json is');
    console.log('       a file you commit, so the new versions will show up in your next diff.');
    console.log('');
  }
  choices[String(n)] = null;
  console.log(`    ${n}) Fix nothing for now`);
  // The default is the stage that cannot break anything. If there is no safe
  // stage at all, the default is to do nothing — a bare Enter must never
  // reach a forced major upgrade.
  const fallback = safe.length ? '1' : String(n);
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  const answer = await rl.question(`\n  Choose [${fallback}]: `);
  rl.close();
  const picked = answer.trim() || fallback;
  if (!(picked in choices)) return { stage: null, why: `"${answer.trim()}" is not one of the options, so nothing was changed.` };
  return { stage: choices[picked] };
}

/**
 * Run the chosen stage and fold the result into the findings, the same way
 * applyFixes does — a vulnerability that is genuinely gone is marked
 * resolved so the verdict reflects the repo as it now is.
 */
function applyDepFix(root, lockDirs, findings, fixes, notes, force) {
  const { applied, fixedKeys, introduced, failed } = fixDependencies(root, lockDirs, { force });
  const gone = new Set(fixedKeys);
  for (const f of findings) {
    if (f.id === 'dependency-vulns' && f.vuln && gone.has(vulnKey(f.vuln))) f.resolved = true;
  }
  if (applied.length) {
    fixes.push(`Upgraded ${applied.length} vulnerable package${applied.length === 1 ? '' : 's'}: ${applied.join(', ')}.`
      + ` Re-test your app${force ? ' properly — a major version bump can change how a package is used' : ''}.`);
    // The aggregate "fixes are available" finding is only resolved when
    // nothing fixable is left, so a half-applied stage still says so.
    const stillFixable = findings.some((f) => f.id === 'dependency-vulns' && !f.resolved && f.vuln && f.vuln.fixClass !== FIX_NONE);
    if (!stillFixable) {
      for (const f of findings) if (f.id === 'dependency-fix-available') f.resolved = true;
    }
  } else if (!failed.length) {
    // Two very different situations, and saying the wrong one is how a user
    // concludes the tool is broken: there was nothing in this stage to apply,
    // or there was and npm refused it.
    const { safe, forced } = fixStages(
      findings.filter((f) => f.id === 'dependency-vulns' && !f.resolved && f.vuln).map((f) => f.vuln)
    );
    if (!force && !safe.length && forced.length) {
      notes.push(`--fix-deps applies only the upgrades npm can make within the versions you already allow, and there are none here. The ${forced.length} remaining need \`npx shipclear ship --fix-deps=force\` — see the "Dependencies" section of SHIP-REPORT.md for what each one would change.`);
    } else {
      notes.push('The dependency fix ran but changed nothing — npm could not apply the upgrades it had offered. Run `npm audit` to see where you stand.');
    }
  }
  for (const line of introduced) notes.push(`Heads up: ${line}. The upgrade closed one hole and opened another — it is in the Dependencies section of SHIP-REPORT.md.`);
  for (const line of failed) notes.push(`Dependency fix: ${line}`);
}

async function cmdShip(root, { fix = true, fixHistory = false, strict = false, probeUrl = null, assumeYes = false, depFix = 'ask' } = {}) {
  // Printed as each check finishes rather than collected and dumped at the
  // end: on a large repo the history scan and `npm audit` take real seconds,
  // and a frozen terminal is the one state that makes people kill the run.
  // Nothing here is paced — on a small project the whole list lands at once.
  process.stdout.write(banner(pkg.version));
  console.log(checksHeading(REGISTRY.length));
  let { findings, notes, checks } = runGate(root, { onCheck: (r) => console.log(checkLine(r)) });
  const fixes = fix ? applyFixes(root, findings) : [];

  // The dependency fix runs before --fix-history, so that upgrades do not
  // sit in the way of the reset: resetHistory refuses while other findings
  // are open, and a vulnerable package is one of them.
  //
  // --no-fix suppresses the offer entirely. Someone who passed it is asking
  // ShipClear not to touch their project, and a lockfile rewrite is the
  // largest touch it has.
  {
    const vulns = findings.filter((f) => f.id === 'dependency-vulns' && !f.resolved && f.vuln).map((f) => f.vuln);
    const lockDirs = [...new Set(vulns.map((v) => path.posix.dirname(v.lockfile)).map((d) => (d === '.' ? '' : d)))];
    if (!fix) {
      if (vulns.some((v) => v.fixClass !== FIX_NONE)) {
        notes.push('--no-fix: the dependency upgrades were not offered. `npx shipclear ship --fix-deps` applies the safe ones when you want them.');
      }
    } else if (depFix === 'invalid') {
      notes.push('--fix-deps was not applied: the only values are `--fix-deps` (safe upgrades) and `--fix-deps=force` (also major version bumps).');
    } else if (vulns.length) {
      let stage = depFix === 'ask' ? null : depFix;
      if (depFix === 'ask') {
        const decision = await offerDepFix(vulns);
        stage = decision.stage;
        if (!stage && decision.why) notes.push(`Dependency upgrades: ${decision.why}`);
      }
      if (stage) applyDepFix(root, lockDirs, findings, fixes, notes, stage === 'force');
    } else if (depFix !== 'ask') {
      notes.push('--fix-deps was not applied: there are no vulnerable dependencies to upgrade.');
    }
  }

  if (fixHistory) {
    const { done, refused } = resetHistory(root, findings);
    if (done) {
      fixes.push(done);
      // History is gone — re-run the gate so the verdict reflects the
      // repo as it now is, not as it was before the reset. No onCheck: the
      // progress lines were printed by the first run and repeating them
      // would read as the gate having run twice for no reason.
      ({ findings, notes, checks } = runGate(root));
    } else {
      notes.push(`--fix-history was not applied: ${refused}`);
    }
  }

  if (probeUrl) {
    const decision = await confirmProbe(probeUrl);
    if (decision === null) {
      notes.push('--probe was not run: that address could not be read.');
    } else if (!decision.confirmed && !assumeYes) {
      notes.push(`--probe was not run: ${decision.why}. Everything above is from your files alone.`);
    } else {
      const probed = await runProbe(decision.base, findings);
      findings.push(...probed.findings);
      notes.push(...probed.notes);
    }
  }

  const verdict = verdictOf(findings);
  // Strict mode exists for the README badge and CI: a badge may only be
  // green on a full CLEARED, so "SHIP WITH FIXES" — which exits 0 normally,
  // because a human can read it and decide — has to fail here.
  if (strict && verdict !== 'CLEARED') {
    notes.push('--strict: failing because the verdict is not CLEARED. Fix the findings above; a ShipClear badge stays red until they are gone.');
  }
  const result = { findings, notes, verdict, fixes, version: pkg.version, checks };
  fs.writeFileSync(path.join(root, 'SHIP-REPORT.md'), renderMarkdown(result));
  console.log(renderTerminal(result));
  if (strict) return verdict === 'CLEARED' ? 0 : 1;
  return verdict === 'DO_NOT_SHIP' ? 1 : 0;
}

function cmdBadge(root) {
  if (!isGitRepo(root)) {
    console.error("\n  This folder isn't set up with git yet, so there's no GitHub repo for a badge to report on.");
    console.error('  Run `git init` here, push the project to GitHub, then run `shipclear badge` again.\n');
    return 1;
  }
  const result = installBadge(root);
  if (!result.ok) {
    console.error(`\n  ShipClear can't add the badge yet: ${result.reason}\n`);
    return 1;
  }
  console.log('\n  ShipClear badge installed.');
  for (const d of result.done) console.log(`   ✔ ${d}`);
  for (const w of result.warnings) console.log(`   ⚠ ${w}`);
  console.log('\n  Commit and push both files to switch it on:');
  console.log('    git add -A && git commit -m "add ShipClear badge" && git push');
  // The badge reads "no status" until the workflow has run once. Saying so
  // here stops that grey badge from looking like a broken install.
  console.log(`\n  It shows "no status" until that first push runs the workflow — grey because`);
  console.log('  nothing has been checked yet, which is the honest answer at that point.');
  console.log(`  Then it tracks the \`${result.branch}\` branch: green while every pushed commit`);
  console.log('  clears this gate, red the moment one does not.\n');
  return 0;
}

/** Value of a `--flag value` or `--flag=value` argument, or null. */
function flagValue(argv, flag) {
  const inline = argv.find((a) => a.startsWith(`${flag}=`));
  if (inline) return inline.slice(flag.length + 1) || null;
  const i = argv.indexOf(flag);
  if (i === -1) return null;
  const next = argv[i + 1];
  return next && !next.startsWith('-') ? next : null;
}

const args = process.argv.slice(2);
const cmd = args[0];
const root = process.cwd();

/**
 * The scan root is simply the working directory, so `shipclear` in the wrong
 * terminal tab points the whole gate at a home directory. That is not a
 * marginal mistake: a real run of this produced 34,330 findings, 99.4% of them
 * from `.cache`, `.claude` and `.hermes` — other people's vendored source —
 * and a 14.5 MB report whose verdict said DO NOT SHIP about nothing at all.
 *
 * SKIP_DIRS in lib/scan.js now drops those directories, but the honest fix is
 * to refuse the root outright: a home directory is not a project, and no
 * useful scan starts there.
 */
function refuseHomeDirectory(scanRoot) {
  const home = path.resolve(os.homedir());
  if (path.resolve(scanRoot) !== home) return false;
  console.error(`
  ShipClear is pointed at your home directory (${home}).

  That is almost always a wrong turn in the terminal rather than what you
  meant: a home directory holds package caches and other tools' state, not
  one project, so the scan would spend its time on vendored source that is
  not yours and report problems you cannot fix.

  Run it from inside the project you are shipping instead:

      cd ~/your-project
      shipclear ${cmd || 'ship'}
`);
  return true;
}

let exitCode = 0;
try {
  if (['scan', 'ship', 'setup', 'badge'].includes(cmd) && refuseHomeDirectory(root)) {
    process.exit(1);
  }
  switch (cmd) {
    case 'setup':
      cmdSetup(root);
      break;
    case 'scan':
      exitCode = args.includes('--staged')
        ? cmdScanStaged(root, args.includes('--quiet'))
        : cmdScan(root);
      break;
    case 'ship': {
      const fixHistory = args.includes('--fix-history');
      // A history reset needs .gitignore in place first so the fresh commit
      // doesn't re-add .env — so --fix-history implies the additive fixes.
      exitCode = await cmdShip(root, {
        fix: !args.includes('--no-fix') || fixHistory,
        fixHistory,
        strict: args.includes('--strict'),
        probeUrl: flagValue(args, '--probe'),
        assumeYes: args.includes('--yes'),
        depFix: depFixMode(args),
      });
      break;
    }
    case 'badge':
      exitCode = cmdBadge(root);
      break;
    case '--version':
    case '-v':
      console.log(pkg.version);
      break;
    default:
      console.log(HELP);
      if (cmd && cmd !== 'help' && cmd !== '--help' && cmd !== '-h') {
        console.error(`Unknown command: ${cmd}`);
        exitCode = 1;
      }
  }
} catch (err) {
  // A raw stack trace here is exactly the wrong first impression for a
  // tool whose whole promise is "no security background needed" — this is
  // the difference between an unreadable crash (permission errors on
  // sandboxed/cloud IDEs are common) and a plain-English explanation.
  console.error(`\n  ShipClear hit an unexpected problem: ${err.message}`);
  console.error('  If this keeps happening, please report it: https://github.com/adamtimmerberg/ShipClear/issues\n');
  exitCode = 1;
}
process.exit(exitCode);
