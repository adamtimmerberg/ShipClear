---
description: Run the full ShipClear gate — deterministic scan plus semantic security review — and deliver a plain-English safe-to-ship verdict.
---

<!-- GENERATED from core/gate-checklist.md by scripts/build-adapters.mjs. Do not edit by hand — edit the core file and run `npm run build:adapters`. -->

# Safe to ship?

The user wants to know whether this project is safe to deploy or share publicly. Run the complete ShipClear gate.

## How to run the gate

1. Run the deterministic scan: `npx --yes shipclear ship` (it writes `SHIP-REPORT.md` and applies safe fixes automatically).
2. Read `SHIP-REPORT.md` and walk the user through each finding in plain English.
   - **Never run `shipclear ship --fix-history` on the user's behalf.** It erases git history. If a finding recommends it, explain what it does, confirm the other findings are fixed first, and let the user run it — or run it only after they explicitly say to.
   - **Never run `shipclear ship --probe <url>` unless the user asks for it and names the address.** It makes real (read-only) requests to a live site. Deciding which site may be contacted is the user's, not yours. You may *tell* them it exists — it confirms findings a file-based scan cannot see, like a storage folder anyone can list — and let them run it.
   - **Dependency upgrades: fix the safe ones, then ask about the rest.** The "Dependencies" section of `SHIP-REPORT.md` lists every vulnerable package in four groups. Work them in this order:
     1. **Run `npx shipclear ship --fix-deps` yourself.** It applies only upgrades that stay inside the version ranges the project already declares, so it cannot change how any package is used. No need to ask first; say what it upgraded afterwards.
     2. **For the "major version bump" and "blocked by a version pin" groups, ask the user before touching anything.** These need `--fix-deps=force`, which rewrites `package.json` as well as the lockfile and **can stop a working app from working**. Ask in plain language, with no jargon: name the packages, say what each fixes, and say plainly that applying them might break something and that you will fix it if it does. Assume no technical background — do not say "semver major", "transitive", or "breaking change" without explaining it in ordinary words. Wait for a clear yes.
     3. **Only after they say yes, run `npx shipclear ship --fix-deps=force`.**
     4. **Then check the app still works** — run its tests if it has them, start it if you can, and look at whatever the upgraded packages are used for. **If the upgrade broke something, fix it.** That is the promise you made when you asked; a major upgrade changing an API is the expected case, not a surprise, and repairing the call sites is your job.
     5. **Finish with a plain-English summary of everything that changed**: which packages moved and to which version, what that protected them from, which files you edited to keep the app working, and anything you could not fix. Write it for someone with no technical background — short sentences, no jargon, and say clearly whether they still need to do anything themselves.
     If the user says no, leave those packages alone and say which ones are still open, without pressing. "No fix published yet" is a fifth group with nothing to run: tell them it will keep appearing on every run until a fix exists, and that this is deliberate.
3. Perform the semantic checks below yourself — these need code understanding and are your responsibility:

1. **Hidden accounts:** search for any route, seed, migration, or conditional that grants access via a fixed credential, magic string, or special email — including ones the AI itself created during this project. Check `.shipclear/test-accounts.json` and confirm every listed credential is absent from code and the production database plan.
2. **Auth and ownership:** enumerate every route/endpoint; confirm each one either requires authentication or is intentionally public (list the public ones). For every authenticated resource access, confirm the code checks the resource *belongs to the requester* — an ID in a URL or request body must never be enough on its own.
3. **Database exposure:** review Firebase rules / Supabase RLS / equivalent for world-readable or world-writable access. Deny-by-default expected.
4. **Client-side leakage:** confirm no server secret is imported, bundled, or rendered into anything delivered to the browser.
5. **Input handling:** user input reaching SQL/NoSQL/shell must be parameterized; user content rendered into HTML must be escaped or sanitized; file uploads must validate type and enforce a size limit.
6. **Server-side trust:** anything with consequences must be computed or verified server-side — prices and entitlements (never trust totals from the client), roles and privileged fields (no mass-assignment of `role`/`isAdmin` from request bodies), and incoming webhooks (verify the signature before processing).
7. **Session and abuse surface:** session tokens in httpOnly cookies rather than localStorage; rate limiting (or provider-equivalent) on login, signup, and password-reset endpoints.
8. **Debug surface:** look for debug endpoints, verbose stack traces returned to users, `console.log` of sensitive values, and permissive CORS on authenticated APIs.
9. **AI surface** (when the app itself calls LLMs or runs agents/MCP tools): treat user input and any external content entering prompts as untrusted; never execute, render as HTML, or write to the database unvalidated model output; give agent/MCP tools the narrowest permissions that work, and keep agents away from production resources during testing.
10. **Credentials actually in use:** every password, key and token in the live config differs from the value in the example/sample config and from the service's documented default. The app refuses to start in production if a placeholder remains.
11. **File and object storage:** no bucket or container is publicly readable; nothing anonymous can **list** its contents. Confirm with a request to the bucket root, not just by reading config.
12. **Proxy and ingress:** no public route forwards wholesale into a backing service (database, object store, queue, admin UI); routes are narrowed to the paths actually needed.
13. **Outbound fetches:** if the server fetches URLs supplied by users (import-from-URL, link previews, webhooks, avatars), internal and cloud-metadata addresses are refused — and re-checked after every redirect.
14. **Header coverage:** security headers apply to the responses that serve HTML, not only to the API.
**Then, once the fourteen above are worked through — report merge:** append semantic findings to `SHIP-REPORT.md` in the same *What / Why / Fix* format, then restate the final verdict — a semantic critical downgrades the overall verdict to DO NOT SHIP.

This step is deliberately outside the numbered list. The list's length is the number the CLI tells the user is still outstanding, and bookkeeping is not an outstanding security question — counting it made `shipclear ship` report 15 when 14 was the honest answer. Keep these fourteen in sync with `SEMANTIC_CHECKS` in `cli/lib/report.js`; nothing checks it for you.

## Verdict rules

- Any **critical** finding → 🛑 **DO NOT SHIP**
- Any **high** or **medium** finding (no criticals) → 🟡 **SHIP WITH FIXES**
- Only low/info notes → ✅ **CLEARED TO SHIP**

A false ✅ is the worst possible outcome and always takes priority over false-positive comfort.

Finish by telling the user the final verdict in one clear sentence, and exactly what stands between them and ✅ if they are not there yet.
