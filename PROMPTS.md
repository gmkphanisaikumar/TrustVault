# PROMPTS.md

## How I used AI

- **Antigravity agent (Gemini):** wrote all the code, one stage at a time.
- **Claude (Anthropic chat assistant):** I used it to design the stage prompts, review each plan the agent produced before I approved it, and check the agent's output. It never touched my repo. Stage 10 and the deployment were reviewed in a second Claude session; I pasted that session's notes into my main review and kept only what matched my commits.
- **Process:** one stage = one prompt = one commit. For each stage the agent gave a plan first. I sent the plan to Claude, applied the amendments, approved it, then verified the result myself with `Select-String`, `git diff --stat` and my own `npm test` run in a fresh shell.
- **Honesty note:** I wrote this file after the build, reconstructing it from my commit history and review conversations. Each entry says who caught the problem: me, Claude, or a test.

## Where the AI was wrong, and what I did

### 1. Scope creep: an admin role (Claude's mistake)
- **Asked:** how to read "owner or an admin" in the brief.
- **Wrong:** Claude added a full admin role, seeded admin account and admin content access, and built on it for two replies. The brief never required it.
- **Caught by:** me, by re-reading my own instructions.
- **Did:** removed admin and all roles. The model is owner-only, so there is no all-powerful account to attack (stated in THREATS.md).

### 2. I pasted the wrong prompt
- **What happened:** I gave Antigravity the whole-project brief instead of the Stage 1 prompt. It planned the entire project. Claude first blamed the agent for ignoring "build only Stage 1", which was unfair because the agent never saw that line.
- **Did:** I told Claude what I had pasted, deleted the stray plan file, committed BRIEF.md myself first, then ran Stage 1 properly.

### 3. Antigravity 503 error
- Model capacity error (`MODEL_CAPACITY_EXHAUSTED`) on the first attempt. Not an AI mistake. [FILL: what you did, e.g. "I waited about a minute, as the retry delay said, and resent the same prompt" or "I switched to model X"]

### 4. Contradictions in my own brief
- **Wrong:** BRIEF.md said `SHA-256(prev_hash + fields)` while my hash rules said a JSON array. It had `seq` as a database sequence (rolled-back transactions leave gaps, which breaks gap detection) and no data model, which is why the agent's first plan invented `document_shares` and `filename`.
- **Caught by:** Claude, reviewing the brief and the plan.
- **Did:** fixed the brief before building on it: JSON-array hash, app-computed `seq` under the lock, exact table and column names.

### 5. Stage 1: tests that could wipe a database, and unverified claims
- **Wrong:** the test setup ran `DROP SCHEMA public CASCADE` with no safety check. The agent also described the schema as finished when no test had ever run (no Postgres was installed).
- **Did:** installed Postgres myself and ran `npm test` (3 tests passed, no skips). Added a guard (test URL must differ from `DATABASE_URL` and contain "test"). The guard was first written inline in one test file, so I had it moved into `tests/helpers/db.js` with a test of its own. I confirmed with `Select-String` that the migration advisory lock uses one dedicated client from `pool.connect()`.

### 6. Stage 2 audit log: plan gaps
- **Wrong:** the plan was sound but timestamps were generated before the lock (so they could be out of order against `seq`), the isolation-level assumption was unstated, `record()` accepted any action string and any `details` value, and an empty log passed verification silently.
- **Caught by:** Claude on plan review.
- **Did:** required an action whitelist, a `details` type check, an entry count in the CLI output, and tests for each, including an honest "known limit" test that deleting the last row is not detected. The agent also changed `npm test` to `--test-concurrency=1` unasked; I checked why (shared test database) and kept it.

### 7. Stage 3 auth: privacy and ordering
- **Wrong:** signup stored the email in the permanent audit log, and the audit entry commits before the session is issued (a failed session save leaves an entry with no session).
- **Did:** signup logs `{}`. The ordering is documented as a deliberate, safer-direction choice. I told the agent not to use the deprecated `csurf` and to explain its choice; it picked `csrf-sync` and `bcryptjs` (no native build on Windows). I verified cookie flags, pool release and the dummy-hash timing path with `Select-String`.

### 8. Stage 4 authorisation: vague answer, then an untested path
- **Wrong:** asked how a future route could be stopped from forgetting `authorize()`, the agent answered "keep a clean pattern". It added a `denyAndLogFn` override that could silently disable denial logging. Later, reading grep output (not the tests) showed there was no `COMMIT` on the success path of the wrapper, because only failure paths had been tested.
- **Did:** required a concrete `withAuthorizedDocument` wrapper that owns BEGIN, COMMIT, ROLLBACK and release, with a route registry. Required the wrapper to commit before sending any response, and added success-path and COMMIT-failure tests.

### 9. Stage 5 upload: several traps
- **Wrong:** a CSRF exemption by path prefix would have switched off CSRF for later routes; `path.basename` doesn't split backslashes on Linux; a share-button hint that logged denials would have flooded the permanent audit log; 10 MB x 60 uploads per window could fill a small database; the plan ignored multer's latin1 decoding of Unicode filenames.
- **Caught by:** Claude on plan review.
- **Did:** exact method-and-path CSRF exemption, explicit `/` and `\` handling plus bidi stripping, hints that call `authorize()` directly and never log, a separate per-user upload limit, `Cache-Control: no-store`.

### 10. Fail-open defaults, and "all green" that wasn't
- **Wrong:** the CSRF and limiter middleware silently defaulted to a no-op when missing. I caught that in the grep output. After the agent gated test overrides on `NODE_ENV === 'test'`, **my own plain `npm test` failed 3 tests** while the agent reported all green (it had run with `NODE_ENV=test` set).
- **Did:** made the middleware required (throws at startup), set `NODE_ENV='test'` inside the test helper, and re-ran from a fresh shell. This is why I demanded full real output from then on.

### 11. Stage 6 share: a race that tests would not show
- **Wrong:** read-then-upsert meant two identical submissions could both write an audit entry for one effective action. A revoke of a missing grant returned 404, which would blur denial and "no such grant".
- **Caught by:** Claude on plan review.
- **Did:** `SELECT ... FOR UPDATE` on the document row inside the transaction, a concurrent-submit test, 404 reserved for denial only, and a visible "already shared" notice.

### 12. Stage 7 view/download: behaviours the tests didn't show
- **Wrong:** HEAD would have logged a `view` entry for a response with no body; ETag could return a 304 plus a log entry for bytes never sent; the agent asserted the `sandbox` CSP "blocks Chrome's PDF viewer" with no browser to test it.
- **Did:** explicit 405 HEAD handlers, ETag off, per-user download limiter, and I tested the PDF myself on the live Render site: it renders. The real finding is different: Chrome's built-in PDF toolbar shows a Save button to a user who was granted view. That is a browser limit, not a code bug. Without the owner's permission nothing is served, and the server still refuses `/download` for view-only users with a 404 and logs `access_denied`. It's documented in the known limits.
- I also checked the Stage 7 commit message against `git ls-files`, saw it overclaimed (it said share/revoke too), and amended it before pushing.

### 13. Stage 8 audit pages
- **Wrong:** the plan showed raw user UUIDs the owner couldn't interpret, accepted an unbounded `limit`, and (Claude's own assumption) expected failed logins to appear in "My activity", but they have a null actor.
- **Did:** actor labels relative to the viewer, cursor pagination with a validated cap, a page note that failed logins aren't listed, and a required limiter on `/audit/verify` because it scans the whole table.

### 14. Bugs my Stage 9 suite found
- **Uppercase UUID:** the validator accepted uppercase, Postgres stored lowercase, and the hash used the raw string, so `verifyChain()` would break. I predicted it from the code, the test confirmed it, and the agent stopped and asked before fixing. Fix: validate, then lowercase, inside `record()`.
- **CSRF stack trace:** Express's default error handler leaked a stack trace on a 403. Fix: a generic final error handler, with tests that no response contains stack text.

### 15. After launch: `GET /` and email characters
- **Wrong:** `GET /` was a debug stub that printed the signed-in email as unescaped text and gave no links. I found it on the live site. The agent's replacement email regex also contradicted itself (it allowed `'`).
- **Did:** `/` now redirects to `/documents`. I rejected the new regex, kept the old one and asked for an explicit deny list (`< > " ' & \` and control characters), applied to both signup and share. Committed as separate commits (`f474dc4`, `3f5291d`).

### 16. Verification claims that were wrong
- The agent reported "0 matches" for a dangerous-pattern search. The command couldn't have found anything (non-recursive PowerShell glob, narrow pattern, backtick escaping). A correct recursive search was clean.
- The agent reported 8 `<%-` usages after the header change; I counted 12 myself (all partial includes).
- Claude also gave me a PowerShell command with bad quote escaping that errored; I fixed it with single quotes.

### 17. Styling and header email
- Styling was a "styling only" task, so I asked for `git diff --stat` to confirm no logic files changed (none did), and checked `git status` because untracked files don't show in that command. I wanted to show the signed-in user, and Claude recommended showing the email rather than a separate username (no new field, no new attack surface).

### 18. Recurring problem: summaries instead of evidence
The agent often condensed output ("10/10 pass") or described checks it hadn't shown. From Stage 4 on I required full real `npm test` output from a fresh shell and verified claims with `Select-String`, `git status` and `git log`.

## Stage 10 and deployment

### Agent problems (Antigravity)
- **Clean-clone check ran on an old commit.** The agent said its clone predated the Stage 10 commits. It showed 78 tests against 81 in my repo and never ran `npm start` or `/health`, so it had not tested Stage 10. I noticed from its own note and had it rerun after the push.
- **Secrets scan was too narrow.** It checked only for `.env` and private-key headers. I widened it to connection strings and session secrets. Only placeholders and test fixtures were found.
- **A fresh checkout couldn't run the tests.** Nine test files failed with `TEST_DATABASE_URL is required`; after copying `.env.example` they failed with a password error (28P01). The README didn't say tests need a local Postgres, a separate test database and a password in both URLs. [FILL: confirm you added this to the README]
- **Summary omitted something that already existed.** It left out automatic migrations at startup; a grep showed they were already in `server.js`.

### Deployment problems
- **SSL error locally.** `db.js` turns TLS on whenever `NODE_ENV=production`, so production mode against my local Postgres failed with "does not support SSL". I tested in dev mode instead. TLS uses `rejectUnauthorized: false`; I documented it as a known limit (THREATS.md limit 22).
- **Push failure.** `git push` failed once with "Could not resolve host: github.com" and worked on retry.
- **Folder lock.** Deleting the clone failed because my shell was inside it; changing directory fixed it.
- **Live checks on Render.** `/health` returned ok with the database connected, plain HTTP redirected (301) to HTTPS, and the session cookie had `HttpOnly; Secure; SameSite=Lax`.
- **Live X-Forwarded-For test.** Locally, rotating the header bypasses the per-IP login limiter (my test proves this). On Render, 10 bad logins returned 401 and the 11th and 12th returned 429, so the bypass did not work behind Render's proxy. THREATS.md limit 6 records both results.
- **Free database expiry.** Render's free database lasts 30 days. [FILL: real expiry date, or "I moved to X"]. The README states the date.

### Reviewer (Claude) mistakes in that session
- Its first Stage 10 prompt drifted from my BRIEF (it left out DEV_NOTES.md and automatic migrations). I pasted the original format and it rewrote the prompt.
- It assumed Postgres version 17; I have 16, so a command failed.
- Its production-mode `npm start` test was flawed: a copied `.env` still supplied `SESSION_SECRET`. A rerun with `.env` renamed refused to start, as it should.
- A placeholder (`YOURPASSWORD`) stayed in my shell's `DATABASE_URL` and caused a password error; a script with `YOUR-APP` left in returned a 404.
- It printed a generated secret and repeated my database password in chat. [FILL: "I rotated the database password and SESSION_SECRET afterwards" if you did, otherwise delete this line and do it now]
- It stated guesses as likely facts (why my hand-edited `.env` failed; that the server "had already stopped"). I treated those as unverified.
- It said Singapore was closest to Hyderabad; I am in Guntur.

## Mistakes by the reviewing assistant (Claude) in the main session
- Added the unrequested admin scope, then unfairly blamed the agent for my wrong paste.
- Assumed failed logins would show in "My activity".
- Gave a PowerShell command with broken quoting.
- Early prompts were less precise than they should have been, which cost follow-up rounds.

## What I verified myself
- Two-user flow on the live Render site: [FILL: list only the checks you actually ran: stranger gets 404, view-only user cannot download, revoke is immediate on the same session]
- `/audit/verify` on the live site returned [FILL: ok: true and the count, or delete this line].
- Secrets scan: `.env` was never tracked and never in history; only placeholder URLs appear.
- I confirmed the PDF renders in Chrome on the live site.
- Part of the build (Stage 10 and the deployment) was reviewed in a separate Claude session. I checked its results with `Select-String` and `git log` rather than trusting its summaries.

## What I would do differently
Run `npm test` myself after every stage from the start, require full output instead of summaries, and write PROMPTS.md as I went.