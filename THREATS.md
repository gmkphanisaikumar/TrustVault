# TrustVault Threat Model & Security Verification

No admin role exists by design, so there is no all-powerful account to attack.

Every row below names the attack, the defence, the code that enforces it, and the automated test that proves it. Run `npm test` to execute all of them. A test in `tests/security.test.js` checks that every test name cited here exists in the test files.

## G1: No Unauthorised Access, Ever

| Attack | How the App Stops It | File & Function | Proving Test |
| --- | --- | --- | --- |
| ID guessing / random UUID / malformed UUID | `withAuthorizedDocument` validates UUIDs and calls `authorize()` on every `/documents/:id*` route; returns an identical `404` + `access_denied`. | `src/authz.js`: `authorize`, `withAuthorizedDocument`, `sendNotFound` | `G1: stranger gets identical 404 across missing, deleted, malformed, and forbidden IDs` |
| Forgotten authorisation check on a route | Every `/documents/:id*` route must be registered through `withAuthorizedDocument`; a test enumerates real routes and fails otherwise. | `src/authz.js`: `getAuthorizedRouteRegistry` | `Route coverage: all /documents/:id* routes use withAuthorizedDocument and public routes are allowlisted` |
| Full permission matrix (owner, view grantee, download grantee, stranger, missing, malformed, deleted) against all six actions | One SQL query reads document and permission together; ownership is checked before any permission row; unknown actions are denied. | `src/authz.js`: `authorize` | `enforces the full 7x6 authorisation matrix` |
| Unauthenticated access to protected routes | `requireLogin` checks `req.session.userId` + a live `users` lookup and redirects to `/login`. | `src/middleware/auth.js`: `requireLogin` | `G1: unauthenticated requests to all protected routes redirect to /login` |
| Session of a deleted user keeps working | `requireLogin` looks the user up on every request; a missing row destroys the session. | `src/middleware/auth.js`: `requireLogin` | `rejects an old session when the user row has been deleted` |
| Path/query tricks (trailing slash, double encoding, whitespace, uppercase UUID) | Strict UUID regex in `isValidUuid()`; non-matching routes hit `sendNotFound`. | `src/authz.js`: `isValidUuid`, `sendNotFound` | `G1: path and query tricks cannot bypass authorization` |
| Method override (`X-HTTP-Method-Override`, `?_method=`) and `HEAD` | No method-override middleware is installed; explicit `router.head` handlers return `405 Allow: GET` without touching any document. | `src/routes/documents.js`: `router.head` | `G1: method override and HEAD requests cannot bypass authorization` |
| Cookie tampering, session fixation, replay of a cookie after logout | `express-session` verifies the signed cookie; `POST /login` regenerates the session; logout destroys the server-side session. | `src/routes/auth.js`: `POST /login`, `POST /logout` | `G1: session fixation is prevented and tampered/logged-out cookies are rejected` |
| Cross-Site Request Forgery | `csrf-sync` validates `_csrf` on every `POST` (for `POST /documents`, after `multer` parses the body). Only the exact `POST /documents` is exempt from the global check. | `src/app.js`: `csrfSynchronisedProtection` | `G1: CSRF-less POSTs are rejected with 403 on all state-changing routes` |
| CSRF check missing because middleware was left out of a router | Routers throw at creation if CSRF or a rate limiter is not supplied (fail closed, no silent no-op). | `src/routes/documents.js`: `createDocumentsRouter` | `throws when creating documents router without csrfProtection` |
| Reading another user's document audit log | `GET /documents/:id/audit` goes through `withAuthorizedDocument('read_audit')`; owner only. Strangers and grantees get the identical 404. | `src/routes/documents.js`: audit route | `G1: stranger gets identical 404 across missing, deleted, malformed, and forbidden IDs` |
| Reading another user's activity | `/activity` filters on the session user id only; no joins to other tables. | `src/routes/audit.js`: `GET /activity` | `shows only own entries on /activity and enforces rate limit on /audit/verify` |
| Stored XSS through filenames | Filenames are sanitised (both `/` and `\`, control and bidi characters, length) and every view uses escaped `<%= %>` output. | `src/routes/documents.js`: `sanitizeFilename` | `sanitizes hostile and unicode filenames` |
| Stored XSS through a `<script>` filename | Escaped output in list and detail pages. | `src/views/documents/*.ejs` | `escapes <script>alert(1)</script>.txt in list and detail pages` |
| Stored XSS through the email address | Emails containing `< > " ' & \` or control characters are rejected at signup and share. | `src/routes/auth.js`, `src/routes/documents.js`: `FORBIDDEN_EMAIL_CHARS` | `rejects signup emails containing < > " ' & with 400, no user, no audit entry, and escaped output` |
| Escaping failure in the header partial | `userEmail` is rendered with `<%= %>` only. | `src/views/partials/header.ejs` | `escapes userEmail in partials/header.ejs` |
| Static file path traversal | `express.static` serves only `public/`, with `dotfiles: 'ignore'`; anything else falls through to the identical 404. | `src/app.js`: static mount | `traversal paths /public/../.env and /style.css/../package.json return identical 404` |
| Static assets creating sessions or audit rows | Static is mounted before session and CSRF middleware. | `src/app.js` | `GET /style.css returns 200 text/css without login, no Set-Cookie, no audit entry, and handles Range/If-None-Match` |
| Inline script or style injection | No inline `<script>`, `<style>` or `style=` anywhere; helmet's CSP is unchanged. | `src/views/**` | `logged-out and logged-in pages have no inline style, <style>, or <script>, and proper nav/logout` |
| Stack traces or file paths leaking in errors | A final error handler returns fixed plain text (`403`, `400`, `500`) and logs one server-side line. | `src/app.js`: error handler | `G1: CSRF-less POSTs are rejected with 403 on all state-changing routes` |
| Home page showing unescaped data | `GET /` only redirects. | `src/app.js`: `GET /` | `GET / redirects to /login when logged out (no audit entry) and /documents when logged in` |

## G2: Revoke Is Immediate

| Attack | How the App Stops It | File & Function | Proving Test |
| --- | --- | --- | --- |
| Replaying a pre-revoke session or URL on detail, view, download | `authorize()` reads live `permissions` + `documents` in one SQL statement on every request. There are no caches, tokens or signed URLs. `Cache-Control: no-store` is set and ETags are disabled. | `src/authz.js`: `authorize`; `src/app.js`: `app.set('etag', false)` | `G2: revoked grantee cannot view or download with the same session or replayed URL` |
| Session opened before the revoke | Permissions are never stored in the session or cookie. | `src/authz.js`: `authorize` | `enforces G2: grantee session opened before revoke loses detail access on very next request` |
| Conditional requests (`If-None-Match`) used to keep access | ETag is off, and authorisation runs before anything is sent. | `src/app.js`, `src/routes/documents.js` | `enforces G2 on view and download with same session, replayed URL, and If-None-Match` |
| Revoke racing a share | The document row is locked with `FOR UPDATE` so sharing changes serialise. | `src/routes/documents.js`: share and revoke handlers | `serializes concurrent identical shares and concurrent share+revoke cleanly` |
| Committed revoke not honoured | The permission row is deleted, so the next `authorize()` finds none. | `src/authz.js`: `authorize` | `honours a committed revoke immediately and denies unknown actions` |

## G3: Permission Levels Enforced Server-Side

| Attack | How the App Stops It | File & Function | Proving Test |
| --- | --- | --- | --- |
| View-only grantee calling `/download` directly | `authorize(..., 'download')` denies `view` grantees, logs `access_denied`, and returns the identical 404. | `src/authz.js`: `authorize` | `G3: view-only grantee calling /download directly is refused with 404` |
| Stranger or grantee probing view and download, and HEAD requests | Same authorisation path on both routes; HEAD returns 405 with no access. | `src/routes/documents.js` | `enforces G1, G3, and HEAD 405 on /view and /download` |
| Active content (HTML/SVG/JS) executing on `/view` | `detectMimeType` classifies by file signature; NUL-free UTF-8 is `text/plain`. `/view` serves the stored type with `nosniff` and `sandbox; default-src 'none'`. | `src/routes/documents.js`: `detectMimeType`, `GET /:id/view` | `G3: HTML and SVG uploads are served as text/plain with nosniff and sandbox CSP` |
| Route CSP replaced by helmet's | The route sets its own CSP, and the test reads the real response headers. | `src/routes/documents.js`: `GET /:id/view` | `serves view with route CSP (not helmet), nosniff, no-store, and text/plain; charset=utf-8` |
| Viewing a type that is not safe inline | Only pdf, images and text may be viewed inline; others get 415 and no audit entry. | `src/routes/documents.js`: `GET /:id/view` | `refuses inline view for application/octet-stream with 415 and no audit entry, and hides View button` |
| Header injection through a hostile stored filename | The download filename is encoded (RFC 5987) with an ASCII fallback. | `src/routes/documents.js`: `GET /:id/download` | `prevents header injection from hostile stored filename on download` |
| `HEAD` logging a view for bytes never sent | `HEAD` returns 405 for everyone with zero audit entries. | `src/routes/documents.js`: `router.head` | `HEAD /view and /download return 405 Allow: GET with zero audit entries for all actors` |
| MIME spoofing through the browser-supplied type | The stored type comes from file signatures, never from the browser. | `src/routes/documents.js`: `detectMimeType` | `detects mime_type from magic bytes including WebP` |

## G4: Owners Only Can Share, Revoke, Delete

| Attack | How the App Stops It | File & Function | Proving Test |
| --- | --- | --- | --- |
| Non-owner calling `/share`, `/revoke` or `/delete` | `withAuthorizedDocument` enforces `is_owner` (`d.owner_id = $2`) before any permission row; denial returns the identical 404 and changes nothing. | `src/authz.js`: `authorize`, `withAuthorizedDocument` | `G4: non-owner cannot share, revoke, or delete any document` |
| Stranger, view grantee, download grantee on share and revoke | Same wrapper; permission table unchanged. | `src/routes/documents.js` | `enforces G4: stranger, view grantee, and download grantee are refused on share and revoke with identical 404` |
| Non-owner deleting a document | `delete` is owner-only. | `src/routes/documents.js`: delete route | `enforces G4 for delete: stranger, view grantee, and download grantee are refused with identical 404` |
| Mass assignment (`owner_id`, `role`, `isAdmin`, `level`, `userId`) | Routes read `req.user.id` from the session only and ignore extra form fields. | `src/routes/auth.js`, `src/routes/documents.js` | `G4: mass assignment fields in signup and upload forms are ignored` |
| Share errors and duplicate submits | Unknown email, bad level, self-share and missing CSRF are rejected; an identical re-share is a no-op with no second entry. | `src/routes/documents.js`: share handler | `rejects unknown email, invalid level, missing CSRF, and soft-deleted doc share/revoke` |
| Revoke of a grant that does not exist | Returns 400 with no audit entry; the DELETE is scoped by document and user. | `src/routes/documents.js`: revoke handler | `handles share, double-submit idempotency, level change, revoke, and missing-grant revoke` |
| Anyone touching a deleted document | Every action except the owner's `read_audit` is denied. | `src/authz.js`: `authorize` | `soft-deletes with one delete entry, returns 404 everywhere else, and owner still reads audit` |

## G5: Audit Trail Is Complete and Tamper-Evident

| Attack | How the App Stops It | File & Function | Proving Test |
| --- | --- | --- | --- |
| Editing, deleting or truncating `audit_log` rows | Row triggers block `UPDATE` and `DELETE`; a separate statement trigger blocks `TRUNCATE`. | `migrations/002_audit_log.sql` | `blocks UPDATE, DELETE, and TRUNCATE on audit_log via triggers` |
| Editing a row directly in SQL (triggers bypassed) | Each entry's hash covers its fields and the previous hash; `verifyChain()` reports the first broken `seq`. | `src/audit.js`: `record`, `verifyChain` | `detects direct SQL row tampering on details/action and reports the exact seq` |
| Changing only `prev_hash` | `verifyChain()` checks each `prev_hash` against the previous entry. | `src/audit.js`: `verifyChain` | `detects prev_hash-only tampering` |
| Deleting a middle row | `seq` is app-assigned (last + 1); a gap fails verification. | `src/audit.js`: `verifyChain` | `detects a gap when a middle row is deleted` |
| Forking the chain with concurrent writes | `record()` takes an advisory lock before reading the last row. | `src/audit.js`: `record` | `keeps the chain valid with no forks under 20 concurrent record() calls` |
| Hash instability across the JSONB round trip | `details` is canonicalised with sorted keys; the hash input is a JSON array. | `src/audit.js`: `record`, `verifyChain` | `verifies nested key-order, unicode, and number round trips through jsonb` |
| One action writing more or fewer than one entry | Audit write is inside the action's transaction; one action writes one entry. | `src/audit.js`, `src/routes/*.js` | `writes one entry per record() call and verifies the chain` |
| One view or download writing the wrong entry | Exactly one `view` or `download` entry with actor, document id, size and type only. | `src/routes/documents.js` | `writes exactly one view/download audit entry with actor, document_id, and {sizeBytes, mimeType} only` |
| Action succeeding without its entry | If `record()` fails the transaction rolls back, leaving no entry and no gap. | `src/audit.js`, `src/authz.js` | `leaves no entry and no gap when a transaction rolls back` |
| Signup succeeding without its entry | Signup and its entry commit together. | `src/routes/auth.js` | `leaves no user and no session if record() throws during signup` |
| Upload succeeding without its entry | Upload and its entry commit together. | `src/routes/documents.js` | `leaves no document row if record() throws during upload` |
| View or download serving bytes when logging fails | Bytes are sent only after commit; a failed audit write returns 500 with no bytes. | `src/authz.js`: `withAuthorizedDocument` | `returns 500 and no bytes if record() throws during view/download` |
| Denial without a log entry | A denial is logged and committed before the 404 is sent; if logging fails the response is 500, never a 404 without an entry. | `src/authz.js`: `denyAndLog`, `withAuthorizedDocument` | `rolls back and returns 500 if denyAndLog throws (never 404 without an entry)` |
| Denied attempts not persisting | `access_denied` is committed on the denial path. | `src/authz.js` | `produces identical 404 status, headers, and body across all four denial causes and persists access_denied` |
| Response sent before the commit | The wrapper commits first, then sends the handler's result. | `src/authz.js`: `withAuthorizedDocument` | `commits a successful handler writes, sends result after commit, and leaves no open transaction` |
| Commit failing after the handler ran | A failed commit returns 500 and none of the handler's body. | `src/authz.js`: `withAuthorizedDocument` | `returns 500 and no handler body when COMMIT fails` |
| Connection leak after a handler error | The wrapper rolls back and releases the client. | `src/authz.js`: `withAuthorizedDocument` | `rolls back and releases the client when the handler throws` |
| Invalid action names or `details` values forged into the log | `record()` whitelists actions and type-checks `details`. | `src/audit.js`: `record` | `rejects invalid actions and invalid details values` |
| Uppercase UUID breaking the hash chain | `record()` validates, then lowercases ids before hashing. | `src/audit.js`: `record` | `G5: audit chain remains valid after full attack suite including uppercase UUIDs` |
| SQL injection in inputs | Parameterised queries everywhere; ids and integers validated first. | `src/db.js`, `src/authz.js`, `src/routes/documents.js` | `G5: SQL injection payloads in inputs are safely rejected` |
| Login and signup writing audit entries correctly | One entry each for signup, login, logout; failed logins log no password. | `src/routes/auth.js` | `handles signup, login, logout with exactly one audit entry each, ignores extra fields, and regenerates session ID` |
| Passwords stored or logged | Only a bcrypt hash is stored; failed logins log a validated email at most. | `src/routes/auth.js` | `logs login_failed with actor null and never stores plaintext password` |

## Abuse and Availability

| Attack | How the App Stops It | File & Function | Proving Test |
| --- | --- | --- | --- |
| Password guessing and mass signup | `express-rate-limit` on login and signup (10 per 15 minutes per IP). | `src/app.js`: `authLimiter` | `triggers rate limit on repeated login attempts` |
| Flooding or filling storage with uploads | 10 MB cap, one file, a per-user upload limit, and zero-byte files rejected. | `src/routes/documents.js`, `src/app.js`: `uploadLimiter` | `rejects over-limit files, zero-byte files, missing CSRF, and unauthenticated uploads` |
| Repeated full-table verification scans | `/audit/verify` has a required per-user limiter. | `src/routes/audit.js`, `src/app.js`: `verifyLimiter` | `shows only own entries on /activity and enforces rate limit on /audit/verify` |
| Bad pagination values | `limit` and `cursor` are validated; bad values return 400. | `src/routes/documents.js`, `src/routes/audit.js` | `validates cursor pagination and returns 400 on bad values` |
| Limiters missing from a router | Routers throw at creation if a required limiter is absent. | `src/routes/documents.js`, `src/routes/audit.js` | `throws when creating audit router without required limiters` |
| Share limiter missing | Router throws at creation. | `src/routes/documents.js` | `throws when creating documents router without shareLimiter` |
| Test-only overrides used in production | `recordFn` and `denyAndLogFn` overrides are honoured only when `NODE_ENV === 'test'`. | `src/routes/*.js`, `src/authz.js` | `ignores injected recordFn and denyAndLogFn when NODE_ENV=production` |
| Weak production config | The app refuses to start in production with a missing or default `SESSION_SECRET`. | `src/config.js` / startup validation | `refuses to start in production if SESSION_SECRET is missing or dev default` |
| Session cookie sent over plain HTTP | `Secure` is set when `NODE_ENV=production`; `HttpOnly` and `SameSite=Lax` always. | `src/app.js`: session config | `sets Secure flag on session cookie when NODE_ENV=production` |
|Forced server error leaking details | Final error handler returns fixed plain text and logs one line | `src/app.js`: error handler | `500 error handler returns plain-text Internal Server Error with no stack or paths` |

## Design Decisions

- **No admin role.** There is no account that can read everything.
- **No share tokens or signed URLs.** A link is `/documents/:id` plus a login plus a live permission check, so there is nothing to revoke or leak.
- **Identical 404.** Missing, deleted, malformed and forbidden documents are indistinguishable, so ids cannot be probed.
- **Denied attempts are audited** as `access_denied`. No-op shares, validation failures, rate-limited requests and unmatched routes are not audited, because no state changed and unauthenticated traffic must not flood a permanent log.
- **Audit entry commits before the session is issued** on login and signup. A failed session save can leave an entry with no session, which is the safer direction.
- **Signup logs no email.** The email is already in `users` and the log cannot be edited.
- **Security middleware fails closed.** CSRF and limiters are required arguments, not optional defaults.
- **Reading the audit log is not itself audited.** No such action exists in the whitelist.
- **Email is the account name** shown in the header, so there is no separate username to validate or attack.

## Known Limits

1. **Last-row deletion is undetected by the hash chain.** Deleting the very last row of `audit_log` (with triggers bypassed) is not caught by `verifyChain()`. Mitigation: `npm run verify-audit` prints the entry count and `latestEntryHash`, which should be recorded outside the database. Test: `known limit: deleting the LAST row is NOT detected by verifyChain`.
2. **Superuser or table owner can bypass the triggers** and rewrite the whole chain consistently.
3. **The app connects as the table owner.** A separate low-privilege database role would be stronger.
4. **In-flight revoke window.** A request that has already passed `authorize()` can finish if a revoke commits in the next few milliseconds. Revoke applies from the next request.
5. **Unbounded `access_denied` rows.** Repeated unauthorised requests append rows until the per-user rate limit applies.
6. **Rate limits are per IP (login, signup) or per user (documents), in memory and per instance.** State resets on restart, there is no per-email login limit, and a user can create many accounts. With `trust proxy` set to 1, a client-supplied `X-Forwarded-For` can be rotated to avoid the per-IP limit when the app is reachable without a trusted proxy (confirmed by test: `X-Forwarded-For: fixed XFF hits 429 after 10 attempts, rotating XFF bypasses per-IP limiter, chain stays valid`). Behind Render's proxy the real client address is appended to the header, so this should not apply there, but that has not been tested against the live URL.
7. **`bcryptjs` is pure JavaScript.** It is slower than native bcrypt or argon2 but needs no native build. The dummy-hash step that equalises login timing for unknown emails is implemented, but there is no test that measures timing.
8. **View-only is a server guarantee, not a screen guarantee.** Without the owner's permission nothing is served: strangers and revoked users get an identical 404 and no bytes. A user the owner has granted *view* can see the file, and the server never offers them a download (`/download` returns 404). The browser's built-in PDF toolbar may still show a Save button for what it displays, and screenshots cannot be prevented by any website. Proving tests: the G1, G2 and G3 tests above.
9. **No owner recovery.** With no admin role, a document whose owner loses access cannot be recovered.
10. **Audit entries contain user ids permanently.** `actor_user_id` and `targetUserId` stay in `audit_log`.
11. **Soft delete does not free storage.** `documents.content` stays in the database, and the deleted document's permission rows remain but are dead.
12. **Reading the audit log is not audited.**
13. **Failed logins are not in My Activity.** `login_failed` rows have a null actor and are excluded; the page says so.
14. **PDFs are served without `sandbox`.** `application/pdf` is sent with `default-src 'none'`, `nosniff` and `inline`, and without `sandbox`. The PDF was confirmed to render in Chrome on the live site. Whether `sandbox` would break the viewer was not tested.
15. **Account-existence oracles.** `POST /signup` reports an existing email, and `POST /documents/:id/share` tells an authenticated owner when an email has no account. Both are rate limited.
16. **`login_failed` stores a user-supplied email** (validated, capped at 254 characters) in the permanent log. Emails containing HTML-significant characters are rejected, and then the entry stores `{}`.
17. **Test seams exist.** `recordFn` and `denyAndLogFn` overrides are honoured only when `NODE_ENV === 'test'`.
18. **Tests use permissive limiters** in some suites to avoid tripping limits. Production defaults are unchanged.
19. **Sessions last 24 hours** unless the user logs out, which destroys the server-side session.
20. **Memory use.** A download loads up to 10 MB into memory per in-flight request, bounded only by the per-user download limiter.
21. **Hosting.** The free-tier database is time-limited; see the README for the expiry date. `npm audit` reported 0 vulnerabilities during development.