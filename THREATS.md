# TrustVault Threat Model & Security Verification

No admin role exists by design, so there is no all-powerful account to attack.

## G1: No Unauthorised Access, Ever

| Attack | How the App Stops It | File & Function | Proving Test |
| --- | --- | --- | --- |
| ID guessing / random UUID / malformed UUID | `withAuthorizedDocument` validates UUIDs and calls `authorize()` on every `/documents/:id*` route; returns identical `404` + `access_denied`. | `src/authz.js`: `authorize`, `withAuthorizedDocument`, `sendNotFound` | `G1: stranger gets identical 404 across missing, deleted, malformed, and forbidden IDs` |
| Unauthenticated access to protected routes | `requireLogin` checks `req.session.userId` + live `users` table lookup and redirects to `/login`. | `src/middleware/auth.js`: `requireLogin` | `G1: unauthenticated requests to all protected routes redirect to /login` |
| Path/query tricks (trailing slash, double encoding, whitespace, uppercase UUID) | Strict UUID regex in `isValidUuid()` + Express routing; non-matching routes hit `sendNotFound`. | `src/authz.js`: `isValidUuid`, `sendNotFound` | `G1: path and query tricks cannot bypass authorization` |
| Method override (`X-HTTP-Method-Override`, `?_method=`) & `HEAD` | Express ignores method override headers; explicit `router.head` returns `405 Allow: GET`. | `src/routes/documents.js`: `router.head` | `G1: method override and HEAD requests cannot bypass authorization` |
| Cookie tampering & session fixation | `express-session` verifies HMAC-signed `connect.sid`; `POST /login` calls `req.session.regenerate()`. | `src/routes/auth.js`: `createAuthRouter` (`POST /login`) | `G1: session fixation is prevented and tampered/logged-out cookies are rejected` |
| Cross-Site Request Forgery (CSRF) | `csrf-sync` validates `_csrf` on all `POST` routes (including `POST /documents` after `multer`). | `src/app.js`: `csrfSynchronisedProtection` | `G1: CSRF-less POSTs are rejected with 403 on all state-changing routes` |

## G2: Revoke Is Immediate

| Attack | How the App Stops It | File & Function | Proving Test |
| --- | --- | --- | --- |
| Replaying pre-revoke session or URL on detail/view/download | `authorize()` reads live `permissions` + `documents` in one SQL snapshot on every request; `etag` disabled and `Cache-Control: no-store` set. | `src/authz.js`: `authorize`; `src/app.js`: `app.set('etag', false)` | `G2: revoked grantee cannot view or download with the same session or replayed URL` |

## G3: Permission Levels Enforced Server-Side

| Attack | How the App Stops It | File & Function | Proving Test |
| --- | --- | --- | --- |
| View-only grantee calling `/download` directly | `authorize(client, userId, docId, 'download')` denies `view` grantees and logs `access_denied`. | `src/authz.js`: `authorize` | `G3: view-only grantee calling /download directly is refused with 404` |
| Active content (HTML/SVG/JS) execution on `/view` | `detectMimeType` classifies NUL-free UTF-8 as `text/plain`; `/view` serves DB `mime_type` with `nosniff` and `sandbox; default-src 'none'`. | `src/routes/documents.js`: `detectMimeType`, `GET /:id/view` | `G3: HTML and SVG uploads are served as text/plain with nosniff and sandbox CSP` |

## G4: Owners Only Can Share, Revoke, Delete

| Attack | How the App Stops It | File & Function | Proving Test |
| --- | --- | --- | --- |
| Non-owner calling `/share`, `/revoke`, or `/delete` | `withAuthorizedDocument` enforces `is_owner` (`d.owner_id = $2`) before any permission row. | `src/authz.js`: `authorize`, `withAuthorizedDocument` | `G4: non-owner cannot share, revoke, or delete any document` |
| Mass assignment (`owner_id`, `role`, `isAdmin`, `level`, `userId`) | Routes read `req.user.id` from session only and ignore extra form fields. | `src/routes/auth.js`, `src/routes/documents.js` | `G4: mass assignment fields in signup and upload forms are ignored` |

## G5: Audit Trail Is Complete and Tamper-Evident

| Attack | How the App Stops It | File & Function | Proving Test |
| --- | --- | --- | --- |
| Tampering with or deleting `audit_log` rows | DB triggers block `UPDATE`, `DELETE`, and `TRUNCATE`; `verifyChain()` detects hash or `seq` gaps. | `migrations/002_audit_log.sql`; `src/audit.js`: `record`, `verifyChain` | `G5: audit chain remains valid after full attack suite` |
| SQL injection in inputs | Parameterised `$1, $2` queries everywhere; UUID and integer validation before queries. | `src/db.js`, `src/authz.js`, `src/routes/documents.js` | `G5: SQL injection payloads in inputs are safely rejected` |

## Known Limits

1. **Last-row deletion undetected by hash chain**: Deleting the very last row of `audit_log` (if triggers are bypassed) is not detected by `verifyChain()`; mitigated by printing `latestEntryHash` in `npm run verify-audit`.
2. **Superuser / table-owner trigger bypass**: A DB superuser or table owner can disable triggers and rewrite the chain.
3. **App connects as table owner**: The application's `DATABASE_URL` role owns the tables.
4. **In-flight revoke window**: A request that has already passed `authorize()` and is mid-response when a revoke commits will complete; the next request is denied.
5. **Unbounded `access_denied` rows**: Repeated unauthorized requests can append `access_denied` rows until per-user rate limits kick in.
6. **Per-IP-only login/signup rate limits & in-memory limiter state**: `express-rate-limit` uses an in-memory store (resets on restart, per-instance), and there is no per-email login limit. With `trust proxy: 1`, `X-Forwarded-For` can be rotated to bypass the per-IP limiter when the app is directly reachable without a trusted reverse proxy; Render's proxy behaviour is untested until checked against the live URL.
7. **`bcryptjs` vs native**: Uses pure-JS `bcryptjs` (slower than native `argon2`/`bcrypt`) to avoid Windows native build dependencies.
8. **VIEW cannot stop screenshots or saving**: `VIEW` only prevents the server from serving a download; a browser can still save/screenshot rendered content.
9. **No owner recovery**: No admin role exists by design, so if an owner loses access, their documents cannot be recovered.
10. **Audit entries contain user IDs permanently**: `actor_user_id` and `targetUserId` remain in `audit_log` permanently.
11. **Soft delete does not free storage**: `documents.content` (`bytea NOT NULL`) remains in the database after `deleted_at` is set.
12. **Reading the audit log is not audited**: `BRIEF.md` defines no `read_audit` action.
13. **Failed logins are not in My Activity**: `login_failed` rows have `actor_user_id = NULL` and are excluded from `GET /activity`.
14. **PDF served without `sandbox` CSP**: `application/pdf` is served with `default-src 'none'` (without `sandbox`, which blocks Chrome's built-in PDF viewer).
15. **Signup email-exists oracle**: `POST /signup` returns `409` when an email is already registered (and `POST /documents/:id/share` tells an authenticated owner if an email has no account).
16. **`login_failed` email in permanent log**: Validated emails (capped at 254 chars) from failed logins are stored in `audit_log.details`.
17. **`NODE_ENV`-gated test seams**: `recordFn` and `denyAndLogFn` overrides exist in route/authz factories, gated to `NODE_ENV === 'test'`.
18. **Test limiters**: Some tests use permissive/default limiters while production defaults remain enforced.
