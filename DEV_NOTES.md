# DEV_NOTES

## Stage 1

### Mistakes Made or Fixed
- Added `pg_advisory_lock` around `runMigrations` in `src/migrate.js` so concurrent app startups cannot race on `schema_migrations` or DDL execution.
- Added explicit guards in `tests/stage1.test.js` to refuse running if `TEST_DATABASE_URL` equals `DATABASE_URL` or if the target database name does not contain `"test"`.
- Added indexes on `documents(owner_id)` and `permissions(user_id)` in `migrations/001_initial_schema.sql` (edited `001` directly since it had not been applied to any database yet).

### Risky Ideas Rejected
- **Using `ON DELETE CASCADE` on foreign keys**: Rejected so that user/document records cannot be silently wiped out by cascading deletes; documents use soft delete (`deleted_at`) to preserve auditability.
- **Sharing `DATABASE_URL` for tests**: Rejected; tests require a separate `TEST_DATABASE_URL` with `"test"` in the database name and fail loudly if unavailable.

### Assumptions
- `001_initial_schema.sql` has not been applied to any live database prior to the index additions.
- `pg_advisory_lock(742819)` is dedicated to schema migrations.

## Stage 2

### Mistakes Made or Fixed
- Generated `createdAt` *after* acquiring `pg_advisory_xact_lock` in `src/audit.js` so timestamps are strictly ordered with `seq` under concurrency.
- Added strict action whitelisting (`ALLOWED_ACTIONS`) and recursive `details` validation/canonicalisation (rejecting `NaN`, `Infinity`, `undefined`, `Date`, functions, and non-plain objects) before hashing.
- Added `verifyChain()` gap detection and `npm run verify-audit` CLI printing `{ ok, firstBrokenSeq, count, latestEntryHash }`.

### Risky Ideas Rejected
- **Using a PostgreSQL `SERIAL`/`BIGSERIAL` sequence for `seq`**: Rejected because rolled-back transactions leave sequence gaps, which `verifyChain()` treats as deleted rows.
- **Relying only on row-level triggers**: Rejected because `TRUNCATE` bypasses row-level triggers; added a separate `BEFORE TRUNCATE ... FOR EACH STATEMENT` trigger.

### Assumptions
- `record(client, entry)` is always called with an active transaction `client` running under `READ COMMITTED` isolation; the `PRIMARY KEY` on `seq` is the hard backstop against forks.
- Known limit (per `BRIEF.md`): deleting the very last row of `audit_log` (if triggers are bypassed by a superuser) is not detected by `verifyChain()`, mitigated by printing `latestEntryHash` in `npm run verify-audit`.

## Stage 3

### Mistakes Made or Fixed
- Used `csrf-sync` instead of deprecated `csurf`, storing CSRF secrets in the Postgres-backed `express-session`.
- Used `bcryptjs` (pure JS) instead of native `argon2`/`bcrypt` to avoid Windows C++ build tool issues.
- Configured `app.set('trust proxy', 1)` in both dev and production so `req.ip` reflects the real client IP for rate limiting and `Secure` cookies work behind Render/Railway proxies.
- Refuses to start in `production` if `SESSION_SECRET` is missing or equals the dev default.

### Risky Ideas Rejected
- **Auditing rate-limited or validation-failed requests**: Rejected per `BRIEF.md` (no such action exists) and to prevent unauthenticated log-flooding.
- **Issuing a session before `record()` commits**: Rejected; `signup` and `login` commit the audit entry first, and return `500` if `record()` or session `regenerate`/`save` fails.
- **Per-email rate limiting**: Not added (IP-only rate limit of 10 requests per 15 minutes on `POST /login` and `POST /signup`).

### Assumptions
- `login_failed` logs `{ email }` only when `email` passes email validation (capped at 254 chars), otherwise `{}`.
- `requireLogin` queries `users` on every request and destroys the session if the user row no longer exists.

## Stage 4

### Mistakes Made or Fixed
- Built `src/authz.js` with `authorize()`, `denyAndLog()`, `sendNotFound()`, and `withAuthorizedDocument()` (which owns `BEGIN`, `authorize`, `denyAndLog` + `COMMIT` + `sendNotFound` on denial, `ROLLBACK` on throw, and `client.release()` in `finally`).
- `authorize()` validates `userId` and `documentId` as UUID strings before querying PostgreSQL, checks `is_owner` (`d.owner_id = $2`) before `permission_level`, and denies all actions on soft-deleted documents except `read_audit` by the owner.
- `sendNotFound` is also used as the app-wide unmatched-route handler in `src/app.js`.

### Known Limits
- **In-flight revoke window**: A request that has already passed `authorize()` and is mid-stream (e.g., reading/streaming bytes) when a revoke commits will complete; the revoke takes effect immediately on the next request.
- **Unbounded `access_denied` rows**: Until document routes are rate-limited, repeated unauthorized requests can append unbounded `access_denied` entries to `audit_log`.
- Refactored `withAuthorizedDocument` so the wrapper owns `COMMIT` on the success path, handlers return a response descriptor (`{ status, headers, body, render, redirect }`) instead of writing to `res` before commit, `COMMIT` failures roll back and return `500`, and `finally` rolls back any still-open transaction before `client.release()`.

## Stage 5

### Mistakes Made or Fixed
- Scoped the CSRF exemption in `src/app.js` to exact `POST /documents` only so `multer` can parse `_csrf` before `csrfSynchronisedProtection` runs; all other `POST /documents/...` routes still go through global CSRF protection.
- Added `Cache-Control: no-store` on all authenticated `/documents` responses.
- Applied per-user rate limits on `/documents` (`300` per 15 min) and `POST /documents` (`20` per hour), keyed by `req.user.id`.

### Known Limits & Notes for Stage 7
- **Plain text is a catch-all type**: `detectMimeType` classifies any NUL-free valid UTF-8 buffer that isn't PDF/PNG/JPEG/GIF/WebP as `text/plain`. Stage 7 **must** always serve the DB-stored `mime_type` with `X-Content-Type-Options: nosniff` and a strict sandbox `Content-Security-Policy` so HTML/SVG/JS inside `text/plain` can never execute.
- **In-memory rate limiting & many accounts**: `express-rate-limit` uses an in-memory store (resets on restart, per-instance) and per-user keying does not stop an attacker who creates many accounts.

## Stage 6

### Mistakes Made or Fixed
- `POST /documents/:id/share` and `POST /documents/:id/revoke` acquire `SELECT id FROM documents WHERE id = $1 AND deleted_at IS NULL FOR UPDATE` inside `withAuthorizedDocument` to serialize concurrent sharing changes on a document.
- `shareLimiter` (20/hour per user) is required at router creation (`createDocumentsRouter`).
- Grantee list query runs on the wrapper's transaction `client` and only when `shareAuth.allowed` is true.

### Assumptions
- **No-op shares and owner-side validation failures are not audited**: Submitting a share for the exact same user and level redirects with `"Already shared at that level."` without writing a duplicate `share` entry; revoking a non-existent grant returns `400` without writing a `revoke` entry.

## Stage 7

### Mistakes Made or Fixed
- Disabled Express `etag` (`app.set('etag', false)`) and omitted `Last-Modified` so conditional requests (`If-None-Match`) always receive `200` when authorized and `404` after revoke, never `304`.
- Added explicit `router.head` handlers on `/:id/view` and `/:id/download` returning `405` with `Allow: GET` (no `authorize`, no audit entry).
- Checked `mime_type` before reading `content` on `/view` so unsupported types (`application/octet-stream`) return `415` without reading file bytes or writing an audit entry.
- Served `application/pdf` with `Content-Security-Policy: default-src 'none'` (no `sandbox`, which blocks Chrome's built-in PDF viewer), while keeping `sandbox; default-src 'none'` for `text/plain` and images.

### Known Limits
- **Memory bounds**: Each `/view` or `/download` loads up to 10 MB into memory per request; mitigated by `downloadLimiter` (60 per 15 min per user) and no Range request support.
- **In-flight revoke window**: A request that has already passed `authorize()` and committed its `view`/`download` audit entry before a `revoke` commits will finish sending its buffered bytes; the next request is denied.

## Stage 8

### Design Decisions & Known Limits
- **Reading the audit log is not itself audited**: `BRIEF.md` defines no `read_audit` action in `audit_log`.
- **Storage is not freed on soft delete**: `documents.content` is `bytea NOT NULL`, so soft-deleting (`deleted_at = NOW()`) preserves the bytes in the database.
- **Failed logins are excluded from "My activity"**: `login_failed` rows have `actor_user_id = NULL` (since they occur before sign-in), so `GET /activity` (`WHERE actor_user_id = $1`) does not list them.
- **Relative actor labels**: `GET /documents/:id/audit` labels actors relative to the viewer (`"you"`, `"a user with access"`, `"another user"`, `"system"`) without exposing emails or raw UUIDs.

## Stage 10

### Startup Hardening & Documentation
- Extracted `validateConfig(env)` into `src/config.js` (called by both `createApp` and `start`), enforcing `DATABASE_URL` and `SESSION_SECRET` (>= 32 chars, not the `.env.example` placeholder) in `production`, and making `trust proxy` configurable via `TRUST_PROXY` (default `1`).
- Confirmed session cookies in production are `httpOnly: true`, `secure: true`, `sameSite: 'lax'`.
- Created `README.md`, `AUTHZ_WALKTHROUGH.md`, and `DEPLOY_CHECKLIST.md`.
