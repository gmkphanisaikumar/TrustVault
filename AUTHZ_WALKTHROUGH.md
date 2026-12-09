# Authorisation Walkthrough

Derived directly from `src/authz.js`, `src/middleware/auth.js`, `src/routes/documents.js`, and `src/app.js`.

## Core Authorisation Rules (`src/authz.js`)
- `isValidUuid(id)` (`src/authz.js:16-18`): Validates `typeof id === 'string'` against the UUID regex before any SQL query.
- `authorize(client, userId, documentId, action)` (`src/authz.js:35-95`):
  1. Rejects unknown `action` (`src/authz.js:36-38`) or invalid `userId`/`documentId` (`src/authz.js:39-41`).
  2. Executes a single `SELECT` joining `documents` and `permissions` (`src/authz.js:43-52`), computing `is_owner = (d.owner_id = $2)` in SQL.
  3. If `row.deleted_at !== null` (`src/authz.js:60-65`): allows **only** `is_owner && action === 'read_audit'`; denies everything else.
  4. Checks `row.is_owner` **before** `permission_level` (`src/authz.js:67-69`).
  5. Checks `permission_level === 'download'` (`view`, `download`) and `'view'` (`view` only) (`src/authz.js:71-83`).
- `withAuthorizedDocument(pool, action, handler)` (`src/authz.js:110-163`): Owns `BEGIN`, `authorize()`, `denyAndLog()` + `COMMIT` + `sendNotFound(res)` on denial, `COMMIT` before sending `handler` result on success, and `ROLLBACK` + `500` on error.

## Gate Enforcement Locations
- **G1 (No unauthorised access)**: `src/middleware/auth.js:1-26` (`requireLogin`), `src/authz.js:35-95` (`authorize`), `src/authz.js:110-163` (`withAuthorizedDocument`).
- **G2 (Revoke is immediate)**: `src/authz.js:43-52` (live DB join on every request), `src/app.js:31` (`etag: false`), `src/routes/documents.js:132-135` (`Cache-Control: no-store`).
- **G3 (Permission levels enforced server-side)**: `src/authz.js:71-83` (`download` vs `view`), `src/routes/documents.js:449-495` (`GET /:id/view` CSP + `nosniff`), `src/routes/documents.js:502-531` (`GET /:id/download`).
- **G4 (Owners only can share, revoke, delete)**: `src/authz.js:67-85` (`share`, `revoke`, `delete` only allowed for `is_owner`), `src/routes/documents.js:299-441,533-570`.
- **G5 (Tamper-evident audit)**: `src/audit.js:89-145` (`record` under `pg_advisory_xact_lock`), `migrations/002_audit_log.sql:12-28` (triggers), `src/authz.js:97-108` (`denyAndLog`).

## Document Routes Table

| Method & Path | Middleware Chain (in order) | Authz Decision | Stranger | View Grantee | Owner | Audit Entry |
| --- | --- | --- | --- | --- | --- | --- |
| `GET /documents` | `requireLogin`, `limitDoc`, `no-store` | `WHERE owner_id = $1` / `p.user_id = $1` (`src/routes/documents.js:137-150`) | Own docs only | Own + shared docs | Own docs | None |
| `POST /documents` | `requireLogin`, `limitDoc`, `limitUpload`, `multer`, `csrfCheck` | `owner_id = req.user.id` (`src/routes/documents.js:152-227`) | Creates own doc | Creates own doc | Creates own doc | `upload` |
| `GET /documents/:id` | `requireLogin`, `limitDoc`, `withAuthorizedDocument('view')` | `authorize(..., 'view')` (`src/routes/documents.js:229-297`) | `404` + `access_denied` | `200` (metadata) | `200` + share/delete UI | `access_denied` on denial |
| `POST /documents/:id/share` | `requireLogin`, `limitDoc`, `limitShare`, `withAuthorizedDocument('share')` | `authorize(..., 'share')` (`src/routes/documents.js:299-388`) | `404` + `access_denied` | `404` + `access_denied` | `302` (or `400` on invalid) | `share` (or `access_denied`) |
| `POST /documents/:id/revoke` | `requireLogin`, `limitDoc`, `withAuthorizedDocument('revoke')` | `authorize(..., 'revoke')` (`src/routes/documents.js:390-441`) | `404` + `access_denied` | `404` + `access_denied` | `302` (or `400` if no grant) | `revoke` (or `access_denied`) |
| `HEAD /documents/:id/view` | `requireLogin`, `limitDoc`, `router.head` | None (`405 Allow: GET`) (`src/routes/documents.js:443-446`) | `405` | `405` | `405` | None |
| `GET /documents/:id/view` | `requireLogin`, `limitDoc`, `limitDownload`, `withAuthorizedDocument('view')` | `authorize(..., 'view')` (`src/routes/documents.js:448-495`) | `404` + `access_denied` | `200` inline (or `415`) | `200` inline (or `415`) | `view` (or `access_denied`) |
| `HEAD /documents/:id/download` | `requireLogin`, `limitDoc`, `router.head` | None (`405 Allow: GET`) (`src/routes/documents.js:497-500`) | `405` | `405` | `405` | None |
| `GET /documents/:id/download` | `requireLogin`, `limitDoc`, `limitDownload`, `withAuthorizedDocument('download')` | `authorize(..., 'download')` (`src/routes/documents.js:502-531`) | `404` + `access_denied` | `404` + `access_denied` | `200` attachment | `download` (or `access_denied`) |
| `POST /documents/:id/delete` | `requireLogin`, `limitDoc`, `withAuthorizedDocument('delete')` | `authorize(..., 'delete')` (`src/routes/documents.js:533-570`) | `404` + `access_denied` | `404` + `access_denied` | `302` (soft delete) | `delete` (or `access_denied`) |
| `GET /documents/:id/audit` | `requireLogin`, `limitDoc`, `withAuthorizedDocument('read_audit')` | `authorize(..., 'read_audit')` (`src/routes/documents.js:572-638`) | `404` + `access_denied` | `404` + `access_denied` | `200` (even if deleted) | `access_denied` on denial |
