# TrustVault

**Live app:** https://trustvault-nlwt.onrender.com
> The free Render service sleeps when idle, so the first request can take 30-60 seconds to wake up.

TrustVault is a secure document-sharing web application built with Node.js, Express, PostgreSQL (`pg`), and EJS. Every document has a single owner (no admin role), permissions are checked live on every request, and every security-relevant action is recorded in a tamper-evident SHA-256 hash-chained `audit_log`.

## Local Setup

### Prerequisites
- Node.js 20+ (tested on Node 24)
- PostgreSQL 15+

### Steps
1. Copy `.env.example` to `.env` and fill in your local PostgreSQL connection strings:
   ```bash
   cp .env.example .env
   ```
   The passwords in .env.example are placeholders. Replace the password in both DATABASE_URL and TEST_DATABASE_URL with your local Postgres password. .env is loaded automatically, so you don't need to export variables in your shell.
   
2. Create the development and test databases in PostgreSQL:
   ```sql
   CREATE DATABASE trustvault;
   CREATE DATABASE trustvault_test;
   ```
3. Install dependencies:
   ```bash
   npm install
   ```
4. Start the app (migrations in `migrations/` run automatically and idempotently at startup):
   ```bash
   npm start
   ```
5. Run the full test suite (uses `TEST_DATABASE_URL` and resets the test schema between tests):
   ```bash
   npm test
   ```
6. Verify the audit hash chain against `DATABASE_URL`:
   ```bash
   npm run verify-audit
   ```

## Environment Variables
- `DATABASE_URL`: PostgreSQL connection string for the app.
- `TEST_DATABASE_URL`: Separate PostgreSQL connection string for `npm test` (database name must contain `test`).
- `SESSION_SECRET`: Long random secret (>= 32 characters required in production).
- `NODE_ENV`: `development`, `test`, or `production`.
- `PORT`: HTTP port (default `3000`).
- `TRUST_PROXY`: Express `trust proxy` setting (default `1` for a single reverse proxy such as Render).

## Deploy to Render (Managed Postgres)
*(Fallback: Railway or Neon for managed Postgres; check current Render terms for free-tier limits and expiry.)*

1. Create a **PostgreSQL** database on Render and copy its **Internal Database URL** (or External URL if needed).
2. Create a **Web Service** on Render connected to this repository:
   - **Build Command**: `npm ci`
   - **Start Command**: `npm start`
3. Set Environment Variables on the Web Service:
   - `NODE_ENV=production`
   - `DATABASE_URL=<your-render-postgres-url>`
   - `SESSION_SECRET=<random-secret-at-least-32-chars>`
   - `TRUST_PROXY=1`
4. Deploy. Migrations run automatically at startup before the server listens.
5. Verify health at `https://trustvault-nlwt.onrender.com/health` (expects `200` `{"status":"ok","db":"connected"}`).

## How to Test as a Grader (Two-User Flow)
Use two browser sessions (a normal window and a private window). Signup and login allow 10 attempts per 15 minutes per IP, and testers on one network share that limit.

1. **Sign up** User A (owner) at `/signup`, and User B in the private window.
2. **Upload**: as A, upload a PDF and a `.txt` at `/documents`. Copy the document URL.
3. **G1, no unauthorised access**: as B, open A's `/documents/:id`, `/documents/:id/view` and `/documents/:id/download`. Each returns a plain `404 Not Found`. A random or malformed id returns the identical response.
4. **G4, owners only**: as B, POST to `/documents/:id/share`, `/revoke` or `/delete` for A's document. Each is refused with the same 404, and nothing changes.
5. **Share view-only**: as A, on the detail page, share with B's email at level `view`.
6. **G3, levels enforced**: as B, `/documents/:id` and `/view` work. `/download` returns `404` and logs `access_denied`. As A, change B to `download`, and download now works.
7. **G2, immediate revoke**: as A, click **Revoke** next to B. As B, with the same session, refresh the detail page, `/view` and `/download`, or press Back. All return `404` straight away.
8. **G5, audit**: as A, open `/documents/:id/audit` to see the document's history, including B's denied attempts. Open `/activity` for your own actions. Open `/audit/verify` while logged in and confirm `{"ok":true,"firstBrokenSeq":null,...}`, or run `npm run verify-audit`.

## Design Highlights
- **One authorisation point.** Every `/documents/:id*` route runs through `withAuthorizedDocument` in `src/authz.js`. It reads current database state each time. There is no permission cache and there are no share tokens or signed URLs, so revoke is immediate.
- **Identical denial.** Missing, deleted, malformed and forbidden documents all return the same 404, so ids can't be probed.
- **Audit in the same transaction.** Each action and its audit entry commit together. Triggers block UPDATE, DELETE and TRUNCATE on `audit_log`, and `verifyChain()` detects tampering.
- **No admin role.** There is no all-powerful account to attack.

## Known Limits (full list in THREATS.md)
- A hash chain cannot detect deletion of the very last rows. Record the latest hash from `npm run verify-audit` outside the database.
- A database superuser can bypass the triggers. Verification exists to detect that.
- View-only means the server never serves a download. A browser can still save or screenshot what it renders.
- Rate-limit state is in memory and per instance.
- No recovery if an owner disappears (no admin by design).
- The free Render database expires on **[January 8, 2027]**.

## Security Documentation
- [THREATS.md](THREATS.md): Threat model, gate-by-gate mitigations, and known limits.
- [AUTHZ_WALKTHROUGH.md](AUTHZ_WALKTHROUGH.md): Line-by-line walkthrough of `src/authz.js` and every document route.
