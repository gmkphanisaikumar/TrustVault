# TrustVault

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
5. Verify health at `https://<your-app>.onrender.com/health` (expects `200` `{"status":"ok","db":"connected"}`).

## How to Test as a Grader (Two-User Flow)
1. **Sign up User A (Owner)** at `/signup` and **User B (Grantee)** in a separate browser/incognito session.
2. **Upload**: As User A, upload a PDF or text file at `/documents`.
3. **Share view-only**: On the document detail page (`/documents/:id`), share with User B's email at level `view`.
4. **Verify G3**: As User B, open `/documents/:id` and `/documents/:id/view` (both work). Try `/documents/:id/download` directly — it returns `404 Not Found` and logs `access_denied`.
5. **Revoke (G2)**: As User A, click **Revoke** next to User B.
6. **Verify immediate revocation**: As User B (same session), refresh `/documents/:id` or `/documents/:id/view` — both immediately return `404 Not Found`.
7. **Audit view (G5)**: As User A, open `/documents/:id/audit` to see the document's history (including User B's `access_denied` attempt).
8. **Verify chain**: Open `/audit/verify` while logged in (or run `npm run verify-audit`) and confirm `{"ok":true,"firstBrokenSeq":null,...}`.

## Security Documentation
- [THREATS.md](THREATS.md): Threat model, gate-by-gate mitigations, and known limits.
- [AUTHZ_WALKTHROUGH.md](AUTHZ_WALKTHROUGH.md): Line-by-line walkthrough of `src/authz.js` and every document route.
