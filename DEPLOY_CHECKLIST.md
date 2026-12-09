# Live Deploy Checklist

Only items that must be verified against the live deployed URL:

1. **Forged `X-Forwarded-For` on live `/login` (settle Known Limits item 6 for Render)**
   - Action: Send 11+ `POST /login` requests with rotating `X-Forwarded-For` headers to `https://<live-url>/login`.
   - Expected: Render's proxy overwrites/appends the real client IP, so `429` triggers on the 11th request.

2. **Real PDF in Chrome on `/view`**
   - Action: Upload a real PDF, open `/documents/:id/view` in Chrome.
   - Expected: PDF renders inline (not blank) with `Content-Type: application/pdf`, `Content-Security-Policy: default-src 'none'`, `X-Content-Type-Options: nosniff`.

3. **Two-account G1, G2, G3 on the live URL**
   - Action: Sign up User A & User B, upload a doc as A, share `view` with B, verify B cannot `/download` (G3 `404`), revoke B, verify B's next `/view` and `/documents/:id` fail immediately (G2 `404`).
   - Expected: All checks pass.

4. **Cookie flags over HTTPS**
   - Action: Inspect `Set-Cookie` on `POST /login` in browser DevTools or `curl -I`.
   - Expected: `connect.sid` has `HttpOnly`, `Secure`, and `SameSite=Lax`.

5. **HTTP redirect or refusal**
   - Action: `curl -I http://<live-url>/health`
   - Expected: `301`/`308` redirect to `https://` or connection refused.

6. **Migrations and `verify-audit` on live DB**
   - Action: Check Render startup logs for `Migrations complete` and visit `/audit/verify` while logged in.
   - Expected: `{"ok":true,"firstBrokenSeq":null,"count":...}`.

7. **Render free Postgres terms & expiry**
   - Terms / expiry: *(to be filled in from current Render dashboard; fallback: Neon or Railway)*.

8. **Public repo at deadline**
   - Action: Make the GitHub repository public and add the live URL + repo link to the submission form.
