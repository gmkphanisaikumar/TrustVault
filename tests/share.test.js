require('dotenv').config();

const { describe, it, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');
const { createPool } = require('../src/db');
const { runMigrations } = require('../src/migrate');
const { createApp } = require('../src/app');
const { createDocumentsRouter } = require('../src/routes/documents');
const { getValidatedTestDatabaseUrl, resetTestSchema } = require('./helpers/db');

const testDbUrl = getValidatedTestDatabaseUrl();

function extractCsrfToken(html) {
  const match = html.match(/name="_csrf" value="([^"]+)"/);
  assert.ok(match, 'Expected CSRF token in HTML form');
  return match[1];
}

async function signupAndLogin(app, email, password = 'password123') {
  const agent = request.agent(app);
  const signupPage = await agent.get('/signup');
  const csrf = extractCsrfToken(signupPage.text);
  const res = await agent.post('/signup').type('form').send({
    _csrf: csrf,
    email,
    password,
  });
  assert.equal(res.status, 302);
  return agent;
}

async function uploadDoc(agent, filename = 'doc.txt', content = 'hello') {
  const docsPage = await agent.get('/documents');
  const csrf = extractCsrfToken(docsPage.text);
  const res = await agent
    .post('/documents')
    .field('_csrf', csrf)
    .attach('file', Buffer.from(content), filename);
  assert.equal(res.status, 302);
  return res.headers.location.split('/').pop();
}

describe('Stage 6: Share & Revoke', () => {
  let pool;

  before(async () => {
    pool = createPool(testDbUrl);
    await pool.query('SELECT 1');
  });

  beforeEach(async () => {
    await resetTestSchema(pool);
    await runMigrations(pool);
  });

  after(async () => {
    if (pool) {
      await pool.end();
    }
  });

  it('throws when creating documents router without shareLimiter', () => {
    const noop = (req, res, next) => next();
    assert.throws(
      () =>
        createDocumentsRouter(pool, {
          csrfProtection: noop,
          docLimiter: noop,
          uploadLimiter: noop,
        }),
      /shareLimiter middleware is required/
    );
  });

  it('enforces G4: stranger, view grantee, and download grantee are refused on share and revoke with identical 404', async () => {
    const app = createApp(pool);
    const owner = await signupAndLogin(app, 'owner@example.com');
    const viewGrantee = await signupAndLogin(app, 'view@example.com');
    const downloadGrantee = await signupAndLogin(app, 'download@example.com');
    const stranger = await signupAndLogin(app, 'stranger@example.com');

    const docId = await uploadDoc(owner);
    const ownerDetail = await owner.get(`/documents/${docId}`);
    const ownerCsrf = extractCsrfToken(ownerDetail.text);

    await owner.post(`/documents/${docId}/share`).type('form').send({
      _csrf: ownerCsrf,
      email: 'view@example.com',
      level: 'view',
    });
    await owner.post(`/documents/${docId}/share`).type('form').send({
      _csrf: ownerCsrf,
      email: 'download@example.com',
      level: 'download',
    });

    const { rows: beforePerms } = await pool.query(
      'SELECT * FROM permissions ORDER BY user_id ASC'
    );

    for (const actor of [stranger, viewGrantee, downloadGrantee]) {
      const page = await actor.get('/documents');
      const csrf = extractCsrfToken(page.text);

      for (const email of ['stranger@example.com', 'unknown-user@example.com']) {
        const shareRes = await actor.post(`/documents/${docId}/share`).type('form').send({
          _csrf: csrf,
          email,
          level: 'view',
        });
        assert.equal(shareRes.status, 404);
        assert.equal(shareRes.text, 'Not Found');
      }

      const revokeRes = await actor.post(`/documents/${docId}/revoke`).type('form').send({
        _csrf: csrf,
        userId: '00000000-0000-4000-8000-000000000000',
      });
      assert.equal(revokeRes.status, 404);
      assert.equal(revokeRes.text, 'Not Found');
    }

    const { rows: afterPerms } = await pool.query(
      'SELECT * FROM permissions ORDER BY user_id ASC'
    );
    assert.deepEqual(afterPerms, beforePerms);

    const { rows: denied } = await pool.query(
      "SELECT * FROM audit_log WHERE action = 'access_denied'"
    );
    assert.equal(denied.length, 9);
  });

  it('handles share, double-submit idempotency, level change, revoke, and missing-grant revoke', async () => {
    const app = createApp(pool);
    const owner = await signupAndLogin(app, 'owner@example.com');
    await signupAndLogin(app, 'alice@example.com');

    const docId = await uploadDoc(owner);
    const detail = await owner.get(`/documents/${docId}`);
    const csrf = extractCsrfToken(detail.text);

    // Share view
    const s1 = await owner.post(`/documents/${docId}/share`).type('form').send({
      _csrf: csrf,
      email: 'alice@example.com',
      level: 'view',
      extraField: 'ignored',
    });
    assert.equal(s1.status, 302);
    assert.equal(s1.headers.location, `/documents/${docId}`);

    // Double submit same level -> no-op, no second audit entry
    const s2 = await owner.post(`/documents/${docId}/share`).type('form').send({
      _csrf: csrf,
      email: 'alice@example.com',
      level: 'view',
    });
    assert.equal(s2.status, 302);
    assert.equal(s2.headers.location, `/documents/${docId}?notice=already_shared`);

    const noticePage = await owner.get(s2.headers.location);
    assert.ok(noticePage.text.includes('Already shared at that level.'));

    // Level change view -> download
    const s3 = await owner.post(`/documents/${docId}/share`).type('form').send({
      _csrf: csrf,
      email: 'alice@example.com',
      level: 'download',
    });
    assert.equal(s3.status, 302);

    const { rows: shareLogs } = await pool.query(
      "SELECT details FROM audit_log WHERE action = 'share' ORDER BY seq ASC"
    );
    assert.equal(shareLogs.length, 2);
    assert.equal('previousLevel' in shareLogs[0].details, false);
    assert.equal(shareLogs[1].details.level, 'download');
    assert.equal(shareLogs[1].details.previousLevel, 'view');

    const { rows: aliceRows } = await pool.query(
      "SELECT id FROM users WHERE email = 'alice@example.com'"
    );
    const aliceId = aliceRows[0].id;

    // Revoke
    const r1 = await owner.post(`/documents/${docId}/revoke`).type('form').send({
      _csrf: csrf,
      userId: aliceId,
    });
    assert.equal(r1.status, 302);

    // Revoke missing grant -> 400, no second revoke entry
    const r2 = await owner.post(`/documents/${docId}/revoke`).type('form').send({
      _csrf: csrf,
      userId: aliceId,
    });
    assert.equal(r2.status, 400);

    const { rows: revokeLogs } = await pool.query(
      "SELECT details FROM audit_log WHERE action = 'revoke'"
    );
    assert.equal(revokeLogs.length, 1);
    assert.equal(revokeLogs[0].details.targetUserId, aliceId);
    assert.equal(revokeLogs[0].details.previousLevel, 'download');
  });

  it('enforces G2: grantee session opened before revoke loses detail access on very next request', async () => {
    const app = createApp(pool);
    const owner = await signupAndLogin(app, 'owner@example.com');
    const alice = await signupAndLogin(app, 'alice@example.com');
    await signupAndLogin(app, 'bob@example.com');

    const docId = await uploadDoc(owner);
    const detail = await owner.get(`/documents/${docId}`);
    const csrf = extractCsrfToken(detail.text);

    await owner.post(`/documents/${docId}/share`).type('form').send({
      _csrf: csrf,
      email: 'alice@example.com',
      level: 'view',
    });
    await owner.post(`/documents/${docId}/share`).type('form').send({
      _csrf: csrf,
      email: 'bob@example.com',
      level: 'download',
    });

    // Alice can view detail page, and never sees Bob's email
    const aliceDetail = await alice.get(`/documents/${docId}`);
    assert.equal(aliceDetail.status, 200);
    assert.ok(!aliceDetail.text.includes('bob@example.com'));

    // Owner revokes Alice
    const { rows: aliceRows } = await pool.query(
      "SELECT id FROM users WHERE email = 'alice@example.com'"
    );
    await owner.post(`/documents/${docId}/revoke`).type('form').send({
      _csrf: csrf,
      userId: aliceRows[0].id,
    });

    // Alice's very next request on the same session is denied (404)
    const aliceAfter = await alice.get(`/documents/${docId}`);
    assert.equal(aliceAfter.status, 404);
    assert.equal(aliceAfter.text, 'Not Found');
  });

  it('rejects unknown email, invalid level, missing CSRF, and soft-deleted doc share/revoke', async () => {
    const app = createApp(pool);
    const owner = await signupAndLogin(app, 'owner@example.com');
    const docId = await uploadDoc(owner);
    const detail = await owner.get(`/documents/${docId}`);
    const csrf = extractCsrfToken(detail.text);

    const noCsrf = await owner.post(`/documents/${docId}/share`).type('form').send({
      email: 'nobody@example.com',
      level: 'view',
    });
    assert.equal(noCsrf.status, 403);

    const unknownEmail = await owner.post(`/documents/${docId}/share`).type('form').send({
      _csrf: csrf,
      email: 'nobody@example.com',
      level: 'view',
    });
    assert.equal(unknownEmail.status, 400);

    const badLevel = await owner.post(`/documents/${docId}/share`).type('form').send({
      _csrf: csrf,
      email: 'nobody@example.com',
      level: 'admin',
    });
    assert.equal(badLevel.status, 400);

    // Soft-delete document
    await pool.query('UPDATE documents SET deleted_at = NOW() WHERE id = $1', [docId]);

    const deletedShare = await owner.post(`/documents/${docId}/share`).type('form').send({
      _csrf: csrf,
      email: 'nobody@example.com',
      level: 'view',
    });
    assert.equal(deletedShare.status, 404);
    assert.equal(deletedShare.text, 'Not Found');

    const deletedRevoke = await owner.post(`/documents/${docId}/revoke`).type('form').send({
      _csrf: csrf,
      userId: '00000000-0000-4000-8000-000000000000',
    });
    assert.equal(deletedRevoke.status, 404);
    assert.equal(deletedRevoke.text, 'Not Found');
  });

  it('serializes concurrent identical shares and concurrent share+revoke cleanly', async () => {
    const app = createApp(pool);
    const owner = await signupAndLogin(app, 'owner@example.com');
    await signupAndLogin(app, 'alice@example.com');

    const docId = await uploadDoc(owner);
    const detail = await owner.get(`/documents/${docId}`);
    const csrf = extractCsrfToken(detail.text);

    const [c1, c2] = await Promise.all([
      owner.post(`/documents/${docId}/share`).type('form').send({
        _csrf: csrf,
        email: 'alice@example.com',
        level: 'view',
      }),
      owner.post(`/documents/${docId}/share`).type('form').send({
        _csrf: csrf,
        email: 'alice@example.com',
        level: 'view',
      }),
    ]);
    assert.equal(c1.status, 302);
    assert.equal(c2.status, 302);

    const { rows: perms } = await pool.query('SELECT * FROM permissions');
    assert.equal(perms.length, 1);

    const { rows: shareLogs } = await pool.query(
      "SELECT * FROM audit_log WHERE action = 'share'"
    );
    assert.equal(shareLogs.length, 1);

    // Concurrent share + revoke
    const { rows: aliceRows } = await pool.query(
      "SELECT id FROM users WHERE email = 'alice@example.com'"
    );
    const [sr1, sr2] = await Promise.all([
      owner.post(`/documents/${docId}/share`).type('form').send({
        _csrf: csrf,
        email: 'alice@example.com',
        level: 'download',
      }),
      owner.post(`/documents/${docId}/revoke`).type('form').send({
        _csrf: csrf,
        userId: aliceRows[0].id,
      }),
    ]);
    assert.ok([302, 400].includes(sr1.status));
    assert.ok([302, 400].includes(sr2.status));
  });
});
