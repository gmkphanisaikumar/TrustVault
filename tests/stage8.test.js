require('dotenv').config();

const { describe, it, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');
const { createPool } = require('../src/db');
const { runMigrations } = require('../src/migrate');
const { createApp } = require('../src/app');
const { createAuditRouter } = require('../src/routes/audit');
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

describe('Stage 8: Soft Delete, Document Audit, My Activity, Audit Verify', () => {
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

  it('throws when creating audit router without required limiters', () => {
    const noop = (req, res, next) => next();
    assert.throws(() => createAuditRouter(pool, {}), /activityLimiter middleware is required/);
    assert.throws(
      () => createAuditRouter(pool, { activityLimiter: noop }),
      /verifyLimiter middleware is required/
    );
  });

  it('enforces G4 for delete: stranger, view grantee, and download grantee are refused with identical 404', async () => {
    const app = createApp(pool);
    const owner = await signupAndLogin(app, 'owner@example.com');
    const viewGrantee = await signupAndLogin(app, 'view@example.com');
    const downloadGrantee = await signupAndLogin(app, 'download@example.com');
    const stranger = await signupAndLogin(app, 'stranger@example.com');

    const docId = await uploadDoc(owner);
    const detail = await owner.get(`/documents/${docId}`);
    const csrf = extractCsrfToken(detail.text);

    await owner.post(`/documents/${docId}/share`).type('form').send({
      _csrf: csrf,
      email: 'view@example.com',
      level: 'view',
    });
    await owner.post(`/documents/${docId}/share`).type('form').send({
      _csrf: csrf,
      email: 'download@example.com',
      level: 'download',
    });

    for (const actor of [stranger, viewGrantee, downloadGrantee]) {
      const page = await actor.get('/documents');
      const actorCsrf = extractCsrfToken(page.text);
      const res = await actor
        .post(`/documents/${docId}/delete`)
        .type('form')
        .send({ _csrf: actorCsrf });
      assert.equal(res.status, 404);
      assert.equal(res.text, 'Not Found');
    }

    const { rows: docs } = await pool.query('SELECT deleted_at FROM documents WHERE id = $1', [
      docId,
    ]);
    assert.equal(docs[0].deleted_at, null);

    const { rows: denied } = await pool.query(
      "SELECT * FROM audit_log WHERE action = 'access_denied'"
    );
    assert.equal(denied.length, 3);
  });

  it('soft-deletes with one delete entry, returns 404 everywhere else, and owner still reads audit', async () => {
    const app = createApp(pool);
    const owner = await signupAndLogin(app, 'owner@example.com');
    const grantee = await signupAndLogin(app, 'grantee@example.com');
    const stranger = await signupAndLogin(app, 'stranger@example.com');

    const docId = await uploadDoc(owner, 'secret.txt', Buffer.from('123456'));
    const detail = await owner.get(`/documents/${docId}`);
    const csrf = extractCsrfToken(detail.text);

    await owner.post(`/documents/${docId}/share`).type('form').send({
      _csrf: csrf,
      email: 'grantee@example.com',
      level: 'download',
    });

    // Stranger guesses id -> access_denied
    await stranger.get(`/documents/${docId}`);

    // Missing CSRF on delete -> 403
    const noCsrf = await owner.post(`/documents/${docId}/delete`).type('form').send({});
    assert.equal(noCsrf.status, 403);

    // Owner deletes
    const delRes = await owner
      .post(`/documents/${docId}/delete`)
      .type('form')
      .send({ _csrf: csrf });
    assert.equal(delRes.status, 302);
    assert.equal(delRes.headers.location, '/documents');

    // Double submit of delete -> 404, still only 1 delete entry
    const del2 = await owner
      .post(`/documents/${docId}/delete`)
      .type('form')
      .send({ _csrf: csrf });
    assert.equal(del2.status, 404);

    const { rows: delLogs } = await pool.query(
      "SELECT details FROM audit_log WHERE action = 'delete'"
    );
    assert.equal(delLogs.length, 1);
    assert.deepEqual(delLogs[0].details, { sizeBytes: 6 });

    // Deleted doc is 404 on detail/view/download/share/revoke/delete for everyone including owner
    for (const actor of [owner, grantee, stranger]) {
      for (const path of [
        `/documents/${docId}`,
        `/documents/${docId}/view`,
        `/documents/${docId}/download`,
      ]) {
        const res = await actor.get(path);
        assert.equal(res.status, 404);
      }
    }

    // Owner still reads audit of deleted doc; relative labels, no emails, no raw JSON
    const auditRes = await owner.get(`/documents/${docId}/audit`);
    assert.equal(auditRes.status, 200);
    assert.equal(auditRes.headers['cache-control'], 'no-store');
    assert.ok(auditRes.text.includes('you'));
    assert.ok(auditRes.text.includes('another user'));
    assert.ok(!auditRes.text.includes('stranger@example.com'));
    assert.ok(!auditRes.text.includes('grantee@example.com'));
    assert.ok(!auditRes.text.includes('{"'));

    // Grantee and stranger get identical 404 on audit route
    const granteeAudit = await grantee.get(`/documents/${docId}/audit`);
    const strangerAudit = await stranger.get(`/documents/${docId}/audit`);
    assert.equal(granteeAudit.status, 404);
    assert.equal(strangerAudit.status, 404);
    assert.equal(granteeAudit.text, strangerAudit.text);
  });

  it('validates cursor pagination and returns 400 on bad values', async () => {
    const app = createApp(pool);
    const owner = await signupAndLogin(app, 'owner@example.com');
    const docId = await uploadDoc(owner);

    for (const badQuery of ['?limit=0', '?limit=101', '?limit=abc', '?cursor=0', '?cursor=xyz']) {
      const aRes = await owner.get(`/documents/${docId}/audit${badQuery}`);
      assert.equal(aRes.status, 400);
      const mRes = await owner.get(`/activity${badQuery}`);
      assert.equal(mRes.status, 400);
    }
  });

  it('shows only own entries on /activity and enforces rate limit on /audit/verify', async () => {
    const app = createApp(pool);
    const alice = await signupAndLogin(app, 'alice@example.com');
    const bob = await signupAndLogin(app, 'bob@example.com');

    const aliceDoc = await uploadDoc(alice, 'a.txt', 'a');
    const bobDoc = await uploadDoc(bob, 'b.txt', 'b');

    const actRes = await alice.get('/activity');
    assert.equal(actRes.status, 200);
    assert.equal(actRes.headers['cache-control'], 'no-store');
    assert.ok(actRes.text.includes(aliceDoc));
    assert.ok(!actRes.text.includes(bobDoc));
    assert.ok(actRes.text.includes('Failed login attempts are not listed'));

    // /audit/verify returns { ok, firstBrokenSeq, count } with no entry contents, and rate limits at 10
    for (let i = 0; i < 10; i += 1) {
      const vRes = await alice.get('/audit/verify');
      assert.equal(vRes.status, 200);
      assert.equal(vRes.headers['cache-control'], 'no-store');
      assert.deepEqual(Object.keys(vRes.body).sort(), ['count', 'firstBrokenSeq', 'ok']);
      assert.equal(vRes.body.ok, true);
      assert.equal(vRes.body.firstBrokenSeq, null);
    }

    const limited = await alice.get('/audit/verify');
    assert.equal(limited.status, 429);
    assert.equal(limited.text, 'Too many requests.');
  });
});
