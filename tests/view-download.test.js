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

async function uploadDoc(agent, filename, buffer) {
  const docsPage = await agent.get('/documents');
  const csrf = extractCsrfToken(docsPage.text);
  const res = await agent
    .post('/documents')
    .field('_csrf', csrf)
    .attach('file', buffer, filename);
  assert.equal(res.status, 302);
  return res.headers.location.split('/').pop();
}

describe('Stage 7: View & Download', () => {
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

  it('throws when creating documents router without downloadLimiter', () => {
    const noop = (req, res, next) => next();
    assert.throws(
      () =>
        createDocumentsRouter(pool, {
          csrfProtection: noop,
          docLimiter: noop,
          uploadLimiter: noop,
          shareLimiter: noop,
        }),
      /downloadLimiter middleware is required/
    );
  });

  it('enforces G1, G3, and HEAD 405 on /view and /download', async () => {
    const app = createApp(pool);
    const owner = await signupAndLogin(app, 'owner@example.com');
    const viewGrantee = await signupAndLogin(app, 'view@example.com');
    const stranger = await signupAndLogin(app, 'stranger@example.com');

    const docId = await uploadDoc(owner, 'note.txt', Buffer.from('secret text'));
    const detail = await owner.get(`/documents/${docId}`);
    const csrf = extractCsrfToken(detail.text);

    await owner.post(`/documents/${docId}/share`).type('form').send({
      _csrf: csrf,
      email: 'view@example.com',
      level: 'view',
    });

    // Unauthenticated redirected, no entry
    const unauthView = await request(app).get(`/documents/${docId}/view`);
    assert.equal(unauthView.status, 302);
    assert.equal(unauthView.headers.location, '/login');

    // HEAD returns 405 Allow: GET with no audit entry
    const headView = await stranger.head(`/documents/${docId}/view`);
    assert.equal(headView.status, 405);
    assert.equal(headView.headers.allow, 'GET');

    const headDl = await stranger.head(`/documents/${docId}/download`);
    assert.equal(headDl.status, 405);
    assert.equal(headDl.headers.allow, 'GET');

    // Stranger gets identical 404 on real and random IDs
    const randomId = '00000000-0000-4000-8000-000000000000';
    for (const url of [
      `/documents/${docId}/view`,
      `/documents/${docId}/download`,
      `/documents/${randomId}/view`,
      `/documents/${randomId}/download`,
    ]) {
      const res = await stranger.get(url);
      assert.equal(res.status, 404);
      assert.equal(res.text, 'Not Found');
    }

    // G3: view grantee calling /download gets 404 + access_denied(download)
    const g3Res = await viewGrantee.get(`/documents/${docId}/download`);
    assert.equal(g3Res.status, 404);
    assert.equal(g3Res.text, 'Not Found');

    const { rows: denied } = await pool.query(
      "SELECT details FROM audit_log WHERE action = 'access_denied' ORDER BY seq DESC LIMIT 1"
    );
    assert.deepEqual(denied[0].details, { attemptedAction: 'download' });
  });

  it('serves view with route CSP (not helmet), nosniff, no-store, and text/plain; charset=utf-8', async () => {
    const app = createApp(pool);
    const owner = await signupAndLogin(app, 'owner@example.com');

    const txtId = await uploadDoc(owner, 'xss.html', Buffer.from('<script>alert(1)</script>'));
    const txtRes = await owner.get(`/documents/${txtId}/view`);
    assert.equal(txtRes.status, 200);
    assert.equal(txtRes.headers['content-type'], 'text/plain; charset=utf-8');
    assert.equal(txtRes.headers['x-content-type-options'], 'nosniff');
    assert.equal(txtRes.headers['content-security-policy'], "sandbox; default-src 'none'");
    assert.equal(txtRes.headers['cache-control'], 'no-store');
    assert.equal(txtRes.headers['content-disposition'], 'inline');
    assert.equal(txtRes.headers.etag, undefined);
    assert.equal(txtRes.text, '<script>alert(1)</script>');

    const svgId = await uploadDoc(owner, 'xss.svg', Buffer.from('<svg onload="alert(1)"></svg>'));
    const svgRes = await owner.get(`/documents/${svgId}/view`);
    assert.equal(svgRes.status, 200);
    assert.equal(svgRes.headers['content-type'], 'text/plain; charset=utf-8');
    assert.equal(svgRes.headers['content-security-policy'], "sandbox; default-src 'none'");

    const pdfId = await uploadDoc(owner, 'doc.pdf', Buffer.from('%PDF-1.7\nhello'));
    const pdfRes = await owner.get(`/documents/${pdfId}/view`);
    assert.equal(pdfRes.status, 200);
    assert.equal(pdfRes.headers['content-type'], 'application/pdf');
    assert.equal(pdfRes.headers['content-security-policy'], "default-src 'none'");
    assert.equal(pdfRes.headers['x-content-type-options'], 'nosniff');
  });

  it('refuses inline view for application/octet-stream with 415 and no audit entry, and hides View button', async () => {
    const app = createApp(pool);
    const owner = await signupAndLogin(app, 'owner@example.com');

    const binId = await uploadDoc(owner, 'bin.dat', Buffer.from([0x00, 0x01, 0x02, 0x03]));
    const detail = await owner.get(`/documents/${binId}`);
    assert.ok(!detail.text.includes(`/documents/${binId}/view`));
    assert.ok(detail.text.includes(`/documents/${binId}/download`));

    const { rows: beforeLogs } = await pool.query('SELECT COUNT(*) FROM audit_log');
    const viewRes = await owner.get(`/documents/${binId}/view`);
    assert.equal(viewRes.status, 415);
    const { rows: afterLogs } = await pool.query('SELECT COUNT(*) FROM audit_log');
    assert.equal(afterLogs[0].count, beforeLogs[0].count);
  });

  it('enforces G2 on view and download with same session, replayed URL, and If-None-Match', async () => {
    const app = createApp(pool);
    const owner = await signupAndLogin(app, 'owner@example.com');
    const grantee = await signupAndLogin(app, 'grantee@example.com');

    const docId = await uploadDoc(owner, 'file.txt', Buffer.from('hello world'));
    const detail = await owner.get(`/documents/${docId}`);
    const csrf = extractCsrfToken(detail.text);

    await owner.post(`/documents/${docId}/share`).type('form').send({
      _csrf: csrf,
      email: 'grantee@example.com',
      level: 'download',
    });

    const v1 = await grantee
      .get(`/documents/${docId}/view`)
      .set('If-None-Match', '"anything"');
    assert.equal(v1.status, 200);
    assert.equal(v1.text, 'hello world');

    const d1 = await grantee.get(`/documents/${docId}/download`);
    assert.equal(d1.status, 200);
    assert.equal(d1.body.toString('utf8'), 'hello world');

    // Revoke
    const { rows: granteeRows } = await pool.query(
      "SELECT id FROM users WHERE email = 'grantee@example.com'"
    );
    await owner.post(`/documents/${docId}/revoke`).type('form').send({
      _csrf: csrf,
      userId: granteeRows[0].id,
    });

    const v2 = await grantee
      .get(`/documents/${docId}/view`)
      .set('If-None-Match', '"anything"');
    assert.equal(v2.status, 404);

    const d2 = await grantee.get(`/documents/${docId}/download`);
    assert.equal(d2.status, 404);
  });

  it('prevents header injection from hostile stored filename on download', async () => {
    const app = createApp(pool);
    const owner = await signupAndLogin(app, 'owner@example.com');
    const docId = await uploadDoc(owner, 'normal.txt', Buffer.from('data'));

    await pool.query(
      'UPDATE documents SET original_name = $1 WHERE id = $2',
      ['evil"\r\nX-Injected: true; café (1)*.txt', docId]
    );

    const res = await owner.get(`/documents/${docId}/download`);
    assert.equal(res.status, 200);
    assert.equal(res.headers['x-injected'], undefined);
    assert.ok(res.headers['content-disposition'].startsWith('attachment; filename="'));
    assert.ok(res.headers['content-disposition'].includes("filename*=UTF-8''"));
  });

  it('returns 500 and no bytes if record() throws during view/download', async () => {
    const { record } = require('../src/audit');
    let failRead = false;
    const app = createApp(pool, {
      recordFn: async (client, entry) => {
        if (failRead && (entry.action === 'view' || entry.action === 'download')) {
          throw new Error('audit failure');
        }
        return record(client, entry);
      },
    });

    const owner = await signupAndLogin(app, 'owner@example.com');
    const docId = await uploadDoc(owner, 'secret.txt', Buffer.from('top-secret-bytes'));

    failRead = true;
    const viewRes = await owner.get(`/documents/${docId}/view`);
    assert.equal(viewRes.status, 500);
    assert.ok(!viewRes.text.includes('top-secret-bytes'));

    const dlRes = await owner.get(`/documents/${docId}/download`);
    assert.equal(dlRes.status, 500);
    assert.ok(!dlRes.text.includes('top-secret-bytes'));
  });

  it('HEAD /view and /download return 405 Allow: GET with zero audit entries for all actors', async () => {
    const app = createApp(pool);
    const owner = await signupAndLogin(app, 'owner@example.com');
    const viewGrantee = await signupAndLogin(app, 'view@example.com');
    const downloadGrantee = await signupAndLogin(app, 'download@example.com');
    const stranger = await signupAndLogin(app, 'stranger@example.com');

    const docId = await uploadDoc(owner, 'note.txt', Buffer.from('hello'));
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

    for (const actor of [owner, viewGrantee, downloadGrantee, stranger]) {
      for (const path of [`/documents/${docId}/view`, `/documents/${docId}/download`]) {
        const { rows: before } = await pool.query('SELECT COUNT(*) FROM audit_log');
        const res = await actor.head(path);
        assert.equal(res.status, 405);
        assert.equal(res.headers.allow, 'GET');
        const { rows: after } = await pool.query('SELECT COUNT(*) FROM audit_log');
        assert.equal(after[0].count, before[0].count);
      }
    }
  });

  it('writes exactly one view/download audit entry with actor, document_id, and {sizeBytes, mimeType} only', async () => {
    const app = createApp(pool);
    const owner = await signupAndLogin(app, 'owner@example.com');
    const docId = await uploadDoc(owner, 'secret-name.txt', Buffer.from('12345'));

    const { rows: ownerRows } = await pool.query(
      "SELECT id FROM users WHERE email = 'owner@example.com'"
    );
    const ownerId = ownerRows[0].id;

    const vRes = await owner.get(`/documents/${docId}/view`);
    assert.equal(vRes.status, 200);

    const dRes = await owner.get(`/documents/${docId}/download`);
    assert.equal(dRes.status, 200);

    const { rows: logs } = await pool.query(
      "SELECT action, actor_user_id, document_id, details FROM audit_log WHERE action IN ('view', 'download') ORDER BY seq ASC"
    );
    assert.equal(logs.length, 2);
    assert.equal(logs[0].action, 'view');
    assert.equal(logs[0].actor_user_id, ownerId);
    assert.equal(logs[0].document_id, docId);
    assert.deepEqual(logs[0].details, { sizeBytes: 5, mimeType: 'text/plain' });

    assert.equal(logs[1].action, 'download');
    assert.equal(logs[1].actor_user_id, ownerId);
    assert.equal(logs[1].document_id, docId);
    assert.deepEqual(logs[1].details, { sizeBytes: 5, mimeType: 'text/plain' });
  });

  it('unauthenticated GET /view and /download redirect to /login and add no audit entry', async () => {
    const app = createApp(pool);
    const owner = await signupAndLogin(app, 'owner@example.com');
    const docId = await uploadDoc(owner, 'note.txt', Buffer.from('hello'));

    const { rows: before } = await pool.query('SELECT COUNT(*) FROM audit_log');

    const vRes = await request(app).get(`/documents/${docId}/view`);
    assert.equal(vRes.status, 302);
    assert.equal(vRes.headers.location, '/login');

    const dRes = await request(app).get(`/documents/${docId}/download`);
    assert.equal(dRes.status, 302);
    assert.equal(dRes.headers.location, '/login');

    const { rows: after } = await pool.query('SELECT COUNT(*) FROM audit_log');
    assert.equal(after[0].count, before[0].count);
  });
});
