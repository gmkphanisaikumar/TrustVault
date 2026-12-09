require('dotenv').config();

const { describe, it, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');
const { createPool } = require('../src/db');
const { runMigrations } = require('../src/migrate');
const { createApp } = require('../src/app');
const {
  LIST_OWNED_SQL,
  LIST_SHARED_SQL,
  sanitizeFilename,
  detectMimeType,
  createDocumentsRouter,
} = require('../src/routes/documents');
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

describe('Stage 5: Document Upload, List, Detail Page', () => {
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

  it('throws when creating documents router without csrfProtection', () => {
    assert.throws(
      () => createDocumentsRouter(pool, {}),
      /csrfProtection middleware is required/
    );
  });

  it('never selects content in list queries', () => {
    assert.ok(!LIST_OWNED_SQL.toLowerCase().includes('content'));
    assert.ok(!LIST_SHARED_SQL.toLowerCase().includes('content'));
  });

  it('sanitizes hostile and unicode filenames', () => {
    assert.equal(sanitizeFilename('../../etc/passwd'), 'passwd');
    assert.equal(sanitizeFilename('..\\..\\windows\\system32\\cmd.exe'), 'cmd.exe');
    assert.equal(sanitizeFilename('.'), 'untitled');
    assert.equal(sanitizeFilename('..'), 'untitled');
    assert.equal(sanitizeFilename('evil\u202E.exe'), 'evil.exe');
    assert.equal(sanitizeFilename('a"b\'c\r\nd.txt'), 'abcd.txt');
    assert.equal(sanitizeFilename(Buffer.from('résumé.pdf', 'utf8').toString('latin1')), 'résumé.pdf');
    assert.equal(sanitizeFilename(Buffer.from('日本語.txt', 'utf8').toString('latin1')), '日本語.txt');
    assert.equal(Array.from(sanitizeFilename('a'.repeat(300))).length, 255);
  });

  it('detects mime_type from magic bytes including WebP', () => {
    assert.equal(detectMimeType(Buffer.from('%PDF-1.7\n')), 'application/pdf');
    assert.equal(
      detectMimeType(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])),
      'image/png'
    );
    assert.equal(
      detectMimeType(Buffer.from('RIFF\x12\x34\x56\x78WEBPrest')),
      'image/webp'
    );
    assert.equal(detectMimeType(Buffer.from('hello world\n')), 'text/plain');
    assert.equal(detectMimeType(Buffer.from([0x00, 0x01, 0x02])), 'application/octet-stream');
  });

  it('uploads a document, creates 1 upload audit entry, sets Cache-Control: no-store, and is private by default', async () => {
    const app = createApp(pool);
    const agent = await signupAndLogin(app, 'owner@example.com');

    const docsPage = await agent.get('/documents');
    assert.equal(docsPage.status, 200);
    assert.equal(docsPage.headers['cache-control'], 'no-store');
    const csrf = extractCsrfToken(docsPage.text);

    const uploadRes = await agent
      .post('/documents')
      .field('_csrf', csrf)
      .field('owner_id', '00000000-0000-4000-8000-000000000000')
      .field('mime_type', 'text/html')
      .attach('file', Buffer.from('hello trustvault'), {
        filename: '<img src=x onerror=alert(1)>.txt',
        contentType: 'text/html',
      });

    assert.equal(uploadRes.status, 302);
    assert.match(uploadRes.headers.location, /^\/documents\/[0-9a-f-]{36}$/);

    const { rows: docs } = await pool.query('SELECT * FROM documents');
    assert.equal(docs.length, 1);
    assert.equal(docs[0].mime_type, 'text/plain');
    assert.equal(docs[0].original_name, '<img src=x onerror=alert(1)>.txt');

    const { rows: perms } = await pool.query('SELECT * FROM permissions');
    assert.equal(perms.length, 0);

    const { rows: logs } = await pool.query(
      "SELECT action, document_id FROM audit_log WHERE action = 'upload'"
    );
    assert.equal(logs.length, 1);
    assert.equal(logs[0].document_id, docs[0].id);

    // Detail page renders escaped filename and share controls for owner
    const detailRes = await agent.get(uploadRes.headers.location);
    assert.equal(detailRes.status, 200);
    assert.equal(detailRes.headers['cache-control'], 'no-store');
    assert.ok(detailRes.text.includes('&lt;img src=x onerror=alert(1)&gt;.txt'));
    assert.ok(!detailRes.text.includes('<img src=x onerror=alert(1)>'));
    assert.ok(detailRes.text.includes('Sharing'));
  });

  it('leaves no document row if record() throws during upload', async () => {
    let failUploadAudit = false;
    const { record } = require('../src/audit');
    const app = createApp(pool, {
      recordFn: async (client, entry) => {
        if (failUploadAudit && entry.action === 'upload') {
          throw new Error('audit failure');
        }
        return record(client, entry);
      },
    });

    const agent = await signupAndLogin(app, 'owner@example.com');
    const docsPage = await agent.get('/documents');
    const csrf = extractCsrfToken(docsPage.text);

    failUploadAudit = true;
    const res = await agent
      .post('/documents')
      .field('_csrf', csrf)
      .attach('file', Buffer.from('hello'), 'test.txt');

    assert.equal(res.status, 500);
    const { rows: docs } = await pool.query('SELECT * FROM documents');
    assert.equal(docs.length, 0);
  });

  it('hides documents from strangers (404 + access_denied) and adds no audit entry when view grantee loads detail page', async () => {
    const app = createApp(pool);
    const ownerAgent = await signupAndLogin(app, 'owner@example.com');
    const strangerAgent = await signupAndLogin(app, 'stranger@example.com');
    const granteeAgent = await signupAndLogin(app, 'grantee@example.com');

    const docsPage = await ownerAgent.get('/documents');
    const csrf = extractCsrfToken(docsPage.text);
    const uploadRes = await ownerAgent
      .post('/documents')
      .field('_csrf', csrf)
      .attach('file', Buffer.from('secret'), 'secret.txt');

    const docUrl = uploadRes.headers.location;
    const docId = docUrl.split('/').pop();

    // Stranger cannot see it in list or by ID
    const strangerList = await strangerAgent.get('/documents');
    assert.ok(!strangerList.text.includes('secret.txt'));

    const strangerDetail = await strangerAgent.get(docUrl);
    assert.equal(strangerDetail.status, 404);
    assert.equal(strangerDetail.text, 'Not Found');

    const { rows: deniedLogs } = await pool.query(
      "SELECT * FROM audit_log WHERE action = 'access_denied'"
    );
    assert.equal(deniedLogs.length, 1);

    // Grant view permission to grantee and verify loading detail page adds NO audit entry
    const { rows: granteeRows } = await pool.query(
      "SELECT id FROM users WHERE email = 'grantee@example.com'"
    );
    const { rows: ownerRows } = await pool.query(
      "SELECT id FROM users WHERE email = 'owner@example.com'"
    );
    await pool.query(
      "INSERT INTO permissions (document_id, user_id, level, granted_by) VALUES ($1, $2, 'view', $3)",
      [docId, granteeRows[0].id, ownerRows[0].id]
    );

    const { rows: beforeLogs } = await pool.query('SELECT COUNT(*) FROM audit_log');
    const granteeDetail = await granteeAgent.get(docUrl);
    assert.equal(granteeDetail.status, 200);
    assert.ok(!granteeDetail.text.includes('Sharing'));
    const { rows: afterLogs } = await pool.query('SELECT COUNT(*) FROM audit_log');
    assert.equal(afterLogs[0].count, beforeLogs[0].count);
  });

  it('rejects over-limit files, zero-byte files, missing CSRF, and unauthenticated uploads', async () => {
    const app = createApp(pool);

    // Unauthenticated upload refused
    const unauthRes = await request(app)
      .post('/documents')
      .attach('file', Buffer.from('hello'), 'test.txt');
    assert.equal(unauthRes.status, 302);
    assert.equal(unauthRes.headers.location, '/login');

    const agent = await signupAndLogin(app, 'owner@example.com');
    const docsPage = await agent.get('/documents');
    const csrf = extractCsrfToken(docsPage.text);

    // Missing CSRF on POST /documents
    const noCsrfRes = await agent
      .post('/documents')
      .attach('file', Buffer.from('hello'), 'test.txt');
    assert.equal(noCsrfRes.status, 403);

    // Missing CSRF on POST /documents/other
    const otherPostRes = await agent.post('/documents/other').send({});
    assert.equal(otherPostRes.status, 403);

    // Over 10 MB file rejected cleanly
    const bigBuffer = Buffer.alloc(10 * 1024 * 1024 + 1, 'a');
    const bigRes = await agent
      .post('/documents')
      .field('_csrf', csrf)
      .attach('file', bigBuffer, 'big.txt');
    assert.equal(bigRes.status, 413);
    assert.equal(bigRes.text, 'File exceeds the 10 MB limit.');

    // Zero-byte file rejected cleanly
    const emptyRes = await agent
      .post('/documents')
      .field('_csrf', csrf)
      .attach('file', Buffer.alloc(0), 'empty.txt');
    assert.equal(emptyRes.status, 400);

    const { rows } = await pool.query('SELECT * FROM documents');
    assert.equal(rows.length, 0);
  });

  it('ignores injected recordFn and denyAndLogFn when NODE_ENV=production', async () => {
    const prevEnv = process.env.NODE_ENV;
    const prevSecret = process.env.SESSION_SECRET;
    try {
      process.env.NODE_ENV = 'production';
      process.env.SESSION_SECRET = 'a-very-strong-production-secret-value';

      let fakeRecordCalled = false;
      let fakeDenyCalled = false;

      const app = createApp(pool, {
        recordFn: async () => {
          fakeRecordCalled = true;
          throw new Error('should not be called');
        },
        denyAndLogFn: async () => {
          fakeDenyCalled = true;
          throw new Error('should not be called');
        },
      });

      const agent = request.agent(app);
      const signupPage = await agent.get('/signup').set('X-Forwarded-Proto', 'https');
      const csrf = extractCsrfToken(signupPage.text);
      const preCookie = signupPage.headers['set-cookie'][0].split(';')[0];

      const res = await request(app)
        .post('/signup')
        .set('X-Forwarded-Proto', 'https')
        .set('Cookie', preCookie)
        .type('form')
        .send({ _csrf: csrf, email: 'prod-check@example.com', password: 'password123' });

      assert.equal(res.status, 302);
      assert.equal(fakeRecordCalled, false);
      assert.equal(fakeDenyCalled, false);

      const { rows: logs } = await pool.query("SELECT action FROM audit_log WHERE action = 'signup'");
      assert.equal(logs.length, 1);
    } finally {
      process.env.NODE_ENV = prevEnv;
      if (prevSecret === undefined) delete process.env.SESSION_SECRET;
      else process.env.SESSION_SECRET = prevSecret;
    }
  });

  it('escapes <script>alert(1)</script>.txt in list and detail pages', async () => {
    const app = createApp(pool);
    const agent = await signupAndLogin(app, 'xss@example.com');
    const docsPage = await agent.get('/documents');
    const csrf = extractCsrfToken(docsPage.text);

    const uploadRes = await agent
      .post('/documents')
      .field('_csrf', csrf)
      .attach('file', Buffer.from('hello'), '<script>alert(1)</script>.txt');
    assert.equal(uploadRes.status, 302);

    const listRes = await agent.get('/documents');
    assert.equal(listRes.status, 200);
    assert.ok(!listRes.text.includes('<script>'));

    const detailRes = await agent.get(uploadRes.headers.location);
    assert.equal(detailRes.status, 200);
    assert.ok(!detailRes.text.includes('<script>'));
  });
});
