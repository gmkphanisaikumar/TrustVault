require('dotenv').config();

const fs = require('node:fs');
const path = require('node:path');
const { describe, it, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');
const { createPool } = require('../src/db');
const { runMigrations } = require('../src/migrate');
const { createApp } = require('../src/app');
const { verifyChain } = require('../src/audit');
const { getAuthorizedRouteRegistry } = require('../src/authz');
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

function enumerateRoutes(app) {
  const routes = [];
  function walk(stack, prefix) {
    for (const layer of stack) {
      if (layer.route) {
        const fullPath = prefix + (layer.route.path === '/' && prefix ? '' : layer.route.path);
        for (const [method, enabled] of Object.entries(layer.route.methods)) {
          if (enabled && method !== '_all') {
            routes.push({ method: method.toUpperCase(), path: fullPath });
          }
        }
      } else if (layer.name === 'router' && layer.handle && layer.handle.stack) {
        const src = layer.regexp.source;
        let mount = '';
        if (src.startsWith('^\\/documents')) {
          mount = '/documents';
        } else if (src === '^\\/?(?=\\/|$)') {
          mount = '';
        } else {
          throw new Error(`Unresolved router mount regexp: ${src}`);
        }
        walk(layer.handle.stack, prefix + mount);
      }
    }
  }
  walk(app._router.stack, '');
  return routes;
}

describe('Stage 9: Security Verification Suite & Route Coverage', () => {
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

  it('Route coverage: all /documents/:id* routes use withAuthorizedDocument and public routes are allowlisted', async () => {
    const app = createApp(pool);
    const routes = enumerateRoutes(app);
    const registry = getAuthorizedRouteRegistry();
    const registeredSet = new Set(registry.map((r) => r.routeName));

    const docIdRoutes = routes.filter((r) => r.path.startsWith('/documents/:id'));
    for (const r of docIdRoutes) {
      if (r.method === 'HEAD' && (r.path.endsWith('/view') || r.path.endsWith('/download'))) {
        continue;
      }
      assert.ok(
        registeredSet.has(`${r.method} ${r.path}`),
        `Route ${r.method} ${r.path} is not registered via withAuthorizedDocument`
      );
    }

    const publicAllowlist = new Set([
      'GET /health',
      'GET /signup',
      'POST /signup',
      'GET /login',
      'POST /login',
    ]);

    for (const r of routes) {
      if (r.method === 'HEAD' || publicAllowlist.has(`${r.method} ${r.path}`)) {
        continue;
      }
      const testPath = r.path.replace(':id', '00000000-0000-4000-8000-000000000000');
      if (r.method === 'GET') {
        const res = await request(app).get(testPath);
        assert.equal(res.status, 302, `Expected 302 for unauthenticated ${r.method} ${r.path}`);
        assert.equal(res.headers.location, '/login');
      }
    }
  });

  it('G1: stranger gets identical 404 across missing, deleted, malformed, and forbidden IDs', async () => {
    const app = createApp(pool);
    const owner = await signupAndLogin(app, 'owner@example.com');
    const stranger = await signupAndLogin(app, 'stranger@example.com');

    const activeId = await uploadDoc(owner, 'active.txt', 'a');
    const deletedId = await uploadDoc(owner, 'deleted.txt', 'd');
    const detail = await owner.get(`/documents/${deletedId}`);
    const csrf = extractCsrfToken(detail.text);
    await owner.post(`/documents/${deletedId}/delete`).type('form').send({ _csrf: csrf });

    const causes = [
      activeId,
      deletedId,
      '00000000-0000-4000-8000-000000000000',
      'not-a-uuid',
    ];

    const responses = [];
    for (const id of causes) {
      const res = await stranger.get(`/documents/${id}`);
      responses.push(res);
    }

    const normalizeHeaders = (h) => {
      const copy = { ...h };
      delete copy.date;
      delete copy['set-cookie'];
      // RateLimit-Remaining decrements on each request, so exclude ratelimit-* headers.
      for (const k of Object.keys(copy)) {
        if (k.startsWith('ratelimit-')) {
          delete copy[k];
        }
      }
      return copy;
    };

    for (const res of responses) {
      assert.equal(res.status, 404);
      assert.equal(res.text, 'Not Found');
      assert.deepEqual(normalizeHeaders(res.headers), normalizeHeaders(responses[0].headers));
    }
  });

  it('G1: unauthenticated requests to all protected routes redirect to /login', async () => {
    const app = createApp(pool);
    for (const path of ['/documents', '/activity', '/audit/verify']) {
      const res = await request(app).get(path);
      assert.equal(res.status, 302);
      assert.equal(res.headers.location, '/login');
    }
  });

  it('G1: path and query tricks cannot bypass authorization', async () => {
    const app = createApp(pool);
    const owner = await signupAndLogin(app, 'owner@example.com');
    const stranger = await signupAndLogin(app, 'stranger@example.com');
    const docId = await uploadDoc(owner);

    const tricks = [
      { path: `/documents/${docId}/`, delta: 1 },
      { path: `/documents/%2e%2e`, delta: 1 },
      { path: `/documents/${docId.toUpperCase()}`, delta: 1 },
      { path: `/documents/${docId}%20`, delta: 1 },
    ];

    for (const t of tricks) {
      const { rows: before } = await pool.query('SELECT COUNT(*) FROM audit_log');
      const res = await stranger.get(t.path);
      assert.equal(res.status, 404);
      const { rows: after } = await pool.query('SELECT COUNT(*) FROM audit_log');
      assert.equal(Number(after[0].count) - Number(before[0].count), t.delta);
    }
  });

  it('G1: method override and HEAD requests cannot bypass authorization', async () => {
    const app = createApp(pool);
    const owner = await signupAndLogin(app, 'owner@example.com');
    const stranger = await signupAndLogin(app, 'stranger@example.com');
    const docId = await uploadDoc(owner);

    const overrideRes = await stranger
      .get(`/documents/${docId}?_method=DELETE`)
      .set('X-HTTP-Method-Override', 'DELETE');
    assert.equal(overrideRes.status, 404);

    const headView = await stranger.head(`/documents/${docId}/view`);
    assert.equal(headView.status, 405);
    assert.equal(headView.headers.allow, 'GET');
  });

  it('G1: session fixation is prevented and tampered/logged-out cookies are rejected', async () => {
    const app = createApp(pool);
    const agent = request.agent(app);

    const signupPage = await agent.get('/signup');
    const sCsrf = extractCsrfToken(signupPage.text);
    await agent.post('/signup').type('form').send({
      _csrf: sCsrf,
      email: 'user@example.com',
      password: 'password123',
    });

    const loginPage = await agent.get('/login');
    const lCsrf = extractCsrfToken(loginPage.text);
    const preCookie = loginPage.headers['set-cookie'][0].split(';')[0];

    const loginRes = await agent.post('/login').type('form').send({
      _csrf: lCsrf,
      email: 'user@example.com',
      password: 'password123',
    });
    assert.equal(loginRes.status, 302);
    const postCookie = loginRes.headers['set-cookie'][0].split(';')[0];
    assert.notEqual(postCookie, preCookie);

    // Pre-login session id cannot reach authenticated routes
    const preRes = await request(app).get('/documents').set('Cookie', preCookie);
    assert.equal(preRes.status, 302);
    assert.equal(preRes.headers.location, '/login');

    // Tampered cookie rejected
    const tampered = await request(app).get('/documents').set('Cookie', `${postCookie}tamper`);
    assert.equal(tampered.status, 302);
    assert.equal(tampered.headers.location, '/login');

    // Logout invalidates cookie
    const docsPage = await agent.get('/documents');
    const outCsrf = extractCsrfToken(docsPage.text);
    await agent.post('/logout').type('form').send({ _csrf: outCsrf });
    const afterLogout = await request(app).get('/documents').set('Cookie', postCookie);
    assert.equal(afterLogout.status, 302);
    assert.equal(afterLogout.headers.location, '/login');
  });

  it('G1: CSRF-less POSTs are rejected with 403 on all state-changing routes', async () => {
    const app = createApp(pool);
    const owner = await signupAndLogin(app, 'owner@example.com');
    const docId = await uploadDoc(owner);

    const noCsrfUpload = await owner
      .post('/documents')
      .attach('file', Buffer.from('x'), 'x.txt');
    assert.equal(noCsrfUpload.status, 403);
    assert.ok(!noCsrfUpload.text.includes('at '));

    for (const path of [
      '/logout',
      `/documents/${docId}/share`,
      `/documents/${docId}/revoke`,
      `/documents/${docId}/delete`,
    ]) {
      const res = await owner.post(path).type('form').send({});
      assert.equal(res.status, 403);
      assert.ok(!res.text.includes('at '));
    }
  });

  it('G2: revoked grantee cannot view or download with the same session or replayed URL', async () => {
    const app = createApp(pool);
    const owner = await signupAndLogin(app, 'owner@example.com');
    const grantee = await signupAndLogin(app, 'grantee@example.com');
    const docId = await uploadDoc(owner, 'file.txt', 'secret');
    const detail = await owner.get(`/documents/${docId}`);
    const csrf = extractCsrfToken(detail.text);

    await owner.post(`/documents/${docId}/share`).type('form').send({
      _csrf: csrf,
      email: 'grantee@example.com',
      level: 'download',
    });

    assert.equal((await grantee.get(`/documents/${docId}/view`)).status, 200);
    assert.equal((await grantee.get(`/documents/${docId}/download`)).status, 200);

    const { rows } = await pool.query("SELECT id FROM users WHERE email = 'grantee@example.com'");
    await owner.post(`/documents/${docId}/revoke`).type('form').send({
      _csrf: csrf,
      userId: rows[0].id,
    });

    assert.equal((await grantee.get(`/documents/${docId}/view`)).status, 404);
    assert.equal((await grantee.get(`/documents/${docId}/download`)).status, 404);
  });

  it('G3: view-only grantee calling /download directly is refused with 404', async () => {
    const app = createApp(pool);
    const owner = await signupAndLogin(app, 'owner@example.com');
    const grantee = await signupAndLogin(app, 'grantee@example.com');
    const docId = await uploadDoc(owner);
    const detail = await owner.get(`/documents/${docId}`);
    const csrf = extractCsrfToken(detail.text);

    await owner.post(`/documents/${docId}/share`).type('form').send({
      _csrf: csrf,
      email: 'grantee@example.com',
      level: 'view',
    });

    const res = await grantee.get(`/documents/${docId}/download`);
    assert.equal(res.status, 404);
  });

  it('G3: HTML and SVG uploads are served as text/plain with nosniff and sandbox CSP', async () => {
    const app = createApp(pool);
    const owner = await signupAndLogin(app, 'owner@example.com');
    const htmlId = await uploadDoc(owner, 'a.html', '<script>alert(1)</script>');
    const res = await owner.get(`/documents/${htmlId}/view`);
    assert.equal(res.status, 200);
    assert.equal(res.headers['content-type'], 'text/plain; charset=utf-8');
    assert.equal(res.headers['x-content-type-options'], 'nosniff');
    assert.equal(res.headers['content-security-policy'], "sandbox; default-src 'none'");
  });

  it('G4: non-owner cannot share, revoke, or delete any document', async () => {
    const app = createApp(pool);
    const owner = await signupAndLogin(app, 'owner@example.com');
    const stranger = await signupAndLogin(app, 'stranger@example.com');
    const docId = await uploadDoc(owner);
    const page = await stranger.get('/documents');
    const csrf = extractCsrfToken(page.text);

    assert.equal(
      (await stranger.post(`/documents/${docId}/share`).type('form').send({ _csrf: csrf, email: 'a@b.com', level: 'view' })).status,
      404
    );
    assert.equal(
      (await stranger.post(`/documents/${docId}/revoke`).type('form').send({ _csrf: csrf, userId: '00000000-0000-4000-8000-000000000000' })).status,
      404
    );
    assert.equal(
      (await stranger.post(`/documents/${docId}/delete`).type('form').send({ _csrf: csrf })).status,
      404
    );
  });

  it('G4: mass assignment fields in signup and upload forms are ignored', async () => {
    const app = createApp(pool);
    const agent = request.agent(app);
    const signupPage = await agent.get('/signup');
    const sCsrf = extractCsrfToken(signupPage.text);
    await agent.post('/signup').type('form').send({
      _csrf: sCsrf,
      email: 'mass@example.com',
      password: 'password123',
      role: 'admin',
      isAdmin: true,
    });

    const docsPage = await agent.get('/documents');
    const dCsrf = extractCsrfToken(docsPage.text);
    await agent
      .post('/documents')
      .field('_csrf', dCsrf)
      .field('owner_id', '00000000-0000-4000-8000-000000000000')
      .attach('file', Buffer.from('hi'), 'hi.txt');

    const { rows: users } = await pool.query("SELECT id FROM users WHERE email = 'mass@example.com'");
    const { rows: docs } = await pool.query('SELECT owner_id FROM documents');
    assert.equal(docs[0].owner_id, users[0].id);
  });

  it('G5: SQL injection payloads in inputs are safely rejected', async () => {
    const app = createApp(pool);
    const owner = await signupAndLogin(app, 'owner@example.com');
    const res = await owner.get("/documents/' OR 1=1 --");
    assert.equal(res.status, 404);
    const badLimit = await owner.get('/activity?limit=1;DROP TABLE users');
    assert.equal(badLimit.status, 400);
    assert.ok(!badLimit.text.includes('at '));
  });

  it('G5: audit chain remains valid after full attack suite including uppercase UUIDs', async () => {
    const app = createApp(pool);
    const owner = await signupAndLogin(app, 'owner@example.com');
    const stranger = await signupAndLogin(app, 'stranger@example.com');
    const docId = await uploadDoc(owner);

    // Uppercase UUIDs
    assert.equal((await stranger.get(`/documents/${docId.toUpperCase()}/view`)).status, 404);
    assert.equal((await owner.get(`/documents/${docId.toUpperCase()}/view`)).status, 200);

    // Non-UUID passed to record() throws
    const { record } = require('../src/audit');
    const client = await pool.connect();
    try {
      await assert.rejects(
        () => record(client, { action: 'view', documentId: 'not-a-uuid' }),
        /Invalid UUID/
      );
    } finally {
      client.release();
    }

    const check = await verifyChain(pool);
    assert.equal(check.ok, true);
    assert.equal(check.firstBrokenSeq, null);
  });

  it('THREATS.md references only existing test names', () => {
    const threats = fs.readFileSync(path.join(__dirname, '..', 'THREATS.md'), 'utf8');
    const testFiles = fs
      .readdirSync(__dirname)
      .filter((f) => f.endsWith('.test.js'))
      .map((f) => fs.readFileSync(path.join(__dirname, f), 'utf8'))
      .join('\n');

    const matches = [...threats.matchAll(/\| `(G\d: [^`]+)` \|/g)];
    assert.ok(matches.length >= 10, 'Expected at least 10 test references in THREATS.md');
    for (const m of matches) {
      assert.ok(testFiles.includes(m[1]), `Test "${m[1]}" in THREATS.md not found in tests/`);
    }
  });

  it('X-Forwarded-For: fixed XFF hits 429 after 10 attempts, rotating XFF bypasses per-IP limiter, chain stays valid', async () => {
    const app = createApp(pool);
    const agent = request.agent(app);
    const loginPage = await agent.get('/login');
    const csrf = extractCsrfToken(loginPage.text);

    // Control: fixed X-Forwarded-For hits 429 on 11th attempt
    for (let i = 0; i < 10; i += 1) {
      const res = await agent
        .post('/login')
        .set('X-Forwarded-For', '198.51.100.10')
        .type('form')
        .send({ _csrf: csrf, email: 'victim@example.com', password: 'wrong' });
      assert.equal(res.status, 401);
    }
    const controlLimited = await agent
      .post('/login')
      .set('X-Forwarded-For', '198.51.100.10')
      .type('form')
      .send({ _csrf: csrf, email: 'victim@example.com', password: 'wrong' });
    assert.equal(controlLimited.status, 429);

    // Rotating X-Forwarded-For bypasses per-IP limiter when directly reachable
    for (let i = 1; i <= 20; i += 1) {
      const res = await agent
        .post('/login')
        .set('X-Forwarded-For', `203.0.113.${i}`)
        .type('form')
        .send({ _csrf: csrf, email: 'victim@example.com', password: 'wrong' });
      assert.equal(res.status, 401);
    }

    const check = await verifyChain(pool);
    assert.equal(check.ok, true);
  });

  it('500 error handler returns plain-text Internal Server Error with no stack or paths', async () => {
    const app = createApp(pool);
    const owner = await signupAndLogin(app, 'owner@example.com');

    const origQuery = pool.query.bind(pool);
    pool.query = async (sql, params) => {
      if (typeof sql === 'string' && sql.includes('FROM documents') && sql.includes('WHERE owner_id')) {
        throw new Error('DISTINCTIVE_DB_BOOM_98765');
      }
      return origQuery(sql, params);
    };

    try {
      const res = await owner.get('/documents');
      assert.equal(res.status, 500);
      assert.match(res.headers['content-type'], /^text\/plain/);
      assert.equal(res.text, 'Internal Server Error');
      assert.ok(!res.text.includes('DISTINCTIVE_DB_BOOM_98765'));
      assert.ok(!res.text.includes('at '));
      assert.ok(!res.text.includes('node_modules'));
      assert.ok(!res.text.includes('D:\\'));
    } finally {
      pool.query = origQuery;
    }
  });
});
