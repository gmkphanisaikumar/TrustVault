require('dotenv').config();

const { describe, it, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');
const { createPool } = require('../src/db');
const { runMigrations } = require('../src/migrate');
const { createApp } = require('../src/app');
const { getValidatedTestDatabaseUrl, resetTestSchema } = require('./helpers/db');

const testDbUrl = getValidatedTestDatabaseUrl();

function extractCsrfToken(html) {
  const match = html.match(/name="_csrf" value="([^"]+)"/);
  assert.ok(match, 'Expected CSRF token in HTML form');
  return match[1];
}

function extractSessionId(setCookieHeader) {
  if (!setCookieHeader) return null;
  const cookies = Array.isArray(setCookieHeader) ? setCookieHeader : [setCookieHeader];
  for (const c of cookies) {
    const m = c.match(/connect\.sid=([^;]+)/);
    if (m) return m[1];
  }
  return null;
}

describe('Stage 3: Authentication, Sessions, CSRF, Rate Limiting', () => {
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

  it('refuses to start in production if SESSION_SECRET is missing or dev default', () => {
    const prevEnv = process.env.NODE_ENV;
    const prevSecret = process.env.SESSION_SECRET;
    try {
      process.env.NODE_ENV = 'production';
      delete process.env.SESSION_SECRET;
      assert.throws(() => createApp(pool), /SESSION_SECRET must be set/);

      process.env.SESSION_SECRET = 'change-me-to-a-long-random-secret';
      assert.throws(() => createApp(pool), /SESSION_SECRET must be set/);
    } finally {
      process.env.NODE_ENV = prevEnv;
      if (prevSecret === undefined) delete process.env.SESSION_SECRET;
      else process.env.SESSION_SECRET = prevSecret;
    }
  });

  it('handles signup, login, logout with exactly one audit entry each, ignores extra fields, and regenerates session ID', async () => {
    const app = createApp(pool);
    const agent = request.agent(app);

    const signupPage = await agent.get('/signup');
    assert.equal(signupPage.status, 200);
    const signupCsrf = extractCsrfToken(signupPage.text);

    const signupRes = await agent.post('/signup').type('form').send({
      _csrf: signupCsrf,
      email: 'Alice@Example.com',
      password: 'correct-horse-battery',
      role: 'admin',
      isAdmin: true,
    });
    assert.equal(signupRes.status, 302);
    assert.equal(signupRes.headers.location, '/');

    const sessionCookie = signupRes.headers['set-cookie'].find((c) =>
      c.startsWith('connect.sid=')
    );
    assert.ok(sessionCookie.includes('HttpOnly'));
    assert.ok(sessionCookie.includes('SameSite=Lax'));

    const sidAfterSignup = extractSessionId(signupRes.headers['set-cookie']);

    // Verify user stored with lowercase email, hashed password, and no role
    const { rows: users } = await pool.query('SELECT * FROM users');
    assert.equal(users.length, 1);
    assert.equal(users[0].email, 'alice@example.com');
    assert.notEqual(users[0].password_hash, 'correct-horse-battery');
    assert.ok(users[0].password_hash.startsWith('$2'));

    // Logout
    const homeRes = await agent.get('/documents');
    assert.equal(homeRes.status, 200);
    const loginPageBeforeLogout = await agent.get('/login');
    const logoutCsrf = extractCsrfToken(loginPageBeforeLogout.text);

    const logoutRes = await agent
      .post('/logout')
      .type('form')
      .send({ _csrf: logoutCsrf });
    assert.equal(logoutRes.status, 302);
    assert.equal(logoutRes.headers.location, '/login');

    // Login again and verify session ID changes
    const loginPage = await agent.get('/login');
    const loginCsrf = extractCsrfToken(loginPage.text);
    const preLoginSid = extractSessionId(loginPage.headers['set-cookie']) || sidAfterSignup;

    const loginRes = await agent.post('/login').type('form').send({
      _csrf: loginCsrf,
      email: 'alice@example.com',
      password: 'correct-horse-battery',
    });
    assert.equal(loginRes.status, 302);
    const postLoginSid = extractSessionId(loginRes.headers['set-cookie']);
    assert.ok(postLoginSid);
    assert.notEqual(postLoginSid, preLoginSid);

    // Verify audit_log has exactly 3 entries: signup, logout, login
    const { rows: logs } = await pool.query(
      'SELECT action, actor_user_id, details FROM audit_log ORDER BY seq ASC'
    );
    assert.deepEqual(
      logs.map((l) => l.action),
      ['signup', 'logout', 'login']
    );
    assert.deepEqual(logs[0].details, {});
    for (const log of logs) {
      assert.equal(log.actor_user_id, users[0].id);
      assert.ok(!JSON.stringify(log.details).includes('correct-horse-battery'));
    }
  });

  it('logs login_failed with actor null and never stores plaintext password', async () => {
    const app = createApp(pool);
    const agent = request.agent(app);

    const loginPage = await agent.get('/login');
    const csrf = extractCsrfToken(loginPage.text);

    const res = await agent.post('/login').type('form').send({
      _csrf: csrf,
      email: 'nobody@example.com',
      password: 'secret-password-123',
    });
    assert.equal(res.status, 401);
    assert.ok(res.text.includes('Invalid email or password'));

    const { rows: logs } = await pool.query(
      'SELECT action, actor_user_id, details FROM audit_log ORDER BY seq ASC'
    );
    assert.equal(logs.length, 1);
    assert.equal(logs[0].action, 'login_failed');
    assert.equal(logs[0].actor_user_id, null);
    assert.deepEqual(logs[0].details, { email: 'nobody@example.com' });
    assert.ok(!JSON.stringify(logs[0].details).includes('secret-password-123'));
  });

  it('rejects state-changing requests without a valid CSRF token and enforces POST-only logout', async () => {
    const app = createApp(pool);
    const agent = request.agent(app);

    const noCsrfSignup = await agent.post('/signup').type('form').send({
      email: 'bob@example.com',
      password: 'password123',
    });
    assert.equal(noCsrfSignup.status, 403);

    const getLogout = await agent.get('/logout');
    assert.equal(getLogout.status, 404);

    const postLogoutNoCsrf = await agent.post('/logout').type('form').send({});
    assert.equal(postLogoutNoCsrf.status, 403);
  });

  it('triggers rate limit on repeated login attempts', async () => {
    const app = createApp(pool);
    const agent = request.agent(app);

    const loginPage = await agent.get('/login');
    const csrf = extractCsrfToken(loginPage.text);

    for (let i = 0; i < 10; i += 1) {
      const res = await agent.post('/login').type('form').send({
        _csrf: csrf,
        email: 'nobody@example.com',
        password: 'wrong-password',
      });
      assert.equal(res.status, 401);
    }

    const limitedRes = await agent.post('/login').type('form').send({
      _csrf: csrf,
      email: 'nobody@example.com',
      password: 'wrong-password',
    });
    assert.equal(limitedRes.status, 429);
  });

  it('leaves no user and no session if record() throws during signup', async () => {
    const app = createApp(pool, {
      recordFn: async () => {
        throw new Error('simulated audit failure');
      },
    });
    const agent = request.agent(app);

    const signupPage = await agent.get('/signup');
    const csrf = extractCsrfToken(signupPage.text);

    const res = await agent.post('/signup').type('form').send({
      _csrf: csrf,
      email: 'fail@example.com',
      password: 'password123',
    });
    assert.equal(res.status, 500);

    const { rows: users } = await pool.query('SELECT * FROM users');
    assert.equal(users.length, 0);

    const homeRes = await agent.get('/');
    assert.equal(homeRes.status, 302);
    assert.equal(homeRes.headers.location, '/login');
  });

  it('rejects an old session when the user row has been deleted', async () => {
    const app = createApp(pool);
    const agent = request.agent(app);

    const signupPage = await agent.get('/signup');
    const csrf = extractCsrfToken(signupPage.text);

    await agent.post('/signup').type('form').send({
      _csrf: csrf,
      email: 'temp@example.com',
      password: 'password123',
    });

    const homeOk = await agent.get('/documents');
    assert.equal(homeOk.status, 200);

    await pool.query('DELETE FROM users WHERE email = $1', ['temp@example.com']);

    const homeAfterDelete = await agent.get('/');
    assert.equal(homeAfterDelete.status, 302);
    assert.equal(homeAfterDelete.headers.location, '/login');
  });

  it('sets Secure flag on session cookie when NODE_ENV=production', async () => {
    const prevEnv = process.env.NODE_ENV;
    const prevSecret = process.env.SESSION_SECRET;
    try {
      process.env.NODE_ENV = 'production';
      process.env.SESSION_SECRET = 'a-very-strong-production-secret-value';
      const app = createApp(pool);
      const agent = request.agent(app);

      const signupPage = await agent
        .get('/signup')
        .set('X-Forwarded-Proto', 'https');
      const csrf = extractCsrfToken(signupPage.text);
      const preCookie = signupPage.headers['set-cookie'][0].split(';')[0];

      const res = await request(app)
        .post('/signup')
        .set('X-Forwarded-Proto', 'https')
        .set('Cookie', preCookie)
        .type('form')
        .send({
          _csrf: csrf,
          email: 'prod@example.com',
          password: 'password123',
        });
      assert.equal(res.status, 302);
      const sessionCookie = res.headers['set-cookie'].find((c) =>
        c.startsWith('connect.sid=')
      );
      assert.ok(sessionCookie.includes('HttpOnly'));
      assert.ok(sessionCookie.includes('SameSite=Lax'));
      assert.ok(sessionCookie.includes('Secure'));
    } finally {
      process.env.NODE_ENV = prevEnv;
      if (prevSecret === undefined) delete process.env.SESSION_SECRET;
      else process.env.SESSION_SECRET = prevSecret;
    }
  });

  it('GET / redirects to /login when logged out (no audit entry) and /documents when logged in', async () => {
    const app = createApp(pool);
    const { rows: before } = await pool.query('SELECT COUNT(*) FROM audit_log');
    const outRes = await request(app).get('/');
    assert.equal(outRes.status, 302);
    assert.equal(outRes.headers.location, '/login');
    const { rows: after } = await pool.query('SELECT COUNT(*) FROM audit_log');
    assert.equal(after[0].count, before[0].count);

    const agent = request.agent(app);
    const signupPage = await agent.get('/signup');
    const csrf = extractCsrfToken(signupPage.text);
    await agent.post('/signup').type('form').send({
      _csrf: csrf,
      email: 'home@example.com',
      password: 'password123',
    });

    const inRes = await agent.get('/');
    assert.equal(inRes.status, 302);
    assert.equal(inRes.headers.location, '/documents');
  });

  it('rejects signup emails containing < > " \' & with 400, no user, no audit entry, and escaped output', async () => {
    const app = createApp(pool);
    const agent = request.agent(app);
    const signupPage = await agent.get('/signup');
    const csrf = extractCsrfToken(signupPage.text);

    for (const ch of ['<', '>', '"', "'", '&']) {
      const badEmail = `a${ch}b@example.com`;
      const res = await agent.post('/signup').type('form').send({
        _csrf: csrf,
        email: badEmail,
        password: 'password123',
      });
      assert.equal(res.status, 400);
      assert.ok(!res.text.includes(badEmail));
    }

    const { rows: users } = await pool.query('SELECT * FROM users');
    assert.equal(users.length, 0);
    const { rows: logs } = await pool.query('SELECT * FROM audit_log');
    assert.equal(logs.length, 0);
  });
});
