require('dotenv').config();

const fs = require('node:fs');
const path = require('node:path');
const ejs = require('ejs');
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

describe('Styling & Static Asset Security', () => {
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

  it('GET /style.css returns 200 text/css without login, no Set-Cookie, no audit entry, and handles Range/If-None-Match', async () => {
    const app = createApp(pool);
    const { rows: before } = await pool.query('SELECT COUNT(*) FROM audit_log');

    const res = await request(app).get('/style.css');
    assert.equal(res.status, 200);
    assert.match(res.headers['content-type'], /^text\/css/);
    assert.equal(res.headers['set-cookie'], undefined);

    const rangeRes = await request(app).get('/style.css').set('Range', 'bytes=0-10');
    assert.ok([200, 206].includes(rangeRes.status));

    const inmRes = await request(app).get('/style.css').set('If-None-Match', '"anything"');
    assert.ok([200, 304].includes(inmRes.status));

    const { rows: after } = await pool.query('SELECT COUNT(*) FROM audit_log');
    assert.equal(after[0].count, before[0].count);
  });

  it('traversal paths /public/../.env and /style.css/../package.json return identical 404', async () => {
    const app = createApp(pool);
    const r1 = await request(app).get('/public/../.env');
    const r2 = await request(app).get('/style.css/../package.json');
    assert.equal(r1.status, 404);
    assert.equal(r2.status, 404);
    assert.equal(r1.text, 'Not Found');
    assert.equal(r2.text, 'Not Found');
  });

  it('logged-out and logged-in pages have no inline style, <style>, or <script>, and proper nav/logout', async () => {
    const app = createApp(pool);

    for (const path of ['/login', '/signup']) {
      const res = await request(app).get(path);
      assert.equal(res.status, 200);
      assert.ok(!res.text.includes('style="'));
      assert.ok(!res.text.includes('<style'));
      assert.ok(!res.text.includes('<script'));
      assert.ok(!res.text.includes('/documents'));
      assert.ok(!res.text.includes('/activity'));
    }

    const agent = request.agent(app);
    const signupPage = await agent.get('/signup');
    const csrf = extractCsrfToken(signupPage.text);
    await agent.post('/signup').type('form').send({
      _csrf: csrf,
      email: 'style@example.com',
      password: 'password123',
    });

    const docsPage = await agent.get('/documents');
    const uploadCsrf = extractCsrfToken(docsPage.text);
    const upRes = await agent
      .post('/documents')
      .field('_csrf', uploadCsrf)
      .attach('file', Buffer.from('hi'), 'hi.txt');
    const docUrl = upRes.headers.location;

    for (const path of ['/documents', docUrl, `${docUrl}/audit`, '/activity']) {
      const res = await agent.get(path);
      assert.equal(res.status, 200);
      assert.ok(!res.text.includes('style="'));
      assert.ok(!res.text.includes('<style'));
      assert.ok(!res.text.includes('<script'));
      assert.ok(res.text.includes('action="/logout"'));
      assert.ok(res.text.includes('Check audit chain'));
      assert.ok(res.text.includes('style@example.com'));
      assert.ok(!res.text.includes('href="/logout"'));
    }
  });

  it('escapes userEmail in partials/header.ejs', async () => {
    const headerPath = path.join(__dirname, '..', 'src', 'views', 'partials', 'header.ejs');
    const template = fs.readFileSync(headerPath, 'utf8');
    const html = ejs.render(template, {
      title: 'Test',
      authenticated: true,
      userEmail: '<b>x</b>@example.com',
      csrfToken: 'tok',
    });
    assert.ok(html.includes('&lt;b&gt;x&lt;/b&gt;@example.com'));
    assert.ok(!html.includes('<b>x</b>'));
  });
});
