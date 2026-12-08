require('dotenv').config();

const { describe, it, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');
const { createPool } = require('../src/db');
const { runMigrations } = require('../src/migrate');
const { createApp } = require('../src/app');

const testDbUrl = process.env.TEST_DATABASE_URL;
if (!testDbUrl) {
  throw new Error(
    'TEST_DATABASE_URL is required to run tests. Refusing to run against production/default DB.'
  );
}

if (process.env.DATABASE_URL && testDbUrl === process.env.DATABASE_URL) {
  throw new Error(
    'TEST_DATABASE_URL must not equal DATABASE_URL. Refusing to run tests.'
  );
}

const parsedDbName = new URL(testDbUrl).pathname.replace(/^\//, '');
if (!parsedDbName.toLowerCase().includes('test')) {
  throw new Error(
    `TEST_DATABASE_URL database name ("${parsedDbName}") must contain "test". Refusing to run tests.`
  );
}

describe('Stage 1: Database, Migrations, and Health Check', () => {
  let pool;
  let app;

  before(async () => {
    pool = createPool(testDbUrl);
    await pool.query('SELECT 1');
    app = createApp(pool);
  });

  beforeEach(async () => {
    await pool.query('DROP SCHEMA public CASCADE; CREATE SCHEMA public;');
  });

  after(async () => {
    if (pool) {
      await pool.end();
    }
  });

  it('runs migrations idempotently when executed twice', async () => {
    const first = await runMigrations(pool);
    assert.deepEqual(first.applied, ['001_initial_schema.sql']);
    assert.deepEqual(first.skipped, []);

    const second = await runMigrations(pool);
    assert.deepEqual(second.applied, []);
    assert.deepEqual(second.skipped, ['001_initial_schema.sql']);
  });

  it('GET /health returns 200 ok when DB is connected', async () => {
    await runMigrations(pool);
    const res = await request(app).get('/health');
    assert.equal(res.status, 200);
    assert.deepEqual(res.body, { status: 'ok', db: 'connected' });
  });
});
