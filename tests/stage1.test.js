require('dotenv').config();

const { describe, it, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');
const { createPool } = require('../src/db');
const { runMigrations } = require('../src/migrate');
const { createApp } = require('../src/app');
const { getValidatedTestDatabaseUrl, resetTestSchema } = require('./helpers/db');

describe('Test DB Guard', () => {
  it('refuses a URL equal to DATABASE_URL or lacking "test" in the database name', () => {
    assert.throws(
      () =>
        getValidatedTestDatabaseUrl(
          'postgres://postgres:postgres@localhost:5432/trustvault_test',
          'postgres://postgres:postgres@localhost:5432/trustvault_test'
        ),
      /must not equal DATABASE_URL/
    );

    assert.throws(
      () =>
        getValidatedTestDatabaseUrl(
          'postgres://postgres:postgres@localhost:5432/trustvault_prod',
          'postgres://postgres:postgres@localhost:5432/trustvault'
        ),
      /must contain "test"/
    );
  });
});

const testDbUrl = getValidatedTestDatabaseUrl();

describe('Stage 1: Database, Migrations, and Health Check', () => {
  let pool;
  let app;

  before(async () => {
    pool = createPool(testDbUrl);
    await pool.query('SELECT 1');
    app = createApp(pool);
  });

  beforeEach(async () => {
    await resetTestSchema(pool);
  });

  after(async () => {
    if (pool) {
      await pool.end();
    }
  });

  it('runs migrations idempotently when executed twice', async () => {
    const first = await runMigrations(pool);
    assert.deepEqual(first.applied, ['001_initial_schema.sql', '002_audit_log.sql']);
    assert.deepEqual(first.skipped, []);

    const second = await runMigrations(pool);
    assert.deepEqual(second.applied, []);
    assert.deepEqual(second.skipped, ['001_initial_schema.sql', '002_audit_log.sql']);
  });

  it('GET /health returns 200 ok when DB is connected', async () => {
    await runMigrations(pool);
    const res = await request(app).get('/health');
    assert.equal(res.status, 200);
    assert.deepEqual(res.body, { status: 'ok', db: 'connected' });
  });
});
