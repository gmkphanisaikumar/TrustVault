require('dotenv').config();

const { describe, it, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const { createPool } = require('../src/db');
const { runMigrations } = require('../src/migrate');
const { record, verifyChain } = require('../src/audit');
const { getValidatedTestDatabaseUrl, resetTestSchema } = require('./helpers/db');

const testDbUrl = getValidatedTestDatabaseUrl();

async function withTx(pool, fn) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

describe('Stage 2: Tamper-Evident Audit Log', () => {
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

  it('writes one entry per record() call and verifies the chain', async () => {
    const entry = await withTx(pool, (client) =>
      record(client, { action: 'signup', details: { method: 'password' } })
    );
    assert.equal(entry.seq, 1);
    assert.equal(entry.prevHash, 'GENESIS');

    const result = await verifyChain(pool);
    assert.deepEqual(result, {
      ok: true,
      firstBrokenSeq: null,
      count: 1,
      latestEntryHash: entry.entryHash,
    });
  });

  it('keeps the chain valid with no forks under 20 concurrent record() calls', async () => {
    const results = await Promise.all(
      Array.from({ length: 20 }, (_, i) =>
        withTx(pool, (client) =>
          record(client, { action: 'view', details: { index: i } })
        )
      )
    );

    const seqs = results.map((r) => r.seq).sort((a, b) => a - b);
    assert.deepEqual(
      seqs,
      Array.from({ length: 20 }, (_, i) => i + 1)
    );

    const check = await verifyChain(pool);
    assert.equal(check.ok, true);
    assert.equal(check.firstBrokenSeq, null);
    assert.equal(check.count, 20);
  });

  it('verifies nested key-order, unicode, and number round trips through jsonb', async () => {
    await withTx(pool, (client) =>
      record(client, {
        action: 'upload',
        details: {
          zKey: 'last',
          aKey: { nestedZ: 42.5, nestedA: 'café 🚀 日本語', arr: [1, true, null, { b: 2, a: 1 }] },
        },
      })
    );

    const check = await verifyChain(pool);
    assert.equal(check.ok, true);
    assert.equal(check.count, 1);
  });

  it('blocks UPDATE, DELETE, and TRUNCATE on audit_log via triggers', async () => {
    await withTx(pool, (client) => record(client, { action: 'login' }));

    await assert.rejects(
      () => pool.query("UPDATE audit_log SET action = 'logout' WHERE seq = 1"),
      /append-only/
    );
    await assert.rejects(
      () => pool.query('DELETE FROM audit_log WHERE seq = 1'),
      /append-only/
    );
    await assert.rejects(
      () => pool.query('TRUNCATE TABLE audit_log'),
      /append-only/
    );
  });

  it('detects direct SQL row tampering on details/action and reports the exact seq', async () => {
    await withTx(pool, (client) => record(client, { action: 'signup' }));
    await withTx(pool, (client) => record(client, { action: 'login' }));
    await withTx(pool, (client) => record(client, { action: 'logout' }));

    await pool.query('ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_update_delete');
    try {
      await pool.query("UPDATE audit_log SET action = 'delete' WHERE seq = 2");
    } finally {
      await pool.query('ALTER TABLE audit_log ENABLE TRIGGER audit_log_no_update_delete');
    }

    const check = await verifyChain(pool);
    assert.equal(check.ok, false);
    assert.equal(check.firstBrokenSeq, 2);
  });

  it('detects prev_hash-only tampering', async () => {
    await withTx(pool, (client) => record(client, { action: 'signup' }));
    await withTx(pool, (client) => record(client, { action: 'login' }));

    await pool.query('ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_update_delete');
    try {
      await pool.query("UPDATE audit_log SET prev_hash = 'tampered' WHERE seq = 2");
    } finally {
      await pool.query('ALTER TABLE audit_log ENABLE TRIGGER audit_log_no_update_delete');
    }

    const check = await verifyChain(pool);
    assert.equal(check.ok, false);
    assert.equal(check.firstBrokenSeq, 2);
  });

  it('detects a gap when a middle row is deleted', async () => {
    await withTx(pool, (client) => record(client, { action: 'signup' }));
    await withTx(pool, (client) => record(client, { action: 'login' }));
    await withTx(pool, (client) => record(client, { action: 'logout' }));

    await pool.query('ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_update_delete');
    try {
      await pool.query('DELETE FROM audit_log WHERE seq = 2');
    } finally {
      await pool.query('ALTER TABLE audit_log ENABLE TRIGGER audit_log_no_update_delete');
    }

    const check = await verifyChain(pool);
    assert.equal(check.ok, false);
    assert.equal(check.firstBrokenSeq, 2);
  });

  it('known limit: deleting the LAST row is NOT detected by verifyChain', async () => {
    await withTx(pool, (client) => record(client, { action: 'signup' }));
    await withTx(pool, (client) => record(client, { action: 'login' }));

    await pool.query('ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_update_delete');
    try {
      await pool.query('DELETE FROM audit_log WHERE seq = 2');
    } finally {
      await pool.query('ALTER TABLE audit_log ENABLE TRIGGER audit_log_no_update_delete');
    }

    const check = await verifyChain(pool);
    assert.equal(check.ok, true);
    assert.equal(check.count, 1);
  });

  it('leaves no entry and no gap when a transaction rolls back', async () => {
    await withTx(pool, (client) => record(client, { action: 'signup' }));

    await assert.rejects(
      () =>
        withTx(pool, async (client) => {
          await record(client, { action: 'login' });
          throw new Error('simulated failure');
        }),
      /simulated failure/
    );

    const third = await withTx(pool, (client) => record(client, { action: 'logout' }));
    assert.equal(third.seq, 2);

    const check = await verifyChain(pool);
    assert.equal(check.ok, true);
    assert.equal(check.count, 2);
  });

  it('rejects invalid actions and invalid details values', async () => {
    await assert.rejects(
      () => withTx(pool, (client) => record(client, { action: 'drop_table' })),
      /Invalid audit action/
    );

    for (const badDetails of [
      { n: Number.NaN },
      { n: Number.POSITIVE_INFINITY },
      { u: undefined },
      { d: new Date() },
      { fn: () => {} },
    ]) {
      await assert.rejects(
        () =>
          withTx(pool, (client) =>
            record(client, { action: 'login', details: badDetails })
          ),
        /Invalid number|Unsupported value type/
      );
    }
  });
});
