require('dotenv').config();

const { describe, it, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const request = require('supertest');
const { createPool } = require('../src/db');
const { runMigrations } = require('../src/migrate');
const { authorize, denyAndLog, withAuthorizedDocument } = require('../src/authz');
const { getValidatedTestDatabaseUrl, resetTestSchema } = require('./helpers/db');

const testDbUrl = getValidatedTestDatabaseUrl();

const ACTIONS = ['view', 'download', 'share', 'revoke', 'delete', 'read_audit'];

describe('Stage 4: Authorisation Module (src/authz.js)', () => {
  let pool;
  let ownerId;
  let viewUserId;
  let downloadUserId;
  let strangerId;
  let docId;
  let deletedDocId;

  before(async () => {
    pool = createPool(testDbUrl);
    await pool.query('SELECT 1');
  });

  beforeEach(async () => {
    await resetTestSchema(pool);
    await runMigrations(pool);

    const u1 = await pool.query(
      "INSERT INTO users (email, password_hash) VALUES ('owner@example.com', 'h') RETURNING id"
    );
    const u2 = await pool.query(
      "INSERT INTO users (email, password_hash) VALUES ('view@example.com', 'h') RETURNING id"
    );
    const u3 = await pool.query(
      "INSERT INTO users (email, password_hash) VALUES ('download@example.com', 'h') RETURNING id"
    );
    const u4 = await pool.query(
      "INSERT INTO users (email, password_hash) VALUES ('stranger@example.com', 'h') RETURNING id"
    );

    ownerId = u1.rows[0].id;
    viewUserId = u2.rows[0].id;
    downloadUserId = u3.rows[0].id;
    strangerId = u4.rows[0].id;

    const d1 = await pool.query(
      `INSERT INTO documents (owner_id, original_name, mime_type, size_bytes, content)
       VALUES ($1, 'active.txt', 'text/plain', 5, $2) RETURNING id`,
      [ownerId, Buffer.from('hello')]
    );
    docId = d1.rows[0].id;

    const d2 = await pool.query(
      `INSERT INTO documents (owner_id, original_name, mime_type, size_bytes, content, deleted_at)
       VALUES ($1, 'deleted.txt', 'text/plain', 5, $2, NOW()) RETURNING id`,
      [ownerId, Buffer.from('hello')]
    );
    deletedDocId = d2.rows[0].id;

    await pool.query(
      `INSERT INTO permissions (document_id, user_id, level, granted_by)
       VALUES ($1, $2, 'view', $3), ($1, $4, 'download', $3)`,
      [docId, viewUserId, ownerId, downloadUserId]
    );
  });

  after(async () => {
    if (pool) {
      await pool.end();
    }
  });

  it('enforces the full 7x6 authorisation matrix', async () => {
    const nonExistentId = '00000000-0000-4000-8000-000000000000';
    const malformedId = 'not-a-uuid';

    const matrix = [
      {
        name: 'owner',
        userId: () => ownerId,
        documentId: () => docId,
        expected: {
          view: { allowed: true, level: 'owner' },
          download: { allowed: true, level: 'owner' },
          share: { allowed: true, level: 'owner' },
          revoke: { allowed: true, level: 'owner' },
          delete: { allowed: true, level: 'owner' },
          read_audit: { allowed: true, level: 'owner' },
        },
      },
      {
        name: 'view grantee',
        userId: () => viewUserId,
        documentId: () => docId,
        expected: {
          view: { allowed: true, level: 'view' },
          download: { allowed: false, level: null },
          share: { allowed: false, level: null },
          revoke: { allowed: false, level: null },
          delete: { allowed: false, level: null },
          read_audit: { allowed: false, level: null },
        },
      },
      {
        name: 'download grantee',
        userId: () => downloadUserId,
        documentId: () => docId,
        expected: {
          view: { allowed: true, level: 'download' },
          download: { allowed: true, level: 'download' },
          share: { allowed: false, level: null },
          revoke: { allowed: false, level: null },
          delete: { allowed: false, level: null },
          read_audit: { allowed: false, level: null },
        },
      },
      {
        name: 'stranger',
        userId: () => strangerId,
        documentId: () => docId,
        expected: {
          view: { allowed: false, level: null },
          download: { allowed: false, level: null },
          share: { allowed: false, level: null },
          revoke: { allowed: false, level: null },
          delete: { allowed: false, level: null },
          read_audit: { allowed: false, level: null },
        },
      },
      {
        name: 'non-existent id',
        userId: () => ownerId,
        documentId: () => nonExistentId,
        expected: {
          view: { allowed: false, level: null },
          download: { allowed: false, level: null },
          share: { allowed: false, level: null },
          revoke: { allowed: false, level: null },
          delete: { allowed: false, level: null },
          read_audit: { allowed: false, level: null },
        },
      },
      {
        name: 'malformed id',
        userId: () => ownerId,
        documentId: () => malformedId,
        expected: {
          view: { allowed: false, level: null },
          download: { allowed: false, level: null },
          share: { allowed: false, level: null },
          revoke: { allowed: false, level: null },
          delete: { allowed: false, level: null },
          read_audit: { allowed: false, level: null },
        },
      },
      {
        name: 'soft-deleted document (owner)',
        userId: () => ownerId,
        documentId: () => deletedDocId,
        expected: {
          view: { allowed: false, level: null },
          download: { allowed: false, level: null },
          share: { allowed: false, level: null },
          revoke: { allowed: false, level: null },
          delete: { allowed: false, level: null },
          read_audit: { allowed: true, level: 'owner' },
        },
      },
    ];

    for (const row of matrix) {
      for (const action of ACTIONS) {
        const result = await authorize(pool, row.userId(), row.documentId(), action);
        assert.deepEqual(
          result,
          row.expected[action],
          `Failed for ${row.name} on action ${action}`
        );
      }
    }
  });

  it('treats owner with a permission row as owner', async () => {
    await pool.query(
      `INSERT INTO permissions (document_id, user_id, level, granted_by)
       VALUES ($1, $2, 'view', $2)`,
      [docId, ownerId]
    );

    const res = await authorize(pool, ownerId, docId, 'delete');
    assert.deepEqual(res, { allowed: true, level: 'owner' });
  });

  it('denies download grantee on a deleted document for all six actions', async () => {
    await pool.query(
      `INSERT INTO permissions (document_id, user_id, level, granted_by)
       VALUES ($1, $2, 'download', $3)`,
      [deletedDocId, downloadUserId, ownerId]
    );

    for (const action of ACTIONS) {
      const res = await authorize(pool, downloadUserId, deletedDocId, action);
      assert.deepEqual(res, { allowed: false, level: null });
    }
  });

  it('honours a committed revoke immediately and denies unknown actions', async () => {
    const beforeRevoke = await authorize(pool, viewUserId, docId, 'view');
    assert.deepEqual(beforeRevoke, { allowed: true, level: 'view' });

    await pool.query(
      'DELETE FROM permissions WHERE document_id = $1 AND user_id = $2',
      [docId, viewUserId]
    );

    const afterRevoke = await authorize(pool, viewUserId, docId, 'view');
    assert.deepEqual(afterRevoke, { allowed: false, level: null });

    const unknown = await authorize(pool, ownerId, docId, 'export_all');
    assert.deepEqual(unknown, { allowed: false, level: null });
  });

  it('produces identical 404 status, headers, and body across all four denial causes and persists access_denied', async () => {
    const app = express();
    app.use((req, res, next) => {
      req.user = { id: strangerId };
      next();
    });
    app.get(
      '/docs/:id',
      withAuthorizedDocument(pool, 'view', async () => ({ status: 200, body: 'ok' }))
    );

    const causes = [
      docId, // forbidden
      deletedDocId, // deleted
      '00000000-0000-4000-8000-000000000000', // missing
      'bad-uuid', // malformed
    ];

    const responses = [];
    for (const id of causes) {
      const res = await request(app).get(`/docs/${id}`);
      responses.push(res);
    }

    for (const res of responses) {
      assert.equal(res.status, 404);
      assert.equal(res.text, 'Not Found');
      assert.equal(res.headers['content-type'], responses[0].headers['content-type']);
      assert.equal(res.headers['content-length'], responses[0].headers['content-length']);
    }

    // Verify access_denied entries persisted when checked from another connection
    const { rows: logs } = await pool.query(
      "SELECT action, actor_user_id, details FROM audit_log WHERE action = 'access_denied' ORDER BY seq ASC"
    );
    assert.equal(logs.length, 4);
    for (const log of logs) {
      assert.equal(log.actor_user_id, strangerId);
      assert.deepEqual(log.details, { attemptedAction: 'view' });
    }
  });

  it('rolls back and returns 500 if denyAndLog throws (never 404 without an entry)', async () => {
    const app = express();
    app.use((req, res, next) => {
      req.user = { id: strangerId };
      next();
    });
    app.get(
      '/docs/:id',
      withAuthorizedDocument(
        pool,
        'view',
        async () => ({ status: 200, body: 'ok' }),
        {
          denyAndLogFn: async () => {
            throw new Error('audit failure');
          },
        }
      )
    );

    const res = await request(app).get(`/docs/${docId}`);
    assert.equal(res.status, 500);

    const { rows: logs } = await pool.query('SELECT * FROM audit_log');
    assert.equal(logs.length, 0);
  });

  it('rolls back and releases the client when the handler throws', async () => {
    const app = express();
    app.use((req, res, next) => {
      req.user = { id: ownerId };
      next();
    });
    app.get(
      '/docs/:id',
      withAuthorizedDocument(pool, 'view', async (req, { client }) => {
        await client.query(
          "INSERT INTO users (email, password_hash) VALUES ('should-rollback@example.com', 'h')"
        );
        throw new Error('handler boom');
      })
    );

    const res = await request(app).get(`/docs/${docId}`);
    assert.equal(res.status, 500);

    const { rows } = await pool.query(
      "SELECT * FROM users WHERE email = 'should-rollback@example.com'"
    );
    assert.equal(rows.length, 0);
  });

  it('commits a successful handler writes, sends result after commit, and leaves no open transaction', async () => {
    const app = express();
    app.use((req, res, next) => {
      req.user = { id: ownerId };
      next();
    });
    app.get(
      '/docs/:id',
      withAuthorizedDocument(pool, 'view', async (req, { client }) => {
        await client.query(
          "INSERT INTO users (email, password_hash) VALUES ('persisted@example.com', 'h')"
        );
        return { status: 200, body: 'handler-success' };
      })
    );

    const res = await request(app).get(`/docs/${docId}`);
    assert.equal(res.status, 200);
    assert.equal(res.text, 'handler-success');

    const { rows } = await pool.query(
      "SELECT * FROM users WHERE email = 'persisted@example.com'"
    );
    assert.equal(rows.length, 1);

    // Verify no open transaction remains on the pooled connection
    const client = await pool.connect();
    try {
      const { rows: txRows } = await client.query('SELECT txid_current_if_assigned() AS txid');
      assert.equal(txRows[0].txid, null);
    } finally {
      client.release();
    }
  });

  it('returns 500 and no handler body when COMMIT fails', async () => {
    const wrappedPool = {
      connect: async () => {
        const realClient = await pool.connect();
        const origQuery = realClient.query.bind(realClient);
        realClient.query = async (sql, params) => {
          if (sql === 'COMMIT') {
            throw new Error('simulated commit failure');
          }
          return origQuery(sql, params);
        };
        return realClient;
      },
    };

    const app = express();
    app.use((req, res, next) => {
      req.user = { id: ownerId };
      next();
    });
    app.get(
      '/docs/:id',
      withAuthorizedDocument(wrappedPool, 'view', async () => ({
        status: 200,
        body: 'should-not-be-sent',
      }))
    );

    const res = await request(app).get(`/docs/${docId}`);
    assert.equal(res.status, 500);
    assert.equal(res.text, 'Internal Server Error');
    assert.ok(!res.text.includes('should-not-be-sent'));
  });
});
