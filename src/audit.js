const crypto = require('node:crypto');

const AUDIT_LOCK_ID = 918273;
const GENESIS_HASH = 'GENESIS';
const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function normalizeOptionalUuid(value, fieldName) {
  if (value === null || value === undefined) {
    return null;
  }
  if (typeof value !== 'string' || !UUID_REGEX.test(value)) {
    throw new Error(`Invalid UUID for ${fieldName}`);
  }
  return value.toLowerCase();
}

const ALLOWED_ACTIONS = new Set([
  'signup',
  'login',
  'login_failed',
  'logout',
  'upload',
  'share',
  'revoke',
  'delete',
  'view',
  'download',
  'access_denied',
]);

function isPlainObject(value) {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function canonicalizeDetails(value, path = 'details') {
  if (value === null) {
    return null;
  }
  if (typeof value === 'string' || typeof value === 'boolean') {
    return value;
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new Error(`Invalid number in ${path}: must be finite`);
    }
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item, idx) => canonicalizeDetails(item, `${path}[${idx}]`));
  }
  if (isPlainObject(value)) {
    const sorted = {};
    for (const key of Object.keys(value).sort()) {
      sorted[key] = canonicalizeDetails(value[key], `${path}.${key}`);
    }
    return sorted;
  }
  throw new Error(`Unsupported value type in ${path}`);
}

function computeEntryHash({
  prevHash,
  seq,
  createdAt,
  actorUserId,
  action,
  documentId,
  canonicalDetails,
}) {
  const payload = [
    prevHash,
    seq,
    createdAt,
    actorUserId ?? null,
    action,
    documentId ?? null,
    canonicalDetails,
  ];
  return crypto.createHash('sha256').update(JSON.stringify(payload)).digest('hex');
}

/**
 * Append a single tamper-evident entry to audit_log.
 *
 * Requires an active PostgreSQL transaction client running under READ COMMITTED
 * isolation so the transaction-scoped advisory lock (pg_advisory_xact_lock)
 * serializes readers/writers and the caller's action commits atomically with
 * this audit row. The PRIMARY KEY on seq acts as a hard backstop against forks.
 */
async function record(client, { actorUserId = null, action, documentId = null, details = {} }) {
  if (!ALLOWED_ACTIONS.has(action)) {
    throw new Error(`Invalid audit action: "${action}"`);
  }

  const normalizedActorId = normalizeOptionalUuid(actorUserId, 'actorUserId');
  const normalizedDocId = normalizeOptionalUuid(documentId, 'documentId');

  const rawDetails = details === undefined || details === null ? {} : details;
  if (!isPlainObject(rawDetails)) {
    throw new Error('Audit details must be a plain object');
  }
  const canonicalDetails = canonicalizeDetails(rawDetails);

  await client.query('SELECT pg_advisory_xact_lock($1)', [AUDIT_LOCK_ID]);

  const createdAt = new Date().toISOString();

  const { rows } = await client.query(
    'SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1'
  );

  const lastRow = rows[0];
  const seq = lastRow ? Number(lastRow.seq) + 1 : 1;
  const prevHash = lastRow ? lastRow.entry_hash : GENESIS_HASH;

  const entryHash = computeEntryHash({
    prevHash,
    seq,
    createdAt,
    actorUserId: normalizedActorId,
    action,
    documentId: normalizedDocId,
    canonicalDetails,
  });

  await client.query(
    `INSERT INTO audit_log (seq, created_at, actor_user_id, action, document_id, details, prev_hash, entry_hash)
     VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8)`,
    [
      seq,
      createdAt,
      normalizedActorId,
      action,
      normalizedDocId,
      JSON.stringify(canonicalDetails),
      prevHash,
      entryHash,
    ]
  );

  return { seq, createdAt, prevHash, entryHash };
}

async function verifyChain(pool) {
  const { rows } = await pool.query(
    `SELECT seq, created_at, actor_user_id, action, document_id, details, prev_hash, entry_hash
     FROM audit_log
     ORDER BY seq ASC`
  );

  let expectedSeq = 1;
  let expectedPrevHash = GENESIS_HASH;
  const latestEntryHash = rows.length > 0 ? rows[rows.length - 1].entry_hash : null;

  for (const row of rows) {
    const actualSeq = Number(row.seq);
    if (actualSeq !== expectedSeq) {
      return {
        ok: false,
        firstBrokenSeq: expectedSeq,
        count: rows.length,
        latestEntryHash,
      };
    }

    if (row.prev_hash !== expectedPrevHash) {
      return {
        ok: false,
        firstBrokenSeq: actualSeq,
        count: rows.length,
        latestEntryHash,
      };
    }

    const expectedHash = computeEntryHash({
      prevHash: row.prev_hash,
      seq: actualSeq,
      createdAt: new Date(row.created_at).toISOString(),
      actorUserId: row.actor_user_id,
      action: row.action,
      documentId: row.document_id,
      canonicalDetails: canonicalizeDetails(row.details),
    });

    if (row.entry_hash !== expectedHash) {
      return {
        ok: false,
        firstBrokenSeq: actualSeq,
        count: rows.length,
        latestEntryHash,
      };
    }

    expectedSeq += 1;
    expectedPrevHash = row.entry_hash;
  }

  return {
    ok: true,
    firstBrokenSeq: null,
    count: rows.length,
    latestEntryHash,
  };
}

module.exports = {
  ALLOWED_ACTIONS,
  GENESIS_HASH,
  canonicalizeDetails,
  record,
  verifyChain,
};
