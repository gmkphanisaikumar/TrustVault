const { record } = require('./audit');

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const ALLOWED_AUTHZ_ACTIONS = new Set([
  'view',
  'download',
  'share',
  'revoke',
  'delete',
  'read_audit',
]);

const authorizedRouteRegistry = [];

function isValidUuid(id) {
  return typeof id === 'string' && UUID_REGEX.test(id);
}

function sendNotFound(res) {
  return res.status(404).type('text/plain').send('Not Found');
}

/*
 * Authorisation Rules (plain language):
 * - Every document has one owner (no roles, no admin).
 * - Identity comes only from the server-side session; document IDs must be valid UUIDs.
 * - Reads current DB state on every call (one query, one snapshot).
 * - Soft-deleted documents are denied for all actions except `read_audit` by the owner.
 * - Ownership is checked before any permission row.
 * - Any denial (missing, deleted, malformed, unknown action, or forbidden) returns
 *   { allowed: false, level: null } so callers cannot distinguish the reason.
 *
 * Action-to-level table:
 *   view       -> owner, download, view
 *   download   -> owner, download
 *   share      -> owner
 *   revoke     -> owner
 *   delete     -> owner
 *   read_audit -> owner (including when soft-deleted)
 */
async function authorize(client, userId, documentId, action) {
  if (!ALLOWED_AUTHZ_ACTIONS.has(action)) {
    return { allowed: false, level: null };
  }
  if (!isValidUuid(userId) || !isValidUuid(documentId)) {
    return { allowed: false, level: null };
  }

  const { rows } = await client.query(
    `SELECT
       d.id,
       (d.owner_id = $2) AS is_owner,
       d.deleted_at,
       p.level AS permission_level
     FROM documents d
     LEFT JOIN permissions p
       ON p.document_id = d.id AND p.user_id = $2
     WHERE d.id = $1`,
    [documentId, userId]
  );

  if (rows.length === 0) {
    return { allowed: false, level: null };
  }

  const row = rows[0];

  if (row.deleted_at !== null) {
    if (row.is_owner && action === 'read_audit') {
      return { allowed: true, level: 'owner' };
    }
    return { allowed: false, level: null };
  }

  if (row.is_owner) {
    return { allowed: true, level: 'owner' };
  }

  if (row.permission_level === 'download') {
    if (action === 'view' || action === 'download') {
      return { allowed: true, level: 'download' };
    }
    return { allowed: false, level: null };
  }

  if (row.permission_level === 'view') {
    if (action === 'view') {
      return { allowed: true, level: 'view' };
    }
    return { allowed: false, level: null };
  }

  return { allowed: false, level: null };
}

async function denyAndLog(client, { actorUserId, documentId, attemptedAction }) {
  const safeAction = ALLOWED_AUTHZ_ACTIONS.has(attemptedAction)
    ? attemptedAction
    : 'unknown';

  return record(client, {
    actorUserId: actorUserId ?? null,
    action: 'access_denied',
    documentId: isValidUuid(documentId) ? documentId : null,
    details: { attemptedAction: safeAction },
  });
}

function withAuthorizedDocument(pool, action, handler, { denyAndLogFn, routeName } = {}) {
  const effectiveDenyAndLog =
    process.env.NODE_ENV === 'test' && typeof denyAndLogFn === 'function'
      ? denyAndLogFn
      : denyAndLog;
  if (routeName) {
    authorizedRouteRegistry.push({ routeName, action });
  }

  return async (req, res) => {
    const client = await pool.connect();
    let txOpen = false;
    try {
      await client.query('BEGIN');
      txOpen = true;
      const auth = await authorize(client, req.user && req.user.id, req.params.id, action);

      if (!auth.allowed) {
        await effectiveDenyAndLog(client, {
          actorUserId: req.user ? req.user.id : null,
          documentId: req.params.id,
          attemptedAction: action,
        });
        await client.query('COMMIT');
        txOpen = false;
        return sendNotFound(res);
      }

      const result = await handler(req, { client, auth });
      await client.query('COMMIT');
      txOpen = false;

      if (result && result.headers) {
        res.set(result.headers);
      }
      if (result && result.redirect) {
        return res.redirect(result.status || 302, result.redirect);
      }
      if (result && result.render) {
        return res.status(result.status || 200).render(result.render.view, result.render.locals || {});
      }
      const status = (result && result.status) || 200;
      const body = result && result.body !== undefined ? result.body : '';
      return res.status(status).send(body);
    } catch (err) {
      if (txOpen) {
        await client.query('ROLLBACK').catch(() => {});
        txOpen = false;
      }
      if (!res.headersSent) {
        return res.status(500).type('text/plain').send('Internal Server Error');
      }
      return undefined;
    } finally {
      if (txOpen) {
        await client.query('ROLLBACK').catch(() => {});
      }
      client.release();
    }
  };
}

function getAuthorizedRouteRegistry() {
  return [...authorizedRouteRegistry];
}

module.exports = {
  ALLOWED_AUTHZ_ACTIONS,
  isValidUuid,
  sendNotFound,
  authorize,
  denyAndLog,
  withAuthorizedDocument,
  getAuthorizedRouteRegistry,
};
