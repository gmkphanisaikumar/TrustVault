const express = require('express');
const multer = require('multer');
const { record } = require('../audit');
const { authorize, isValidUuid, withAuthorizedDocument } = require('../authz');
const { requireLogin } = require('../middleware/auth');

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const FORBIDDEN_EMAIL_CHARS = /[<>"'`\\&\x00-\x1f\x7f]/;

const MAX_FILE_SIZE = 10 * 1024 * 1024; // 10 MB

const INLINE_MIME_TYPES = new Set([
  'application/pdf',
  'image/png',
  'image/jpeg',
  'image/gif',
  'image/webp',
  'text/plain',
]);

function parseCursorPagination(query) {
  let limit = 50;
  if (query.limit !== undefined) {
    if (!/^\d+$/.test(String(query.limit))) {
      return { error: 'Invalid limit.' };
    }
    limit = Number(query.limit);
    if (limit < 1 || limit > 100) {
      return { error: 'Limit must be between 1 and 100.' };
    }
  }

  let cursor = null;
  if (query.cursor !== undefined) {
    if (!/^\d+$/.test(String(query.cursor))) {
      return { error: 'Invalid cursor.' };
    }
    cursor = Number(query.cursor);
    if (cursor < 1) {
      return { error: 'Cursor must be a positive integer.' };
    }
  }

  return { limit, cursor };
}

function buildContentDispositionAttachment(filename) {
  const asciiFallback = String(filename || 'download')
    .replace(/[^\x20-\x7e]/g, '_')
    .replace(/["\\;\r\n]/g, '_');
  const rfc5987 = encodeURIComponent(String(filename || 'download')).replace(
    /['()*]/g,
    (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`
  );
  return `attachment; filename="${asciiFallback}"; filename*=UTF-8''${rfc5987}`;
}

const LIST_OWNED_SQL = `
  SELECT id, original_name, mime_type, size_bytes, created_at
  FROM documents
  WHERE owner_id = $1 AND deleted_at IS NULL
  ORDER BY created_at DESC, id DESC
`;

const LIST_SHARED_SQL = `
  SELECT d.id, d.original_name, d.mime_type, d.size_bytes, d.created_at, p.level
  FROM permissions p
  JOIN documents d ON d.id = p.document_id
  WHERE p.user_id = $1 AND d.deleted_at IS NULL
  ORDER BY d.created_at DESC, d.id DESC
`;

function sanitizeFilename(rawName) {
  if (typeof rawName !== 'string') return 'untitled';
  const utf8Name = /[^\x00-\xff]/.test(rawName)
    ? rawName
    : Buffer.from(rawName, 'latin1').toString('utf8');
  const base = utf8Name.split(/[/\\]/).pop() || '';
  const cleaned = base
    .replace(/[\x00-\x1f\x7f]/g, '')
    .replace(/[\u200E\u200F\u202A-\u202E\u2066-\u2069]/g, '')
    .replace(/["']/g, '')
    .trim();

  if (!cleaned || cleaned === '.' || cleaned === '..') {
    return 'untitled';
  }
  return Array.from(cleaned).slice(0, 255).join('');
}

function detectMimeType(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length === 0) {
    return 'application/octet-stream';
  }

  if (buffer.length >= 5 && buffer.subarray(0, 5).toString('ascii') === '%PDF-') {
    return 'application/pdf';
  }

  if (
    buffer.length >= 8 &&
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47 &&
    buffer[4] === 0x0d &&
    buffer[5] === 0x0a &&
    buffer[6] === 0x1a &&
    buffer[7] === 0x0a
  ) {
    return 'image/png';
  }

  if (buffer.length >= 3 && buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return 'image/jpeg';
  }

  if (buffer.length >= 6) {
    const gifHeader = buffer.subarray(0, 6).toString('ascii');
    if (gifHeader === 'GIF87a' || gifHeader === 'GIF89a') {
      return 'image/gif';
    }
  }

  if (
    buffer.length >= 12 &&
    buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buffer.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return 'image/webp';
  }

  if (!buffer.includes(0x00)) {
    try {
      new TextDecoder('utf-8', { fatal: true }).decode(buffer);
      return 'text/plain';
    } catch {
      return 'application/octet-stream';
    }
  }

  return 'application/octet-stream';
}

function createDocumentsRouter(
  pool,
  { recordFn, csrfProtection, docLimiter, uploadLimiter, shareLimiter, downloadLimiter } = {}
) {
  if (typeof csrfProtection !== 'function') {
    throw new Error('csrfProtection middleware is required');
  }
  if (typeof docLimiter !== 'function') {
    throw new Error('docLimiter middleware is required');
  }
  if (typeof uploadLimiter !== 'function') {
    throw new Error('uploadLimiter middleware is required');
  }
  if (typeof shareLimiter !== 'function') {
    throw new Error('shareLimiter middleware is required');
  }
  if (typeof downloadLimiter !== 'function') {
    throw new Error('downloadLimiter middleware is required');
  }

  const effectiveRecord =
    process.env.NODE_ENV === 'test' && typeof recordFn === 'function' ? recordFn : record;

  const router = express.Router();
  const limitDoc = docLimiter;
  const limitUpload = uploadLimiter;
  const limitShare = shareLimiter;
  const limitDownload = downloadLimiter;
  const csrfCheck = csrfProtection;

  const upload = multer({
    storage: multer.memoryStorage(),
    limits: {
      fileSize: MAX_FILE_SIZE,
      files: 1,
      fields: 5,
    },
  });

  router.use(requireLogin(pool));
  router.use(limitDoc);
  router.use((req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  });

  router.get('/', async (req, res, next) => {
    try {
      const [ownedRes, sharedRes] = await Promise.all([
        pool.query(LIST_OWNED_SQL, [req.user.id]),
        pool.query(LIST_SHARED_SQL, [req.user.id]),
      ]);
      return res.render('documents/index', {
        owned: ownedRes.rows,
        shared: sharedRes.rows,
        error: null,
      });
    } catch (err) {
      return next(err);
    }
  });

  router.post(
    '/',
    limitUpload,
    (req, res, next) => {
      upload.single('file')(req, res, (err) => {
        if (!err) return next();
        if (err instanceof multer.MulterError) {
          const status = err.code === 'LIMIT_FILE_SIZE' ? 413 : 400;
          const message =
            err.code === 'LIMIT_FILE_SIZE'
              ? 'File exceeds the 10 MB limit.'
              : 'Invalid upload form.';
          return res.status(status).type('text/plain').send(message);
        }
        return res.status(400).type('text/plain').send('Invalid upload.');
      });
    },
    csrfCheck,
    async (req, res) => {
      if (!req.file || req.file.size === 0) {
        return res
          .status(400)
          .type('text/plain')
          .send('Please select a non-empty file to upload.');
      }

      const originalName = sanitizeFilename(req.file.originalname);
      const mimeType = detectMimeType(req.file.buffer);
      const sizeBytes = req.file.size;

      const client = await pool.connect();
      let docId;
      try {
        await client.query('BEGIN');
        const { rows } = await client.query(
          `INSERT INTO documents (owner_id, original_name, mime_type, size_bytes, content)
           VALUES ($1, $2, $3, $4, $5)
           RETURNING id`,
          [req.user.id, originalName, mimeType, sizeBytes, req.file.buffer]
        );
        docId = rows[0].id;

        await effectiveRecord(client, {
          actorUserId: req.user.id,
          action: 'upload',
          documentId: docId,
          details: { sizeBytes, mimeType },
        });

        await client.query('COMMIT');
      } catch (err) {
        await client.query('ROLLBACK').catch(() => {});
        return res.status(500).type('text/plain').send('Upload failed.');
      } finally {
        client.release();
      }

      return res.redirect(`/documents/${docId}`);
    }
  );

  router.get(
    '/:id',
    withAuthorizedDocument(
      pool,
      'view',
      async (req, { client, auth }) => {
        const { rows } = await client.query(
          `SELECT id, owner_id, original_name, mime_type, size_bytes, created_at
           FROM documents
           WHERE id = $1`,
          [req.params.id]
        );
        const doc = rows[0];
        // UI hint only; never calls denyAndLog or the wrapper.
        const shareAuth = await authorize(client, req.user.id, doc.id, 'share');
        const downloadAuth = await authorize(client, req.user.id, doc.id, 'download');
        const deleteAuth = await authorize(client, req.user.id, doc.id, 'delete');
        const auditAuth = await authorize(client, req.user.id, doc.id, 'read_audit');
        let grantees = [];
        if (shareAuth.allowed) {
          const { rows: granteeRows } = await client.query(
            `SELECT p.user_id, u.email, p.level, p.created_at
             FROM permissions p
             JOIN users u ON u.id = p.user_id
             WHERE p.document_id = $1
             ORDER BY p.created_at ASC`,
            [doc.id]
          );
          grantees = granteeRows;
        }

        return {
          status: 200,
          render: {
            view: 'documents/detail',
            locals: {
              doc,
              canShare: shareAuth.allowed,
              canDownload: downloadAuth.allowed,
              canDelete: deleteAuth.allowed,
              canReadAudit: auditAuth.allowed,
              canViewInline: INLINE_MIME_TYPES.has(doc.mime_type),
              accessLevel: auth.level,
              grantees,
              notice: req.query.notice === 'already_shared' ? 'Already shared at that level.' : null,
            },
          },
        };
      },
      { routeName: 'GET /documents/:id' }
    )
  );

  router.post(
    '/:id/share',
    limitShare,
    withAuthorizedDocument(
      pool,
      'share',
      async (req, { client }) => {
        const rawEmail = typeof req.body.email === 'string' ? req.body.email.trim().toLowerCase() : '';
        const level = req.body.level;

        if (
          !rawEmail ||
          rawEmail.length > 254 ||
          !EMAIL_REGEX.test(rawEmail) ||
          FORBIDDEN_EMAIL_CHARS.test(rawEmail)
        ) {
          return {
            status: 400,
            headers: { 'Content-Type': 'text/plain' },
            body: 'Please enter a valid email address.',
          };
        }
        if (level !== 'view' && level !== 'download') {
          return {
            status: 400,
            headers: { 'Content-Type': 'text/plain' },
            body: 'Invalid permission level.',
          };
        }

        await client.query(
          'SELECT id FROM documents WHERE id = $1 AND deleted_at IS NULL FOR UPDATE',
          [req.params.id]
        );

        const { rows: userRows } = await client.query(
          'SELECT id FROM users WHERE email = $1',
          [rawEmail]
        );
        if (userRows.length === 0) {
          return {
            status: 400,
            headers: { 'Content-Type': 'text/plain' },
            body: 'No account found for that email address.',
          };
        }

        const targetUserId = userRows[0].id;
        if (targetUserId === req.user.id) {
          return {
            status: 400,
            headers: { 'Content-Type': 'text/plain' },
            body: 'You already own this document.',
          };
        }

        const { rows: existingRows } = await client.query(
          'SELECT level FROM permissions WHERE document_id = $1 AND user_id = $2',
          [req.params.id, targetUserId]
        );
        const existingLevel = existingRows[0] ? existingRows[0].level : null;

        if (existingLevel === level) {
          return {
            status: 302,
            redirect: `/documents/${req.params.id}?notice=already_shared`,
          };
        }

        await client.query(
          `INSERT INTO permissions (document_id, user_id, level, granted_by)
           VALUES ($1, $2, $3, $4)
           ON CONFLICT (document_id, user_id)
           DO UPDATE SET level = EXCLUDED.level, granted_by = EXCLUDED.granted_by`,
          [req.params.id, targetUserId, level, req.user.id]
        );

        const details = existingLevel
          ? { targetUserId, level, previousLevel: existingLevel }
          : { targetUserId, level };

        await effectiveRecord(client, {
          actorUserId: req.user.id,
          action: 'share',
          documentId: req.params.id,
          details,
        });

        return {
          status: 302,
          redirect: `/documents/${req.params.id}`,
        };
      },
      { routeName: 'POST /documents/:id/share' }
    )
  );

  router.post(
    '/:id/revoke',
    withAuthorizedDocument(
      pool,
      'revoke',
      async (req, { client }) => {
        const targetUserId = req.body.userId;
        if (!isValidUuid(targetUserId)) {
          return {
            status: 400,
            headers: { 'Content-Type': 'text/plain' },
            body: 'Invalid user.',
          };
        }

        await client.query(
          'SELECT id FROM documents WHERE id = $1 AND deleted_at IS NULL FOR UPDATE',
          [req.params.id]
        );

        const { rows: deletedRows } = await client.query(
          'DELETE FROM permissions WHERE document_id = $1 AND user_id = $2 RETURNING level',
          [req.params.id, targetUserId]
        );

        if (deletedRows.length === 0) {
          return {
            status: 400,
            headers: { 'Content-Type': 'text/plain' },
            body: 'No active share found for that user.',
          };
        }

        await effectiveRecord(client, {
          actorUserId: req.user.id,
          action: 'revoke',
          documentId: req.params.id,
          details: { targetUserId, previousLevel: deletedRows[0].level },
        });

        return {
          status: 302,
          redirect: `/documents/${req.params.id}`,
        };
      },
      { routeName: 'POST /documents/:id/revoke' }
    )
  );

  router.head('/:id/view', (req, res) => {
    res.set('Allow', 'GET');
    return res.status(405).type('text/plain').send('Method Not Allowed');
  });

  router.get(
    '/:id/view',
    limitDownload,
    withAuthorizedDocument(
      pool,
      'view',
      async (req, { client }) => {
        const { rows: metaRows } = await client.query(
          'SELECT mime_type, size_bytes FROM documents WHERE id = $1',
          [req.params.id]
        );
        const meta = metaRows[0];

        if (!INLINE_MIME_TYPES.has(meta.mime_type)) {
          return {
            status: 415,
            headers: {
              'Content-Type': 'text/plain; charset=utf-8',
              'X-Content-Type-Options': 'nosniff',
              'Cache-Control': 'no-store',
            },
            body: 'This file type cannot be viewed inline; please download it instead.',
          };
        }

        const { rows: contentRows } = await client.query(
          'SELECT content FROM documents WHERE id = $1',
          [req.params.id]
        );

        await effectiveRecord(client, {
          actorUserId: req.user.id,
          action: 'view',
          documentId: req.params.id,
          details: { sizeBytes: meta.size_bytes, mimeType: meta.mime_type },
        });

        const contentType =
          meta.mime_type === 'text/plain' ? 'text/plain; charset=utf-8' : meta.mime_type;
        const csp =
          meta.mime_type === 'application/pdf'
            ? "default-src 'none'"
            : "sandbox; default-src 'none'";

        return {
          status: 200,
          headers: {
            'Content-Type': contentType,
            'X-Content-Type-Options': 'nosniff',
            'Content-Security-Policy': csp,
            'Cache-Control': 'no-store',
            'Content-Disposition': 'inline',
          },
          body: contentRows[0].content,
        };
      },
      { routeName: 'GET /documents/:id/view' }
    )
  );

  router.head('/:id/download', (req, res) => {
    res.set('Allow', 'GET');
    return res.status(405).type('text/plain').send('Method Not Allowed');
  });

  router.get(
    '/:id/download',
    limitDownload,
    withAuthorizedDocument(
      pool,
      'download',
      async (req, { client }) => {
        const { rows } = await client.query(
          'SELECT original_name, mime_type, size_bytes, content FROM documents WHERE id = $1',
          [req.params.id]
        );
        const doc = rows[0];

        await effectiveRecord(client, {
          actorUserId: req.user.id,
          action: 'download',
          documentId: req.params.id,
          details: { sizeBytes: doc.size_bytes, mimeType: doc.mime_type },
        });

        return {
          status: 200,
          headers: {
            'Content-Type': 'application/octet-stream',
            'X-Content-Type-Options': 'nosniff',
            'Cache-Control': 'no-store',
            'Content-Disposition': buildContentDispositionAttachment(doc.original_name),
          },
          body: doc.content,
        };
      },
      { routeName: 'GET /documents/:id/download' }
    )
  );

  router.post(
    '/:id/delete',
    withAuthorizedDocument(
      pool,
      'delete',
      async (req, { client }) => {
        const { rows: lockedRows } = await client.query(
          'SELECT id, size_bytes FROM documents WHERE id = $1 AND deleted_at IS NULL FOR UPDATE',
          [req.params.id]
        );
        if (lockedRows.length === 0) {
          return {
            status: 404,
            headers: { 'Content-Type': 'text/plain' },
            body: 'Not Found',
          };
        }

        await client.query(
          'UPDATE documents SET deleted_at = NOW() WHERE id = $1 AND deleted_at IS NULL',
          [req.params.id]
        );

        await effectiveRecord(client, {
          actorUserId: req.user.id,
          action: 'delete',
          documentId: req.params.id,
          details: { sizeBytes: lockedRows[0].size_bytes },
        });

        return {
          status: 302,
          redirect: '/documents',
        };
      },
      { routeName: 'POST /documents/:id/delete' }
    )
  );

  router.get(
    '/:id/audit',
    withAuthorizedDocument(
      pool,
      'read_audit',
      async (req, { client }) => {
        const parsed = parseCursorPagination(req.query);
        if (parsed.error) {
          return {
            status: 400,
            headers: { 'Content-Type': 'text/plain' },
            body: parsed.error,
          };
        }

        const { limit, cursor } = parsed;
        const params = [req.params.id];
        let sql = `
          SELECT seq, created_at, actor_user_id, action
          FROM audit_log
          WHERE document_id = $1
        `;
        if (cursor !== null) {
          params.push(cursor);
          sql += ` AND seq < $${params.length}`;
        }
        params.push(limit);
        sql += ` ORDER BY seq DESC LIMIT $${params.length}`;

        const [{ rows }, { rows: permRows }] = await Promise.all([
          client.query(sql, params),
          client.query('SELECT user_id FROM permissions WHERE document_id = $1', [req.params.id]),
        ]);

        const granteeSet = new Set(permRows.map((r) => r.user_id));
        const entries = rows.map((row) => {
          let actorLabel = 'another user';
          if (row.actor_user_id === null) {
            actorLabel = 'system';
          } else if (row.actor_user_id === req.user.id) {
            actorLabel = 'you';
          } else if (granteeSet.has(row.actor_user_id)) {
            actorLabel = 'a user with access';
          }
          return {
            seq: row.seq,
            createdAt: new Date(row.created_at).toISOString(),
            actorLabel,
            action: row.action,
          };
        });

        const nextCursor = rows.length === limit ? rows[rows.length - 1].seq : null;

        return {
          status: 200,
          render: {
            view: 'documents/audit',
            locals: {
              documentId: req.params.id,
              entries,
              nextCursor,
              limit,
            },
          },
        };
      },
      { routeName: 'GET /documents/:id/audit' }
    )
  );

  return router;
}

module.exports = {
  LIST_OWNED_SQL,
  LIST_SHARED_SQL,
  parseCursorPagination,
  sanitizeFilename,
  detectMimeType,
  createDocumentsRouter,
};
