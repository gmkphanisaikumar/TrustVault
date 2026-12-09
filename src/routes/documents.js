const express = require('express');
const multer = require('multer');
const { record } = require('../audit');
const { authorize, withAuthorizedDocument } = require('../authz');
const { requireLogin } = require('../middleware/auth');

const MAX_FILE_SIZE = 10 * 1024 * 1024; // 10 MB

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
  { recordFn, csrfProtection, docLimiter, uploadLimiter } = {}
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

  const effectiveRecord =
    process.env.NODE_ENV === 'test' && typeof recordFn === 'function' ? recordFn : record;

  const router = express.Router();
  const limitDoc = docLimiter;
  const limitUpload = uploadLimiter;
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

        return {
          status: 200,
          render: {
            view: 'documents/detail',
            locals: {
              doc,
              canShare: shareAuth.allowed,
              accessLevel: auth.level,
            },
          },
        };
      },
      { routeName: 'GET /documents/:id' }
    )
  );

  return router;
}

module.exports = {
  LIST_OWNED_SQL,
  LIST_SHARED_SQL,
  sanitizeFilename,
  detectMimeType,
  createDocumentsRouter,
};
