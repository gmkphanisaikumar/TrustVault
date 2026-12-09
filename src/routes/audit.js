const express = require('express');
const { verifyChain } = require('../audit');
const { requireLogin } = require('../middleware/auth');
const { parseCursorPagination } = require('./documents');

function createAuditRouter(pool, { activityLimiter, verifyLimiter } = {}) {
  if (typeof activityLimiter !== 'function') {
    throw new Error('activityLimiter middleware is required');
  }
  if (typeof verifyLimiter !== 'function') {
    throw new Error('verifyLimiter middleware is required');
  }

  const router = express.Router();
  const auth = requireLogin(pool);

  router.get('/activity', auth, activityLimiter, async (req, res, next) => {
    res.set('Cache-Control', 'no-store');
    try {
      const parsed = parseCursorPagination(req.query);
      if (parsed.error) {
        return res.status(400).type('text/plain').send(parsed.error);
      }

      const { limit, cursor } = parsed;
      const params = [req.user.id];
      let sql = `
        SELECT seq, created_at, action, document_id
        FROM audit_log
        WHERE actor_user_id = $1
      `;
      if (cursor !== null) {
        params.push(cursor);
        sql += ` AND seq < $${params.length}`;
      }
      params.push(limit);
      sql += ` ORDER BY seq DESC LIMIT $${params.length}`;

      const { rows } = await pool.query(sql, params);
      const entries = rows.map((row) => ({
        seq: row.seq,
        createdAt: new Date(row.created_at).toISOString(),
        action: row.action,
        documentId: row.document_id,
      }));
      const nextCursor = rows.length === limit ? rows[rows.length - 1].seq : null;

      return res.render('audit/activity', { entries, nextCursor, limit });
    } catch (err) {
      return next(err);
    }
  });

  router.get('/audit/verify', auth, verifyLimiter, async (req, res, next) => {
    res.set('Cache-Control', 'no-store');
    try {
      const result = await verifyChain(pool);
      return res.status(200).json({
        ok: result.ok,
        firstBrokenSeq: result.firstBrokenSeq,
        count: result.count,
      });
    } catch (err) {
      return next(err);
    }
  });

  return router;
}

module.exports = {
  createAuditRouter,
};
