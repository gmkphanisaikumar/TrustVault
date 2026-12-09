const express = require('express');
const bcrypt = require('bcryptjs');
const { record } = require('../audit');
const { requireLogin } = require('../middleware/auth');

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const FORBIDDEN_EMAIL_CHARS = /[<>"'`\\&\x00-\x1f\x7f]/;
const DUMMY_HASH = bcrypt.hashSync('dummy-password-for-timing-equalization', 10);

function normalizeEmail(raw) {
  if (typeof raw !== 'string') return '';
  return raw.trim().toLowerCase();
}

function isValidEmail(email) {
  return (
    email.length > 0 &&
    email.length <= 254 &&
    EMAIL_REGEX.test(email) &&
    !FORBIDDEN_EMAIL_CHARS.test(email)
  );
}

function createAuthRouter(pool, { recordFn, authLimiter } = {}) {
  const effectiveRecord =
    process.env.NODE_ENV === 'test' && typeof recordFn === 'function' ? recordFn : record;
  const router = express.Router();
  const limitMiddleware = authLimiter || ((req, res, next) => next());

  router.get('/signup', (req, res) => {
    res.render('signup', { error: null, email: '' });
  });

  router.post('/signup', limitMiddleware, async (req, res) => {
    const email = normalizeEmail(req.body.email);
    const password = typeof req.body.password === 'string' ? req.body.password : '';

    if (!isValidEmail(email)) {
      return res.status(400).render('signup', {
        error: 'Please enter a valid email address.',
        email,
      });
    }

    if (password.length < 8 || password.length > 128) {
      return res.status(400).render('signup', {
        error: 'Password must be between 8 and 128 characters.',
        email,
      });
    }

    const passwordHash = await bcrypt.hash(password, 10);
    const client = await pool.connect();
    let user;

    try {
      await client.query('BEGIN');
      const { rows } = await client.query(
        'INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id, email',
        [email, passwordHash]
      );
      user = rows[0];

      // Audit entry commits before the session is issued.
      await effectiveRecord(client, {
        actorUserId: user.id,
        action: 'signup',
        details: {},
      });

      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      if (err.code === '23505') {
        return res.status(409).render('signup', {
          error: 'An account with this email already exists.',
          email,
        });
      }
      return res.status(500).render('signup', {
        error: 'An unexpected error occurred.',
        email,
      });
    } finally {
      client.release();
    }

    return req.session.regenerate((regenErr) => {
      if (regenErr) {
        return res.status(500).send('Session error');
      }
      req.session.userId = user.id;
      return req.session.save((saveErr) => {
        if (saveErr) {
          return res.status(500).send('Session error');
        }
        return res.redirect('/');
      });
    });
  });

  router.get('/login', (req, res) => {
    res.render('login', { error: null, email: '' });
  });

  router.post('/login', limitMiddleware, async (req, res) => {
    const email = normalizeEmail(req.body.email);
    const password = typeof req.body.password === 'string' ? req.body.password : '';

    if (!email || !password) {
      return res.status(400).render('login', {
        error: 'Invalid email or password.',
        email,
      });
    }

    const { rows } = await pool.query(
      'SELECT id, email, password_hash FROM users WHERE email = $1',
      [email]
    );
    const user = rows[0] || null;
    const hashToCheck = user ? user.password_hash : DUMMY_HASH;
    const passwordMatches = await bcrypt.compare(password, hashToCheck);

    if (!user || !passwordMatches) {
      // User-controlled email in a permanent log: record only if it passes email validation, capped at 254 chars.
      const failedDetails = isValidEmail(email) ? { email: email.slice(0, 254) } : {};
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await effectiveRecord(client, {
          actorUserId: null,
          action: 'login_failed',
          details: failedDetails,
        });
        await client.query('COMMIT');
      } catch (err) {
        await client.query('ROLLBACK').catch(() => {});
        return res.status(500).render('login', {
          error: 'An unexpected error occurred.',
          email,
        });
      } finally {
        client.release();
      }

      return res.status(401).render('login', {
        error: 'Invalid email or password.',
        email,
      });
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      // Audit entry commits before the session is issued.
      await effectiveRecord(client, {
        actorUserId: user.id,
        action: 'login',
        details: {},
      });
      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      return res.status(500).render('login', {
        error: 'An unexpected error occurred.',
        email,
      });
    } finally {
      client.release();
    }

    return req.session.regenerate((regenErr) => {
      if (regenErr) {
        return res.status(500).send('Session error');
      }
      req.session.userId = user.id;
      return req.session.save((saveErr) => {
        if (saveErr) {
          return res.status(500).send('Session error');
        }
        return res.redirect('/');
      });
    });
  });

  router.post('/logout', requireLogin(pool), async (req, res) => {
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await effectiveRecord(client, {
        actorUserId: req.user.id,
        action: 'logout',
        details: {},
      });
      await client.query('COMMIT');
    } catch (err) {
      await client.query('ROLLBACK').catch(() => {});
      return res.status(500).send('Logout failed');
    } finally {
      client.release();
    }

    return req.session.destroy((destroyErr) => {
      if (destroyErr) {
        return res.status(500).send('Logout failed');
      }
      res.clearCookie('connect.sid');
      return res.redirect('/login');
    });
  });

  return router;
}

module.exports = {
  createAuthRouter,
};
