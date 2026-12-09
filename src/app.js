const path = require('node:path');
const express = require('express');
const helmet = require('helmet');
const session = require('express-session');
const pgSession = require('connect-pg-simple')(session);
const { csrfSync } = require('csrf-sync');
const rateLimit = require('express-rate-limit');
const { getPool } = require('./db');
const { validateConfig } = require('./config');
const { createAuthRouter } = require('./routes/auth');
const { createDocumentsRouter } = require('./routes/documents');
const { createAuditRouter } = require('./routes/audit');
const { requireLogin } = require('./middleware/auth');
const { sendNotFound } = require('./authz');

function createApp(pool = getPool(), options = {}) {
  const config = validateConfig();
  const isProd = config.isProd;
  const sessionSecret = config.sessionSecret;

  const app = express();

  // Trust reverse proxy (configurable via TRUST_PROXY, default 1) so req.ip is the real client IP
  // and Secure cookies work behind Render/Railway proxies.
  app.set('trust proxy', config.trustProxy);
  app.set('etag', false);
  app.set('view engine', 'ejs');
  app.set('views', path.join(__dirname, 'views'));

  app.use(helmet());
  app.use(
    express.static(path.join(__dirname, '..', 'public'), {
      index: false,
      dotfiles: 'ignore',
      redirect: false,
      fallthrough: true,
      maxAge: '1h',
    })
  );
  app.use(express.urlencoded({ extended: false }));

  app.get('/health', async (req, res) => {
    try {
      await pool.query('SELECT 1');
      res.status(200).json({ status: 'ok', db: 'connected' });
    } catch (err) {
      res.status(503).json({ status: 'error', db: 'disconnected' });
    }
  });

  app.use(
    session({
      store: new pgSession({
        pool,
        tableName: 'session',
        createTableIfMissing: false,
      }),
      secret: sessionSecret,
      resave: false,
      saveUninitialized: false,
      cookie: {
        httpOnly: true,
        secure: isProd,
        sameSite: 'lax',
        maxAge: 24 * 60 * 60 * 1000,
      },
    })
  );

  const { csrfSynchronisedProtection } = csrfSync({
    getTokenFromRequest: (req) => req.body && req.body._csrf,
  });

  app.use((req, res, next) => {
    if (req.method === 'POST' && req.path === '/documents') {
      return next();
    }
    return csrfSynchronisedProtection(req, res, next);
  });

  app.use((req, res, next) => {
    if (typeof req.csrfToken === 'function') {
      res.locals.csrfToken = req.csrfToken();
    }
    next();
  });

  const authLimiter =
    options.authLimiter ||
    rateLimit({
      windowMs: 15 * 60 * 1000,
      max: 10,
      standardHeaders: true,
      legacyHeaders: false,
      // Keyed by req.ip (real client IP via trust proxy); no per-email limit.
    });

  const docLimiter =
    options.docLimiter ||
    rateLimit({
      windowMs: 15 * 60 * 1000,
      max: 300,
      standardHeaders: true,
      legacyHeaders: false,
      validate: { keyGeneratorIpFallback: false },
      keyGenerator: (req) => (req.user ? req.user.id : req.ip),
    });

  const uploadLimiter =
    options.uploadLimiter ||
    rateLimit({
      windowMs: 60 * 60 * 1000,
      max: 20,
      standardHeaders: true,
      legacyHeaders: false,
      validate: { keyGeneratorIpFallback: false },
      keyGenerator: (req) => (req.user ? req.user.id : req.ip),
    });

  const shareLimiter =
    options.shareLimiter ||
    rateLimit({
      windowMs: 60 * 60 * 1000,
      max: 20,
      standardHeaders: true,
      legacyHeaders: false,
      validate: { keyGeneratorIpFallback: false },
      keyGenerator: (req) => (req.user ? req.user.id : req.ip),
    });

  const downloadLimiter =
    options.downloadLimiter ||
    rateLimit({
      windowMs: 15 * 60 * 1000,
      max: 60,
      standardHeaders: true,
      legacyHeaders: false,
      validate: { keyGeneratorIpFallback: false },
      keyGenerator: (req) => (req.user ? req.user.id : req.ip),
    });

  const activityLimiter =
    options.activityLimiter ||
    rateLimit({
      windowMs: 15 * 60 * 1000,
      max: 60,
      standardHeaders: true,
      legacyHeaders: false,
      validate: { keyGeneratorIpFallback: false },
      keyGenerator: (req) => (req.user ? req.user.id : req.ip),
    });

  const verifyLimiter =
    options.verifyLimiter ||
    rateLimit({
      windowMs: 15 * 60 * 1000,
      max: 10,
      standardHeaders: true,
      legacyHeaders: false,
      validate: { keyGeneratorIpFallback: false },
      keyGenerator: (req) => (req.user ? req.user.id : req.ip),
      handler: (req, res) => res.status(429).type('text/plain').send('Too many requests.'),
    });

  app.use(createAuthRouter(pool, { recordFn: options.recordFn, authLimiter }));
  app.use(
    '/documents',
    createDocumentsRouter(pool, {
      recordFn: options.recordFn,
      csrfProtection: csrfSynchronisedProtection,
      docLimiter,
      uploadLimiter,
      shareLimiter,
      downloadLimiter,
    })
  );
  app.use(createAuditRouter(pool, { activityLimiter, verifyLimiter }));

  app.get('/', requireLogin(pool), (req, res) => {
    res.redirect('/documents');
  });

  app.use((req, res) => sendNotFound(res));

  // Final error handler: never leak stack traces or file paths to the client.
  app.use((err, req, res, next) => {
    if (res.headersSent) {
      return next(err);
    }
    console.error('[error]', req.method, req.path, err.message);
    const status = err.status || err.statusCode;
    if (status === 403 || err.code === 'EBADCSRFTOKEN') {
      return res.status(403).type('text/plain').send('Forbidden');
    }
    if (status === 400 || err.type === 'entity.parse.failed') {
      return res.status(400).type('text/plain').send('Bad Request');
    }
    return res.status(500).type('text/plain').send('Internal Server Error');
  });

  return app;
}

module.exports = {
  createApp,
};
