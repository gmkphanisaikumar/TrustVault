const DEV_DEFAULT_SECRET = 'change-me-to-a-long-random-secret';
const MIN_SECRET_LENGTH = 32;

function parseTrustProxy(rawValue) {
  if (rawValue === undefined || rawValue === '') {
    return 1;
  }
  if (rawValue === 'false') {
    return false;
  }
  if (rawValue === 'true') {
    return true;
  }
  const asNum = Number(rawValue);
  if (Number.isInteger(asNum) && asNum >= 0) {
    return asNum;
  }
  throw new Error('TRUST_PROXY must be a non-negative integer, "true", or "false".');
}

function validateConfig(env = process.env) {
  const isProd = env.NODE_ENV === 'production';
  const databaseUrl = env.DATABASE_URL || '';
  const sessionSecret = env.SESSION_SECRET || (isProd ? '' : DEV_DEFAULT_SECRET);
  const trustProxy = parseTrustProxy(env.TRUST_PROXY);
  const port = Number(env.PORT) || 3000;

  if (isProd) {
    if (!databaseUrl) {
      throw new Error('DATABASE_URL must be set in production.');
    }
    if (!sessionSecret || sessionSecret === DEV_DEFAULT_SECRET) {
      throw new Error(
        'SESSION_SECRET must be set to a strong secret in production (not the dev default).'
      );
    }
    if (sessionSecret.length < MIN_SECRET_LENGTH) {
      throw new Error(
        `SESSION_SECRET must be at least ${MIN_SECRET_LENGTH} characters in production.`
      );
    }
  }

  return {
    isProd,
    databaseUrl,
    sessionSecret,
    trustProxy,
    port,
  };
}

module.exports = {
  DEV_DEFAULT_SECRET,
  MIN_SECRET_LENGTH,
  parseTrustProxy,
  validateConfig,
};
