const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { validateConfig, DEV_DEFAULT_SECRET } = require('../src/config');

describe('Stage 10: Startup Config Validation', () => {
  it('fails fast in production when DATABASE_URL is missing', () => {
    assert.throws(
      () =>
        validateConfig({
          NODE_ENV: 'production',
          SESSION_SECRET: 'a'.repeat(32),
        }),
      /DATABASE_URL must be set in production/
    );
  });

  it('fails fast in production when SESSION_SECRET is missing, placeholder, or under 32 chars', () => {
    assert.throws(
      () =>
        validateConfig({
          NODE_ENV: 'production',
          DATABASE_URL: 'postgres://u:p@host:5432/db',
        }),
      /SESSION_SECRET must be set/
    );

    assert.throws(
      () =>
        validateConfig({
          NODE_ENV: 'production',
          DATABASE_URL: 'postgres://u:p@host:5432/db',
          SESSION_SECRET: DEV_DEFAULT_SECRET,
        }),
      /SESSION_SECRET must be set/
    );

    assert.throws(
      () =>
        validateConfig({
          NODE_ENV: 'production',
          DATABASE_URL: 'postgres://u:p@host:5432/db',
          SESSION_SECRET: 'too-short-secret',
        }),
      /at least 32 characters/
    );
  });

  it('accepts valid production config and parses TRUST_PROXY', () => {
    const cfg = validateConfig({
      NODE_ENV: 'production',
      DATABASE_URL: 'postgres://u:p@host:5432/db',
      SESSION_SECRET: 'x'.repeat(32),
      TRUST_PROXY: '2',
      PORT: '8080',
    });
    assert.equal(cfg.isProd, true);
    assert.equal(cfg.trustProxy, 2);
    assert.equal(cfg.port, 8080);

    const defaultCfg = validateConfig({ NODE_ENV: 'development' });
    assert.equal(defaultCfg.trustProxy, 1);
  });
});
