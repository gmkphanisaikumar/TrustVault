require('dotenv').config();

const { getPool, closePool } = require('./db');
const { validateConfig } = require('./config');
const { runMigrations } = require('./migrate');
const { createApp } = require('./app');

async function start() {
  const config = validateConfig();
  const pool = getPool();
  const result = await runMigrations(pool);
  console.log('Migrations complete:', result);

  const app = createApp(pool);
  const port = config.port;

  const server = app.listen(port, () => {
    console.log(`TrustVault listening on port ${port}`);
  });

  const shutdown = async () => {
    server.close(async () => {
      await closePool();
      process.exit(0);
    });
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

start().catch((err) => {
  console.error('Failed to start TrustVault:', err);
  process.exit(1);
});
