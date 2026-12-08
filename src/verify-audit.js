require('dotenv').config();

const { getPool, closePool } = require('./db');
const { verifyChain } = require('./audit');

async function main() {
  const pool = getPool();
  try {
    const result = await verifyChain(pool);
    console.log(JSON.stringify(result, null, 2));
    process.exitCode = result.ok ? 0 : 1;
  } finally {
    await closePool();
  }
}

main().catch((err) => {
  console.error('verify-audit failed:', err);
  process.exit(1);
});
