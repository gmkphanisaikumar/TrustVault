process.env.NODE_ENV = 'test';

function getValidatedTestDatabaseUrl(
  testDbUrl = process.env.TEST_DATABASE_URL,
  prodDbUrl = process.env.DATABASE_URL
) {
  if (!testDbUrl) {
    throw new Error(
      'TEST_DATABASE_URL is required to run tests. Refusing to run against production/default DB.'
    );
  }

  if (prodDbUrl && testDbUrl === prodDbUrl) {
    throw new Error(
      'TEST_DATABASE_URL must not equal DATABASE_URL. Refusing to run tests.'
    );
  }

  const parsedDbName = new URL(testDbUrl).pathname.replace(/^\//, '');
  if (!parsedDbName.toLowerCase().includes('test')) {
    throw new Error(
      `TEST_DATABASE_URL database name ("${parsedDbName}") must contain "test". Refusing to run tests.`
    );
  }

  return testDbUrl;
}

async function resetTestSchema(pool) {
  await pool.query('DROP SCHEMA public CASCADE; CREATE SCHEMA public;');
}

module.exports = {
  getValidatedTestDatabaseUrl,
  resetTestSchema,
};
