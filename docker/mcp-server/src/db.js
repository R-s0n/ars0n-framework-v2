const { Pool } = require('pg');
const { assertSqlAllowed } = require('./security');

let pool;

function getPool() {
  if (!pool) {
    pool = new Pool({
      connectionString: process.env.DATABASE_URL || 'postgres://postgres:postgres@db:5432/ars0n',
      max: 10,
      idleTimeoutMillis: 30000,
      connectionTimeoutMillis: 10000,
      query_timeout: 30000,
      statement_timeout: 30000,
      keepAlive: true,
    });
    pool.on('error', (err) => {
      console.error('[MCP-DB] Idle pool client error:', err.message);
    });
  }
  return pool;
}

async function query(text, params, options) {
  if (!(options && options.internalAuth === true)) {
    assertSqlAllowed(text);
  }
  const client = await getPool().connect();
  try {
    return await client.query(text, params);
  } finally {
    client.release();
  }
}

module.exports = { getPool, query };
