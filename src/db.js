const { Pool } = require('pg');
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.PGSSL === 'true' ? { rejectUnauthorized: false } : undefined });
pool.on('error', err => console.error('Unexpected PostgreSQL error', err));
module.exports = { pool, query: (text, params) => pool.query(text, params) };
