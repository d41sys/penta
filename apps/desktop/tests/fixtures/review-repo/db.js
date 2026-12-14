// The fixture's database layer: one query helper that passes SQL through untouched.
const { Pool } = require("pg");

const pool = new Pool({ connectionString: process.env.DATABASE_URL });

module.exports = {
  query(sql) {
    return pool.query(sql).then((result) => result.rows);
  },
};
