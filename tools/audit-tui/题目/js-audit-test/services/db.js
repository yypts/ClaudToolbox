const { Client } = require('pg');

const client = new Client();

function query(statement) {
  return client.query(statement);
}

module.exports = { db: { query } };
