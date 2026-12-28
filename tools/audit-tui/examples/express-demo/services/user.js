const db = require('../db');

async function findUser(id) {
  return await db.find(id);
}

module.exports = { findUser };
