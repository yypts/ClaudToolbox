const { parseProfile } = require('./profile');

function findUserDeep(id) {
  return parseProfile(id).user;
}

module.exports = { findUserDeep };
