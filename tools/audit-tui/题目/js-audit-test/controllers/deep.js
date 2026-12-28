const { levelOne } = require('../services/deep');

function deepHandler(req, res) {
  const value = req.query.value;
  return levelOne(value);
}

module.exports = { deepHandler };
