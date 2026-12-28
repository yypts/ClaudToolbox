const { db } = require('../services/db');

function listOrders(req, res) {
  const id = req.params.id;
  db.query('SELECT * FROM orders WHERE id = ' + id);
  res.send('ok');
}

function literalEval(req, res) {
  eval('1 + 1');
  res.send(req.query.ok);
}

module.exports = { listOrders, literalEval };
