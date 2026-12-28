const express = require('express');
const { exec } = require('child_process');
const { findUser: find } = require('../services/user');

const router = express.Router();

router.get('/users/:id', getUser);
router.post('/orders', processOrder);
router.get('/run', runCommand);
router.use(authMiddleware);

async function getUser(req, res) {
  const id = req.query.id;
  const user = await find(id);
  res.json(user);
}

function processOrder(req, res) {
  const order = { template: req.body.template };
  if (order.template) {
    eval(order.template);
  }
  res.send('ok');
}

function runCommand(req, res) {
  const command = req.query.cmd;
  exec(command);
  res.send('done');
}

function authMiddleware(req, res, next) {
  next();
}

module.exports = { router, getUser };
