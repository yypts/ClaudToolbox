const { exec } = require('child_process');
const { runShell } = require('../services/shell');

function runCommand(req, res) {
  const cmd = req.query.cmd;
  exec(cmd);
  res.send('done');
}

function checkedCommand(req, res) {
  const cmd = req.query.cmd;
  if (cmd) {
    runShell(cmd);
  }
  res.end();
}

module.exports = { runCommand, checkedCommand };
