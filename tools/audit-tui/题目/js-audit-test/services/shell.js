const { exec } = require('child_process');

function runShell(command) {
  return exec(command);
}

module.exports = { runShell };
