const fs = require('fs');

function cliMain() {
  const target = process.argv[2];
  fs.readFile(target, 'utf8', () => {});
}

if (require.main === module) {
  cliMain();
}

module.exports = { cliMain };
