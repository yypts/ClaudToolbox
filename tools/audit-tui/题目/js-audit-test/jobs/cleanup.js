const fs = require('fs');

function cleanupHandler() {
  const target = process.env.CLEANUP_DIR;
  fs.rm(target, { recursive: true }, () => {});
}

module.exports = { cleanupHandler };
