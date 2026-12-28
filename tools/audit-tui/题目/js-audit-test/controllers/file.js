const fs = require('fs');
const path = require('path');

function readDocument(req, res) {
  const name = req.query.name;
  const target = path.join('/srv/documents', name);
  fs.readFile(target, 'utf8', (error, data) => {
    if (error) {
      return res.status(404).end();
    }
    res.type('text/plain').send(data);
  });
}

function deleteDocument(req, res) {
  const name = req.query.name;
  try {
    fs.unlink('/srv/documents/' + name, () => {});
    res.send('deleted');
  } catch (error) {
    res.status(500).end();
  }
}

module.exports = { readDocument, deleteDocument };
