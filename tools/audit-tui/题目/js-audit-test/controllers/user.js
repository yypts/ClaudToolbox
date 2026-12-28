const { findUserDeep } = require('../services/users');
const { escapeHtml } = require('../utils/sanitize');

function getUser(req, res) {
  const id = req.params.id;
  const user = findUserDeep(id);
  res.json(user);
}

function updateProfile(req, res) {
  const bio = escapeHtml(req.body.bio);
  eval(bio);
  res.send('updated');
}

function renderProfile(req, res) {
  const html = req.query.html;
  document.getElementById('profile').innerHTML = html;
}

function renderRaw(req, res) {
  const text = req.query.text;
  document.write(text);
  res.end();
}

function renderVueTemplate(req, res) {
  const html = req.query.html;
  return `<div v-html="${html}"></div>`;
}

module.exports = {
  getUser,
  updateProfile,
  renderProfile,
  renderRaw,
  renderVueTemplate,
};
