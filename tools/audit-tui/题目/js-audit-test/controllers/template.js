const handlebars = require('handlebars');

function renderTemplate(req, res) {
  const source = req.query.template;
  const template = handlebars.compile(source);
  res.send(template({}));
}

module.exports = { renderTemplate };
