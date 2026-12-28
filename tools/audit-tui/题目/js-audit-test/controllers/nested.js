function nestedHandler(req, res) {
  function inner(input) {
    return eval(input);
  }
  return inner(req.query.code);
}

module.exports = { nestedHandler };
