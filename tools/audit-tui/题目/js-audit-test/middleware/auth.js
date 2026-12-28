function authMiddleware(req, res, next) {
  const token = req.headers['x-api-token'];
  if (!token) {
    return res.status(401).end();
  }
  next();
}

module.exports = { authMiddleware };
