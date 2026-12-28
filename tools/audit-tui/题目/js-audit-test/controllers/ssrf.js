async function fetchUrl(req, res) {
  const url = req.query.url;
  const response = await fetch(url);
  res.send(await response.text());
}

module.exports = { fetchUrl };
