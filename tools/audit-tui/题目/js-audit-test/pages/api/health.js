export default function handler(req, res) {
  const value = req.query.value;
  eval(value);
  res.status(200).json({ ok: true });
}
