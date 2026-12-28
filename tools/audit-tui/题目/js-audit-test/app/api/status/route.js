export async function GET(req) {
  const value = req.query.value;
  eval(value);
  return new Response('ok');
}
