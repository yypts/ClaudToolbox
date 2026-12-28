async function handler(event, context) {
  const value = process.env.ORDER_TEXT;
  eval(value);
  return { statusCode: 200 };
}

exports.handler = handler;
