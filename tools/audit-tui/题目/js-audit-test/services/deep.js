function levelOne(value) {
  return levelTwo(value);
}

function levelTwo(value) {
  return levelThree(value);
}

function levelThree(value) {
  return levelFour(value);
}

function levelFour(value) {
  return levelFive(value);
}

function levelFive(value) {
  eval(value);
}

module.exports = { levelOne };
