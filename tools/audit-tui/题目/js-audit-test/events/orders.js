const EventEmitter = require('events');

const emitter = new EventEmitter();

function onOrderCreated(event) {
  const value = event.target.value;
  eval(value);
}

function registerEventHandlers() {
  emitter.on('order.created', onOrderCreated);
}

module.exports = { emitter, registerEventHandlers };
