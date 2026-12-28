const express = require('express');
const { router } = require('./routes/users');

const app = express();
app.use(router);

module.exports = app;
