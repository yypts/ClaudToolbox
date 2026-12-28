const express = require('express');
const { getUser, updateProfile, renderProfile, renderRaw, renderVueTemplate } = require('../controllers/user');
const { runCommand, checkedCommand } = require('../controllers/command');
const { readDocument, deleteDocument } = require('../controllers/file');
const { renderTemplate } = require('../controllers/template');
const { fetchUrl } = require('../controllers/ssrf');
const { listOrders, literalEval } = require('../controllers/sql');
const { nestedHandler } = require('../controllers/nested');
const { deepHandler } = require('../controllers/deep');

const router = express.Router();

router.get('/users/:id', getUser);
router.post('/users/:id/profile', updateProfile);
router.get('/profile/render', renderProfile);
router.get('/profile/raw', renderRaw);
router.get('/profile/vue-template', renderVueTemplate);
router.get('/commands', runCommand);
router.get('/commands/checked', checkedCommand);
router.get('/documents', readDocument);
router.delete('/documents', deleteDocument);
router.post('/render', renderTemplate);
router.get('/fetch', fetchUrl);
router.get('/orders/:id', listOrders);
router.get('/literal', literalEval);
router.get('/nested', nestedHandler);
router.get('/deep', deepHandler);

module.exports = { router };
