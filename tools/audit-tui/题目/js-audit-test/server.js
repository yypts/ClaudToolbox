const express = require('express');
const cron = require('cron');
const { router } = require('./routes');
const { authMiddleware } = require('./middleware/auth');
const { cleanupHandler } = require('./jobs/cleanup');
const { registerEventHandlers } = require('./events/orders');

const app = express();

app.use(express.json());
app.use(authMiddleware);
app.use('/api', router);
registerEventHandlers();
cron.schedule('*/5 * * * *', cleanupHandler);
app.listen(3000);
