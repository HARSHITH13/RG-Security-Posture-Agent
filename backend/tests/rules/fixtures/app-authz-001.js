const express = require('express');
const app = express();
const requireAuth = require('./auth');

// ruleid: APP-AUTHZ-001.express
app.post('/transfer', (req, res) => {
  res.send('ok');
});

// ruleid: APP-AUTHZ-001.express
app.delete('/users/:id', function (req, res) {
  res.send('ok');
});

// ok: APP-AUTHZ-001.express
app.post('/secure-transfer', requireAuth, (req, res) => {
  res.send('ok');
});

// ok: APP-AUTHZ-001.express
app.get('/public', (req, res) => {
  res.send('ok');
});
