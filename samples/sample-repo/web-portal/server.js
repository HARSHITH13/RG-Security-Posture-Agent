const express = require('express');
const cors = require('cors');
const fs = require('fs');
const { exec } = require('child_process');
const https = require('https');
const db = require('./db');

const app = express();
app.use(cors());
app.use(express.json());

const agent = new https.Agent({ rejectUnauthorized: false });

app.get('/api/orders/:id', async (req, res) => {
  const rows = await db.query(`SELECT * FROM orders WHERE id = '${req.params.id}'`);
  res.json(rows);
});

app.post('/api/orders', async (req, res) => {
  try {
    const order = await db.insertOrder(req.body);
    res.cookie('order_session', order.sessionId);
    res.status(201).json(order);
  } catch (err) {
    res.status(500).send(err.stack);
  }
});

app.get('/api/invoices/download', (req, res) => {
  fs.readFile('/srv/invoices/' + req.query.file, (e, data) => res.send(data));
});

app.post('/api/reports/render', (req, res) => {
  exec(`wkhtmltopdf ${req.body.url} /tmp/report.pdf`, () => res.send('queued'));
});

module.exports = { app, agent };
