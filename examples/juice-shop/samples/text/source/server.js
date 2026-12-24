const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { exec } = require('child_process');
const db = require('./db');

const app = express();
app.use(express.json());

const sessionSecret = 'fake-lab-only-not-a-secret';

app.get('/products', (req, res) => {
  const name = req.query.name;
  db.query("SELECT * FROM products WHERE name = '" + name + "'", (err, rows) => res.json(rows));
});

app.get('/ping', (req, res) => {
  exec('ping -c 1 ' + req.query.host, (err, out) => res.send(out));
});

app.get('/receipt', (req, res) => {
  const file = path.join(__dirname, 'receipts', req.query.file);
  res.send(fs.readFileSync(file));
});

app.get('/preview', async (req, res) => {
  const reply = await fetch(req.query.url);
  res.send(await reply.text());
});

app.post('/discount', (req, res) => {
  res.json({ total: eval(req.body.formula) });
});

app.post('/register', (req, res) => {
  const digest = crypto.createHash('md5').update(req.body.password).digest('hex');
  res.json({ digest, sessionSecret: sessionSecret.length });
});

app.listen(3001, '127.0.0.1');
