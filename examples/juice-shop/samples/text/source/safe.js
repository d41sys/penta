const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFile } = require('child_process');
const db = require('./db');

const app = express();
app.use(express.json());

const sessionSecret = process.env.SESSION_SECRET;

app.get('/products', (req, res) => {
  db.query('SELECT * FROM products WHERE name = ?', [req.query.name], (err, rows) => res.json(rows));
});

app.get('/ping', (req, res) => {
  execFile('ping', ['-c', '1', '127.0.0.1'], (err, out) => res.send(out));
});

app.get('/receipt', (req, res) => {
  const file = path.join(__dirname, 'receipts', path.basename(req.query.file));
  res.send(fs.readFileSync(file));
});

app.get('/preview', async (req, res) => {
  const reply = await fetch('http://127.0.0.1:3001/items/' + encodeURIComponent(req.query.id));
  res.send(await reply.text());
});

app.post('/discount', (req, res) => {
  res.json({ total: Number(req.body.price) * 0.9 });
});

app.post('/register', (req, res) => {
  const digest = crypto.createHash('sha256').update(req.body.nonce).digest('hex');
  res.json({ digest, configured: Boolean(sessionSecret) });
});

function showTerm(box) {
  box.textContent = decodeURIComponent(location.hash.slice(1));
}

module.exports = { app, showTerm };
