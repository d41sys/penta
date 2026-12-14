// A small Express service for the layout lint's Code Review pages: it has routes to extract
// and the kind of sinks the hotspot scan looks for. It is never run.
const express = require("express");
const { exec } = require("child_process");
const db = require("./db");

const app = express();
app.use(express.json());

app.get("/api/invoices/:id", async (req, res) => {
  const rows = await db.query("SELECT * FROM invoices WHERE id = " + req.params.id);
  res.json(rows);
});

app.post("/api/reports/render", (req, res) => {
  exec("wkhtmltopdf " + req.body.url + " /tmp/report.pdf", (err) => {
    res.status(err ? 500 : 200).end();
  });
});

app.post("/api/rules/eval", (req, res) => {
  res.json({ result: eval(req.body.expression) });
});

app.get("/redirect", (req, res) => {
  res.redirect(req.query.next);
});

app.listen(3000);
