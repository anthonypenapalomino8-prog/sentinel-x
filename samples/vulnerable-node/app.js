// INTENTIONALLY VULNERABLE demo code for SENTINEL X. Never deploy.
const { exec } = require("child_process");
const express = require("express");
const app = express();

app.get("/ping", (req, res) => {
  exec("ping -c 1 " + req.query.host, (err, out) => res.send(out)); // command injection
});
app.get("/calc", (req, res) => res.send(String(eval(req.query.expr)))); // code injection
app.get("/greet", (req, res) => {
  document.getElementById("out").innerHTML = req.query.name; // DOM XSS pattern
});
module.exports = app;
