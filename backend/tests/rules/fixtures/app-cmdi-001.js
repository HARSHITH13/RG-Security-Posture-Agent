const cp = require('child_process');
const { exec } = require('child_process');

function positives(req) {
  // ruleid: APP-CMDI-001.js
  cp.exec("convert " + req.query.file);
  // ruleid: APP-CMDI-001.js
  exec(`git log ${req.body.ref}`, () => {});
}

function negatives(req) {
  // ok: APP-CMDI-001.js
  cp.execFile("convert", [req.query.file]);
  // ok: APP-CMDI-001.js
  exec("git status", () => {});
  // ok: APP-CMDI-001.js
  /a(b)/.exec(req.query.q);
}
