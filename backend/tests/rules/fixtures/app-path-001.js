const fs = require('fs');
const path = require('path');

app.get('/file', (req, res) => {
  // ruleid: APP-PATH-001.js
  fs.readFile('/srv/data/' + req.query.name, (e, d) => res.send(d));
});

app.get('/dl', (req, res) => {
  // ruleid: APP-PATH-001.js
  res.sendFile(req.params.file);
});

app.get('/safe', (req, res) => {
  // ok: APP-PATH-001.js
  fs.readFile('/srv/data/' + path.basename(req.query.name), (e, d) => res.send(d));
  // ok: APP-PATH-001.js
  res.sendFile('/srv/data/index.html');
});
