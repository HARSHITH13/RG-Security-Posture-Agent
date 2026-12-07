const axios = require('axios');

app.get('/proxy', async (req, res) => {
  // ruleid: APP-SSRF-001.js
  const r = await axios.get(req.query.url);
  // ruleid: APP-SSRF-001.js
  const r2 = await fetch(`http://${req.body.host}/status`);
  // ok: APP-SSRF-001.js
  const r3 = await axios.get(isAllowedUrl(req.query.url));
  // ok: APP-SSRF-001.js
  const r4 = await fetch('https://status.example.com');
  res.json({ a: r.status, b: r2.status, c: r3.status, d: r4.status });
});
