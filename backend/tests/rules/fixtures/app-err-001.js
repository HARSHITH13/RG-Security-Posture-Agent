async function handler(req, res) {
  try {
    await work();
  } catch (err) {
    // ruleid: APP-ERR-001.js
    res.status(500).send(err.stack);
  }
}

async function handler2(req, res) {
  try {
    await work();
  } catch (e) {
    // ruleid: APP-ERR-001.js
    res.json({ error: e.message });
  }
}

async function ok1(req, res) {
  try {
    await work();
  } catch (e) {
    console.error(e);
    // ok: APP-ERR-001.js
    res.status(500).json({ error: 'internal error' });
  }
}

function ok2(req, res, value) {
  // ok: APP-ERR-001.js
  res.json({ value });
}
