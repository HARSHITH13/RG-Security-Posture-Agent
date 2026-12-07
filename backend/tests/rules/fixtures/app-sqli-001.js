async function handlers(db, req) {
  // ruleid: APP-SQLI-001.js
  await db.query("SELECT * FROM orders WHERE id = " + req.params.id);
  // ruleid: APP-SQLI-001.js
  await db.query(`SELECT * FROM orders WHERE owner = '${req.query.owner}'`);
  // ok: APP-SQLI-001.js
  await db.query("SELECT * FROM orders WHERE id = $1", [req.params.id]);
  // ok: APP-SQLI-001.js
  await db.query(`SELECT count(*) FROM orders`);
  // ok: APP-SQLI-001.js
  console.log("id " + req.params.id);
  // ok: APP-SQLI-001.js
  exec(`git log ${req.query.ref}`);
}
