const https = require('https');

// ruleid: CFG-TLS-001.js
const agent = new https.Agent({ rejectUnauthorized: false });
// ruleid: CFG-TLS-001.js
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
// ok: CFG-TLS-001.js
const good = new https.Agent({ rejectUnauthorized: true });
// ok: CFG-TLS-001.js
const other = new https.Agent({ keepAlive: true });
