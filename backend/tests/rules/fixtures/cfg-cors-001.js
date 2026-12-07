const cors = require('cors');

// ruleid: CFG-CORS-001.js
app.use(cors());
// ruleid: CFG-CORS-001.js
res.header("Access-Control-Allow-Origin", "*");
// ok: CFG-CORS-001.js
app.use(cors({ origin: ['https://portal.example.com'] }));
// ok: CFG-CORS-001.js
res.header("Access-Control-Allow-Origin", "https://portal.example.com");
