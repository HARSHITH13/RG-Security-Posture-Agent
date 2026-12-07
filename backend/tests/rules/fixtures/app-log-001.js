function positives() {
  // ruleid: APP-LOG-001.js
  try {
    risky();
  } catch (e) {}
  // ruleid: APP-LOG-001.js
  try {
    risky();
  } catch {}
}

function negatives() {
  // ok: APP-LOG-001.js
  try {
    risky();
  } catch (e) {
    console.error('risky failed', e);
  }
  // ok: APP-LOG-001.js
  try {
    risky();
  } catch (e) {
    throw new Error('wrapped');
  }
}
