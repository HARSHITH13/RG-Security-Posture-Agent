function login(req, res, token) {
  // ruleid: APP-SESS-001.express
  res.cookie('sid', token);
  // ruleid: APP-SESS-001.express
  res.cookie('sid', token, { httpOnly: true });
  // ok: APP-SESS-001.express
  res.cookie('sid', token, { httpOnly: true, secure: true, sameSite: 'lax' });
  // ok: APP-SESS-001.express
  res.cookie('sid', token, { secure: true, sameSite: 'strict', httpOnly: true });
}
