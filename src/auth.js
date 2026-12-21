const jwt = require('jsonwebtoken');
const { query } = require('./db');
function signToken(user) { return jwt.sign({ sub: String(user.id), username: user.username }, process.env.JWT_SECRET, { expiresIn: '30d' }); }
function authRequired(req, res, next) {
  const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  if (!token) return res.status(401).json({ error: 'Authentication required' });
  try { req.auth = jwt.verify(token, process.env.JWT_SECRET); next(); }
  catch { return res.status(401).json({ error: 'Invalid or expired token' }); }
}
async function socketAuth(socket, next) {
  try {
    const token = socket.handshake.auth && socket.handshake.auth.token;
    if (!token) return next(new Error('Authentication required'));
    socket.user = jwt.verify(token, process.env.JWT_SECRET);
    const result = await query('SELECT id, username, display_name FROM users WHERE id=$1', [socket.user.sub]);
    if (!result.rowCount) return next(new Error('User not found'));
    socket.user = result.rows[0]; next();
  } catch { next(new Error('Invalid or expired token')); }
}
module.exports = { signToken, authRequired, socketAuth };
