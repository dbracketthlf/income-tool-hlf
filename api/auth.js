const crypto = require('crypto');

// Salted hashed credentials — passwords never stored in plaintext
const USERS = {
  "dbrackett": { hash: "7701945e7aa5712b7b37a4bcf05c44601a10f6a0bb3710dc7df2d037d42cc02a", salt: "94ff0e856a8ee7cd33f2e77ff1a2c946", displayName: "David Brackett" },
  "daves":     { hash: "4a9fadaaa6c8a1ef498fd1e4e9a9ad3c29a82548db5d7966697f7252d374cda6", salt: "a113edd1ab20a4ec4b22e397f29d26cf", displayName: "Dave" },
  "aperry":    { hash: "ba47eb58d291ab6e3e0d4f350a0ef4802a08a9339aa6f59e427aefe863ecf060", salt: "d436557c9b10b38744352db9842af6d0", displayName: "A. Perry" },
  "dhile":     { hash: "cfed65239863e2b12ae8ac63434de9bd9b2018880f4b3e0d5744ce0ce6f25ace", salt: "b6bbf01fc2d5a3f0b92a09a483f21b11", displayName: "D. Hile" },
  "tmartinez": { hash: "b0894bb851c03cadddc9d1673566d6b10f4e4819de73ca5b95d09b4817b59f77", salt: "2a856df6521133d21fa055df66b2b46b", displayName: "T. Martinez" },
  "llongcob":  { hash: "1cbdc23f0d503f64dfb31e5135f456339ebea507291a86a63cbe5438c06a4d53", salt: "c288114a6e704f3b48bcd06d0c4e9de7", displayName: "L. Longcob" },
  "bzanck":    { hash: "0024521ecfddcdd7a23fbd7b10c72acfb5b51eafceae76420df80be33553aaf0", salt: "daf7811a490d4b6a99f1804386e6298b", displayName: "B. Zanck" },
  "mgomez":    { hash: "357bafc6f5c9f97a51c076144dbd3a60a65f74c74f31bdd73637103def02ce45", salt: "df3f07be399fc6ac86a11a64837d4f73", displayName: "M. Gomez" },
};

const ADMIN_USER = "dbrackett"; // can view activity log
const SESSION_HOURS = 8;

// In-memory activity log (persists for server lifetime, good enough for Vercel)
// For permanent storage, NETLIFY_BLOB or a KV store would be needed
const activityLog = [];

function verifyPassword(username, password) {
  const user = USERS[username.toLowerCase()];
  if (!user) return false;
  const hash = crypto.createHmac('sha256', user.salt).update(password).digest('hex');
  return crypto.timingSafeEqual(Buffer.from(hash), Buffer.from(user.hash));
}

function generateToken(username) {
  const payload = { username, exp: Date.now() + SESSION_HOURS * 3600 * 1000 };
  const secret = process.env.SESSION_SECRET || 'hlf-lo-session-2026';
  const data = Buffer.from(JSON.stringify(payload)).toString('base64');
  const sig = crypto.createHmac('sha256', secret).update(data).digest('hex');
  return `${data}.${sig}`;
}

function verifyToken(token) {
  if (!token) return null;
  try {
    const [data, sig] = token.split('.');
    const secret = process.env.SESSION_SECRET || 'hlf-lo-session-2026';
    const expected = crypto.createHmac('sha256', secret).update(data).digest('hex');
    if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
    const payload = JSON.parse(Buffer.from(data, 'base64').toString());
    if (payload.exp < Date.now()) return null;
    return payload;
  } catch(e) { return null; }
}

function logActivity(username, action, details) {
  activityLog.unshift({
    timestamp: new Date().toISOString(),
    username,
    displayName: USERS[username]?.displayName || username,
    action,
    details
  });
  // Keep last 500 entries
  if (activityLog.length > 500) activityLog.splice(500);
}

module.exports = async function(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, GET, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  if (req.method === 'OPTIONS') return res.status(200).end();

  const CORS = { 'Content-Type': 'application/json' };

  // ── LOGIN
  if (req.method === 'POST') {
    let body = '';
    for await (const chunk of req) body += chunk;
    let parsed;
    try { parsed = JSON.parse(body); } catch(e) {
      return res.status(400).json({ error: 'Invalid JSON' });
    }

    // Login request
    if (parsed.action === 'login') {
      const { username, password } = parsed;
      if (!username || !password) return res.status(400).json({ error: 'Username and password required' });

      if (!verifyPassword(username, password)) {
        logActivity(username.toLowerCase(), 'LOGIN_FAILED', 'Invalid credentials');
        return res.status(401).json({ error: 'Invalid username or password' });
      }

      const token = generateToken(username.toLowerCase());
      const user = USERS[username.toLowerCase()];
      logActivity(username.toLowerCase(), 'LOGIN', 'Successful login');

      return res.status(200).json({
        token,
        username: username.toLowerCase(),
        displayName: user.displayName,
        isAdmin: username.toLowerCase() === ADMIN_USER,
        apiKey: process.env.ANTHROPIC_API_KEY
      });
    }

    // Log analysis activity (called after successful analysis)
    if (parsed.action === 'log') {
      const session = verifyToken(parsed.token);
      if (!session) return res.status(401).json({ error: 'Session expired' });
      logActivity(session.username, 'ANALYSIS', parsed.details || '');
      return res.status(200).json({ ok: true });
    }

    return res.status(400).json({ error: 'Unknown action' });
  }

  // ── GET: activity log (admin only) or session check
  if (req.method === 'GET') {
    const token = req.headers.authorization?.replace('Bearer ', '');
    const session = verifyToken(token);

    if (req.url.includes('action=log')) {
      if (!session || session.username !== ADMIN_USER) {
        return res.status(403).json({ error: 'Admin access required' });
      }
      return res.status(200).json({ log: activityLog });
    }

    if (req.url.includes('action=check')) {
      if (!session) return res.status(401).json({ error: 'Session expired' });
      return res.status(200).json({
        username: session.username,
        displayName: USERS[session.username]?.displayName,
        isAdmin: session.username === ADMIN_USER,
        apiKey: process.env.ANTHROPIC_API_KEY
      });
    }
  }

  return res.status(404).json({ error: 'Not found' });
};
