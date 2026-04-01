const crypto = require('crypto');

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

module.exports = async function(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  if (req.method === 'OPTIONS') return res.status(200).end();
  if (req.method !== 'POST') return res.status(405).end('Method Not Allowed');

  const ANTHROPIC_API_KEY = process.env.ANTHROPIC_API_KEY;

  let body = '';
  for await (const chunk of req) body += chunk;
  let parsed;
  try { parsed = JSON.parse(body); } catch(e) {
    return res.status(400).json({ error: 'Invalid JSON' });
  }

  // Verify session token
  const token = parsed.token || (req.headers.authorization || '').replace('Bearer ', '');
  const session = verifyToken(token);
  if (!session) {
    return res.status(401).json({ error: 'Session expired — please log in again' });
  }

  // Guidelines chat proxy to Anthropic
  const postData = JSON.stringify({
    model: 'claude-sonnet-4-6',
    max_tokens: 2000,
    system: parsed.system || '',
    messages: parsed.messages || []
  });

  try {
    const https = require('https');
    const result = await new Promise((resolve, reject) => {
      const options = {
        hostname: 'api.anthropic.com', port: 443,
        path: '/v1/messages', method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(postData),
          'x-api-key': ANTHROPIC_API_KEY,
          'anthropic-version': '2023-06-01'
        }
      };
      const req2 = https.request(options, (r) => {
        let data = '';
        r.on('data', c => data += c);
        r.on('end', () => resolve({ status: r.statusCode, body: data }));
      });
      req2.on('error', reject);
      req2.write(postData);
      req2.end();
    });
    res.status(result.status).setHeader('Content-Type', 'application/json').end(result.body);
  } catch(err) {
    res.status(500).json({ error: { message: err.message } });
  }
};
