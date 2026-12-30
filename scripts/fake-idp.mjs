import fs from 'node:fs';
import http from 'node:http';

const PORT = Number(process.env.PORT || 8080);
const PROFILE_FILE = process.env.PROFILE_FILE || '/app/profile.json';
const CLAIM = 'https://www.zeenea.com/group';

// Read per request, so a test changes the profile without restarting the container.
function profile() {
  const wanted = JSON.parse(fs.readFileSync(PROFILE_FILE, 'utf8'));
  const body = { email: wanted.email, name: 'Smoke User' };
  if (!wanted.claimMissing) {
    body[CLAIM] = wanted.groups || [];
  }
  return body;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://127.0.0.1:${PORT}`);

  if (url.pathname === '/authorize') {
    const redirect = url.searchParams.get('redirect_uri');
    const state = url.searchParams.get('state');
    res.writeHead(302, { location: `${redirect}?code=fakecode&state=${state}` });
    return res.end();
  }

  if (url.pathname === '/oauth/token' && req.method === 'POST') {
    let body = '';
    for await (const chunk of req) body += chunk;
    if (JSON.parse(body).code !== 'fakecode') {
      res.writeHead(400).end('bad code');
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    return res.end(JSON.stringify({ access_token: 'fake-access-token', token_type: 'Bearer' }));
  }

  if (url.pathname === '/userinfo') {
    if (req.headers.authorization !== 'Bearer fake-access-token') {
      res.writeHead(401).end('bad token');
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    return res.end(JSON.stringify(profile()));
  }

  res.writeHead(404).end('not found');
});

server.listen(PORT, () => console.log(`fake IdP on ${PORT}, profile from ${PROFILE_FILE}`));
