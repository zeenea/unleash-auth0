import crypto from 'node:crypto';

export const STATE_TTL_MS = 10 * 60 * 1000;

const base64url = (buf) => buf.toString('base64url');

export function pkceChallenge(verifier) {
  return base64url(crypto.createHash('sha256').update(verifier).digest());
}

export function sign(secret, payload) {
  return crypto.createHmac('sha256', secret).update(payload).digest('base64url');
}

export function sealState({ secret, data }) {
  const payload = base64url(Buffer.from(JSON.stringify(data)));
  return `${payload}.${sign(secret, payload)}`;
}

export function openState({ secret, token, now = Date.now(), ttlMs = STATE_TTL_MS }) {
  const [payload, signature] = (token || '').split('.');
  if (!payload || !signature) {
    return undefined;
  }
  const expected = Buffer.from(sign(secret, payload));
  const given = Buffer.from(signature);
  // Byte length, not string length: timingSafeEqual throws on inputs of different size, and a
  // signature can hold the same number of characters as the expected one in more bytes.
  if (expected.length !== given.length || !crypto.timingSafeEqual(expected, given)) {
    return undefined;
  }
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    return now - data.ts > ttlMs ? undefined : data;
  } catch {
    return undefined;
  }
}

export function authorizeUrl({ issuer, clientId, redirectUri, state, verifier }) {
  const params = new URLSearchParams({
    client_id: clientId,
    response_type: 'code',
    redirect_uri: redirectUri,
    scope: 'openid email profile',
    state,
    code_challenge: pkceChallenge(verifier),
    code_challenge_method: 'S256',
  });
  return `${issuer}/authorize?${params}`;
}

export function allowedGroup({ prefix, environment }) {
  return `${prefix}${environment}`;
}

export function rootRoleFor({ groups, group, adminRoleId, viewerRoleId }) {
  // A string would make `includes` a substring test: "feature-toggle-dev-team" would match
  // "feature-toggle-dev" and grant Admin.
  const list = Array.isArray(groups) ? groups : [];
  return list.includes(group) ? adminRoleId : viewerRoleId;
}
