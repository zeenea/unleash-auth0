import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';

import {
  STATE_TTL_MS,
  allowedGroup,
  authorizeUrl,
  openState,
  pkceChallenge,
  rootRoleFor,
  sealState,
} from '../auth.mjs';

test('the PKCE challenge is the base64url SHA-256 of the verifier', () => {
  const verifier = 'a-verifier-value';
  assert.equal(
    pkceChallenge(verifier),
    crypto.createHash('sha256').update(verifier).digest('base64url'),
  );
});

test('the authorize URL carries what Auth0 needs and the challenge, never the verifier', () => {
  const url = new URL(
    authorizeUrl({
      issuer: 'https://tenant.eu.auth0.com',
      clientId: 'the-client',
      redirectUri: 'https://feature-toggle/api/auth/callback',
      state: 'the-state',
      verifier: 'the-verifier',
    }),
  );

  assert.equal(url.origin, 'https://tenant.eu.auth0.com');
  assert.equal(url.pathname, '/authorize');
  assert.equal(url.searchParams.get('client_id'), 'the-client');
  assert.equal(url.searchParams.get('response_type'), 'code');
  assert.equal(url.searchParams.get('redirect_uri'), 'https://feature-toggle/api/auth/callback');
  assert.equal(url.searchParams.get('scope'), 'openid email profile');
  assert.equal(url.searchParams.get('state'), 'the-state');
  assert.equal(url.searchParams.get('code_challenge'), pkceChallenge('the-verifier'));
  assert.equal(url.searchParams.get('code_challenge_method'), 'S256');
  assert.equal(url.searchParams.get('code_verifier'), null);
});

test('a sealed state round-trips', () => {
  const data = { state: 'the-state', verifier: 'the-verifier', ts: 1_700_000_000_000 };
  const token = sealState({ secret: 'secret', data });

  assert.deepEqual(openState({ secret: 'secret', token, now: data.ts + 1_000 }), data);
});

test('a state sealed with another secret is refused', () => {
  const token = sealState({ secret: 'secret', data: { state: 's', verifier: 'v', ts: Date.now() } });

  assert.equal(openState({ secret: 'other', token }), undefined);
});

test('a tampered state is refused', () => {
  const token = sealState({ secret: 'secret', data: { state: 's', verifier: 'v', ts: Date.now() } });
  const [payload, signature] = token.split('.');
  const tampered = `${payload.slice(0, -2)}xx.${signature}`;

  assert.equal(openState({ secret: 'secret', token: tampered }), undefined);
});

test('a state older than the TTL is refused', () => {
  const data = { state: 's', verifier: 'v', ts: 1_700_000_000_000 };
  const token = sealState({ secret: 'secret', data });

  assert.equal(openState({ secret: 'secret', token, now: data.ts + STATE_TTL_MS + 1 }), undefined);
});

test('a malformed or missing state is refused', () => {
  assert.equal(openState({ secret: 'secret', token: '' }), undefined);
  assert.equal(openState({ secret: 'secret', token: 'no-dot' }), undefined);
  assert.equal(openState({ secret: 'secret', token: undefined }), undefined);
});

test('a signature of the right length in characters but not in bytes is refused, not thrown', () => {
  const token = sealState({ secret: 'secret', data: { state: 's', verifier: 'v', ts: Date.now() } });
  const [payload, signature] = token.split('.');
  const swapped = `é${signature.slice(0, -1)}`;

  assert.equal(swapped.length, signature.length);
  assert.equal(openState({ secret: 'secret', token: `${payload}.${swapped}` }), undefined);
});

test('the allowed group is the prefix plus the environment', () => {
  assert.equal(allowedGroup({ prefix: 'feature-toggle-', environment: 'preprod' }), 'feature-toggle-preprod');
});

test('a member of the group gets Admin, anyone else Viewer', () => {
  const roles = { group: 'feature-toggle-prod', adminRoleId: 1, viewerRoleId: 3 };

  assert.equal(rootRoleFor({ ...roles, groups: ['other', 'feature-toggle-prod'] }), 1);
  assert.equal(rootRoleFor({ ...roles, groups: ['other'] }), 3);
  assert.equal(rootRoleFor({ ...roles, groups: [] }), 3);
  assert.equal(rootRoleFor({ ...roles, groups: undefined }), 3);
});

test('a claim that is a string never matches by substring', () => {
  const roles = { group: 'feature-toggle-dev', adminRoleId: 1, viewerRoleId: 3 };

  assert.equal(rootRoleFor({ ...roles, groups: 'feature-toggle-dev-team' }), 3);
  assert.equal(rootRoleFor({ ...roles, groups: ['feature-toggle-dev-team'] }), 3);
});
