import crypto from 'node:crypto';
import { start } from './dist/lib/server-impl.js';
import AuthenticationRequired from './dist/lib/types/authentication-required.js';
import { startSession } from './dist/lib/sessions/session-lifecycle.js';

const {
  AUTH0_DOMAIN,
  AUTH0_CLIENT_ID,
  AUTH0_CLIENT_SECRET,
  AUTH0_CALLBACK_URL,
  AUTH0_GROUP_PROPERTY_NAME = 'https://www.zeenea.com/group',
  AUTH0_ALLOWED_GROUP_PREFIX = 'feature-toggle-',
  ENVIRONMENT = 'dev',
  SECRET,
} = process.env;

const ADMIN_ROOT_ROLE_ID = Number(process.env.AUTH0_ADMIN_ROOT_ROLE_ID || 1);
const VIEWER_ROOT_ROLE_ID = Number(process.env.AUTH0_VIEWER_ROOT_ROLE_ID || 3);
const STATE_COOKIE = 'zeenea_oidc';
const STATE_TTL_MS = 10 * 60 * 1000;

const base64url = (buf) => buf.toString('base64url');

function sign(payload) {
  return crypto.createHmac('sha256', SECRET).update(payload).digest('base64url');
}

function sealState(data) {
  const payload = base64url(Buffer.from(JSON.stringify(data)));
  return `${payload}.${sign(payload)}`;
}

function openState(token) {
  const [payload, signature] = (token || '').split('.');
  if (!payload || !signature) return undefined;
  const expected = sign(payload);
  if (
    expected.length !== signature.length ||
    !crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(signature))
  ) {
    return undefined;
  }
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    return Date.now() - data.ts > STATE_TTL_MS ? undefined : data;
  } catch {
    return undefined;
  }
}

const issuer = () => process.env.AUTH0_ISSUER || `https://${AUTH0_DOMAIN}`;

function authorizeUrl({ state, verifier, redirectUri }) {
  const challenge = base64url(crypto.createHash('sha256').update(verifier).digest());
  const params = new URLSearchParams({
    client_id: AUTH0_CLIENT_ID,
    response_type: 'code',
    redirect_uri: redirectUri,
    scope: 'openid email profile',
    state,
    code_challenge: challenge,
    code_challenge_method: 'S256',
  });
  return `${issuer()}/authorize?${params}`;
}

async function exchangeCode({ code, verifier, redirectUri }) {
  const response = await fetch(`${issuer()}/oauth/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      grant_type: 'authorization_code',
      client_id: AUTH0_CLIENT_ID,
      client_secret: AUTH0_CLIENT_SECRET,
      code,
      redirect_uri: redirectUri,
      code_verifier: verifier,
    }),
  });
  if (!response.ok) {
    throw new Error(`token exchange failed with ${response.status}`);
  }
  return response.json();
}

async function fetchProfile(accessToken) {
  const response = await fetch(`${issuer()}/userinfo`, {
    headers: { authorization: `Bearer ${accessToken}` },
  });
  if (!response.ok) {
    throw new Error(`userinfo failed with ${response.status}`);
  }
  return response.json();
}

function allowedGroup() {
  return `${AUTH0_ALLOWED_GROUP_PREFIX}${ENVIRONMENT}`;
}

function cookieOptions(req) {
  return {
    httpOnly: true,
    sameSite: 'lax',
    secure: (AUTH0_CALLBACK_URL || '').startsWith('https://'),
    path: '/',
    maxAge: STATE_TTL_MS,
  };
}

function zeeneaAuth(basePath) {
  const loginRoute = `${basePath}/api/admin/login`;
  const callbackRoute = `${basePath}/api/auth/callback`;
  const errorRoute = `${basePath}/api/admin/error-login`;

  return async (app, config, services) => {
    const logger = config.getLogger('zeenea-auth0');

    app.get(loginRoute, (req, res) => {
      const verifier = base64url(crypto.randomBytes(32));
      const state = base64url(crypto.randomBytes(16));
      res.cookie(STATE_COOKIE, sealState({ state, verifier, ts: Date.now() }), cookieOptions(req));
      res.redirect(authorizeUrl({ state, verifier, redirectUri: AUTH0_CALLBACK_URL }));
    });

    app.get(callbackRoute, async (req, res) => {
      const pending = openState(req.cookies[STATE_COOKIE]);
      res.clearCookie(STATE_COOKIE, cookieOptions(req));

      const deny = (reason) => {
        logger.warn(`Auth0 login refused: ${reason}`);
        res.redirect(errorRoute);
      };

      if (!pending || pending.state !== req.query.state) {
        return deny('state mismatch');
      }
      if (!req.query.code) {
        return deny('no authorization code');
      }

      try {
        const tokens = await exchangeCode({
          code: req.query.code,
          verifier: pending.verifier,
          redirectUri: AUTH0_CALLBACK_URL,
        });
        const profile = await fetchProfile(tokens.access_token);
        const groups = profile[AUTH0_GROUP_PROPERTY_NAME] || [];
        const email = profile.email;

        if (!email) {
          return deny('no email in profile');
        }

        const rootRole = groups.includes(allowedGroup())
          ? ADMIN_ROOT_ROLE_ID
          : VIEWER_ROOT_ROLE_ID;

        const user = await services.userService.loginUserSSO({
          email,
          name: profile.name,
          rootRole,
          autoCreate: true,
        });

        // loginUserSSO applies rootRole only when it creates the user, so a change of group
        // afterwards would otherwise never reach an existing account.
        const currentRole = await services.accessService.getRootRoleForUser(user.id);
        if (currentRole?.id !== rootRole) {
          await services.accessService.setUserRootRole(user.id, rootRole);
        }

        await startSession(req, user);
        logger.info(`Auth0 login: ${email} as root role ${rootRole}`);
        return res.redirect(`${basePath}/`);
      } catch (error) {
        return deny(error.message);
      }
    });

    app.use(`${basePath}/api/admin/`, (req, _res, next) => {
      if (req.session?.user) {
        req.user = req.session.user;
      }
      next();
    });

    app.use(`${basePath}/api`, (req, res, next) => {
      if (req.user) {
        return next();
      }
      return res
        .status(401)
        .json(
          new AuthenticationRequired({
            path: loginRoute,
            type: 'custom',
            message:
              'You have to identify yourself in order to use Unleash. Click the button and follow the instructions.',
          }),
        )
        .end();
    });
  };
}

const basePath = process.env.BASE_PATH || '';

await start({
  authentication: {
    type: 'custom',
    customAuthHandler: zeeneaAuth(basePath),
  },
});
