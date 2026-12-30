import crypto from 'node:crypto';
import { start } from './dist/lib/server-impl.js';
import AuthenticationRequired from './dist/lib/types/authentication-required.js';
import { startSession } from './dist/lib/sessions/session-lifecycle.js';
import {
  STATE_TTL_MS,
  allowedGroup,
  authorizeUrl,
  openState,
  rootRoleFor,
  sealState,
} from './auth.mjs';

const {
  AUTH0_DOMAIN,
  AUTH0_CLIENT_ID,
  AUTH0_CLIENT_SECRET,
  AUTH0_CALLBACK_URL,
  AUTH0_GROUP_PROPERTY_NAME = 'https://www.zeenea.com/group',
  AUTH0_ALLOWED_GROUP_PREFIX = 'feature-toggle-',
  ENVIRONMENT = 'dev',
} = process.env;

const ADMIN_ROOT_ROLE_ID = Number(process.env.AUTH0_ADMIN_ROOT_ROLE_ID || 1);
const VIEWER_ROOT_ROLE_ID = Number(process.env.AUTH0_VIEWER_ROOT_ROLE_ID || 3);
const STATE_COOKIE = 'zeenea_oidc';

// The state cookie is signed with it. SECRET when the deployment provides one, else the Auth0
// client secret, which every deployment already mounts; fail at startup rather than at first login.
const SESSION_SECRET = process.env.SECRET || AUTH0_CLIENT_SECRET;
if (!SESSION_SECRET) {
  throw new Error('SECRET or AUTH0_CLIENT_SECRET must be set: the login state cookie is signed with it');
}

const base64url = (buf) => buf.toString('base64url');

const issuer = () => process.env.AUTH0_ISSUER || `https://${AUTH0_DOMAIN}`;

const group = allowedGroup({ prefix: AUTH0_ALLOWED_GROUP_PREFIX, environment: ENVIRONMENT });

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
      res.cookie(
        STATE_COOKIE,
        sealState({ secret: SESSION_SECRET, data: { state, verifier, ts: Date.now() } }),
        cookieOptions(req),
      );
      res.redirect(
        authorizeUrl({
          issuer: issuer(),
          clientId: AUTH0_CLIENT_ID,
          redirectUri: AUTH0_CALLBACK_URL,
          state,
          verifier,
        }),
      );
    });

    app.get(callbackRoute, async (req, res) => {
      const deny = (reason) => {
        logger.warn(`Auth0 login refused: ${reason}`);
        res.redirect(errorRoute);
      };

      // No Max-Age on the clear: Express merges it over the past Expires, and RFC 6265 then
      // prefers Max-Age, which would keep the cookie for another ten minutes.
      const { maxAge: _maxAge, ...clearOptions } = cookieOptions(req);
      res.clearCookie(STATE_COOKIE, clearOptions);

      try {
        // Inside the try: a crafted cookie must be refused, never raise out of the route.
        const pending = openState({ secret: SESSION_SECRET, token: req.cookies[STATE_COOKIE] });

        if (!pending || pending.state !== req.query.state) {
          return deny('state mismatch');
        }
        if (!req.query.code) {
          return deny('no authorization code');
        }

        const tokens = await exchangeCode({
          code: req.query.code,
          verifier: pending.verifier,
          redirectUri: AUTH0_CALLBACK_URL,
        });
        const profile = await fetchProfile(tokens.access_token);
        const email = profile.email;

        if (!email) {
          return deny('no email in profile');
        }

        // An absent claim means the Auth0 action stopped emitting it, not that the user left the
        // group: demoting on that would strip Admin from everyone at once, during an incident.
        const groups = profile[AUTH0_GROUP_PROPERTY_NAME];
        if (!Array.isArray(groups)) {
          logger.error(
            `Auth0 profile has no group list at ${AUTH0_GROUP_PROPERTY_NAME}; refusing login for ${email}`,
          );
          return deny('group claim missing or not a list');
        }

        const rootRole = rootRoleFor({
          groups,
          group,
          adminRoleId: ADMIN_ROOT_ROLE_ID,
          viewerRoleId: VIEWER_ROOT_ROLE_ID,
        });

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
