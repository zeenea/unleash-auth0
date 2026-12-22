# unleash-auth0

Unleash v8 with Auth0 single sign-on, for Zeenea's internal feature-flag instances.

Upstream moved single sign-on behind the Enterprise licence, and the server source is AGPLv3
from v8. This repository adds our Auth0 login on top of the **unmodified official image**
through Unleash's `custom` authentication handler, and is published publicly because AGPLv3
requires us to offer the source of the modifications we run.

See [SOURCE.md](SOURCE.md) for the exact upstream version we build on.

## How it works

- `AUTH_TYPE=custom` is set in code; `server.mjs` mounts the login routes and an admin-guard.
- `/api/admin/login` starts an Auth0 authorization-code flow with PKCE.
- `/api/auth/callback` exchanges the code, reads the Auth0 group claim, and requires membership
  of `feature-toggle-<ENVIRONMENT>`. Members are created in Unleash with the Admin root role;
  anyone else gets redirected to the login-error page and no user is created.
- The SDK endpoints (`/api/client`, `/api/frontend`) are untouched and stay token-authenticated.

The login route and callback path are the same as the previous image, so existing Auth0
application callback URLs keep working.

## Configuration

| Variable | Required | Notes |
|---|---|---|
| `AUTH0_DOMAIN` | yes | e.g. `zeenea-infra.eu.auth0.com` |
| `AUTH0_ISSUER` | no | full issuer URL; defaults to `https://$AUTH0_DOMAIN`, set it for a custom domain |
| `AUTH0_CLIENT_ID` | yes | |
| `AUTH0_CLIENT_SECRET` | yes | |
| `AUTH0_CALLBACK_URL` | yes | `https://<host>/api/auth/callback` |
| `ENVIRONMENT` | yes | selects the group: `feature-toggle-<ENVIRONMENT>` (dev, integration, preprod, prod) |
| `SECRET` | yes | signs the short-lived PKCE state cookie |
| `AUTH0_GROUP_PROPERTY_NAME` | no | default `https://www.zeenea.com/group` |
| `AUTH0_ALLOWED_GROUP_PREFIX` | no | default `feature-toggle-` |
| `AUTH0_ADMIN_ROOT_ROLE_ID` | no | default `1` (Admin in OSS) |

All the usual Unleash variables apply. Note `DATABASE_SSL` defaults to `true` in v8, which is
what Aurora requires (`rds.force_ssl = 1`).

## Bumping the base image

1. Change the pinned digest in `Dockerfile`.
2. Update the version and digest in `SOURCE.md`.
3. Rebuild and re-test the login flow — `server.mjs` imports `dist/lib/server-impl.js`, an
   internal path that upstream may move.

## Licence

AGPL-3.0-or-later. See `LICENSE`.
