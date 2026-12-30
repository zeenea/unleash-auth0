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
- `/api/auth/callback` exchanges the code, reads the Auth0 group claim, and maps it to a root role:
  members of `feature-toggle-<ENVIRONMENT>` get **Admin**, every other authenticated user gets
  **Viewer** — read-only, which support needs to check a flag's state in production without write
  access. The role is reconciled at each login, since Unleash only sets it when it creates the user.
  A missing email, or a failed exchange, still lands on the login-error page with no user created.
- The group claim must be present and a list, empty (`[]`) for someone in no group. A profile
  without it is refused rather than demoted: a renamed Auth0 action then fails loudly instead of
  stripping Admin from every account at once.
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
| `AUTH0_VIEWER_ROOT_ROLE_ID` | no | default `3` (Viewer in OSS); the role of a user outside the group |
| `SECRET` | no | signs the login state cookie; falls back to `AUTH0_CLIENT_SECRET`, which every deployment already mounts, and startup fails if neither is set |

All the usual Unleash variables apply. Note `DATABASE_SSL` defaults to `true` in v8, which is
what Aurora requires (`rds.force_ssl = 1`).

## Bumping the base image

1. Change the pinned digest in `Dockerfile`.
2. Update the version and digest in `SOURCE.md`.
3. Run `./scripts/smoke.sh` — `server.mjs` imports `dist/lib/server-impl.js`, an internal path
   that upstream may move, and the smoke test fails if the login no longer works.

## Tests

```sh
node --test          # unit: PKCE, the signed state cookie, the group-to-role mapping
./scripts/smoke.sh   # end-to-end: database, fake IdP and the pinned image, about a minute
```

The smoke test holds the access scenarios this image exists for: an unauthenticated request is
refused; a member of `feature-toggle-<ENVIRONMENT>` is Admin and may create a flag; the same
account once it leaves the group is Viewer, reading flags but not creating one, and gets Admin back
when it returns; a new account with no group is created as Viewer; and a profile without the claim
is refused. Both run in CI on every change.

## Licence

AGPL-3.0-or-later. See `LICENSE`.
