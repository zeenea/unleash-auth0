# SOURCE

This repository is the complete Corresponding Source of the modifications we apply to
Unleash. It is published so that anyone interacting with our Unleash instance over the
network can obtain the modified source, as AGPLv3 requires.

## What we build on

- Upstream project: <https://github.com/Unleash/unleash>
- Upstream release: **v8.4.0** (2026-12-10), licensed AGPLv3
- npm package: `unleash-server@8.4.0`
- Base image: `unleashorg/unleash-server:8.4.0`, pinned by digest
  `sha256:f618b247ef7d85ba7fc3ea93ae0dd34ef44bf6cb574c7e3e7e58c6c975781b5e`

We do not patch any upstream file. The upstream source corresponding to that digest is the
v8.4.0 tag above; the only additions are the files in this repository.

## What we modify

- `server.mjs` — an Auth0 (OpenID Connect) login flow wired through Unleash's `custom`
  authentication handler. It replaces the username/password login for the admin UI and
  grants the Admin root role to members of the Auth0 group `feature-toggle-<environment>`.
  It imports `dist/lib/server-impl.js` from the base image, which is an internal path and
  not a public API, so the base image is pinned and re-tested on every bump.
- `Dockerfile` — copies that file onto the pinned base image.

## Rebuilding

```sh
docker build -t unleash-auth0 .
```

## Licences

- This repository: AGPL-3.0-or-later (see `LICENSE`).
- The base image: Apache-2.0, as published by the Unleash project for official images.
