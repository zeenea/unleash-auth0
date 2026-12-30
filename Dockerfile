FROM unleashorg/unleash-server:8.4.0@sha256:f618b247ef7d85ba7fc3ea93ae0dd34ef44bf6cb574c7e3e7e58c6c975781b5e

LABEL org.opencontainers.image.source="https://github.com/zeenea/unleash-auth0"
LABEL org.opencontainers.image.licenses="AGPL-3.0-or-later"

COPY --chown=node:node auth.mjs /unleash/auth.mjs
COPY --chown=node:node server.mjs /unleash/server-zeenea.mjs

CMD ["node", "server-zeenea.mjs"]
