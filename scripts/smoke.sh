#!/usr/bin/env bash
#
# End-to-end check of the Auth0 login on the pinned Unleash image: a database, a fake IdP and the
# wrapper, then the access scenarios this repository must hold. Needs Docker; ~1 minute.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
NET="unleash-auth0-smoke"
PG="unleash-auth0-smoke-pg"
IDP="unleash-auth0-smoke-idp"
APP="unleash-auth0-smoke-app"
IMAGE="unleash-auth0:smoke"
PORT="${APP_PORT:-14243}"
IDP_PORT="${IDP_PORT:-18080}"
BASE="http://127.0.0.1:${PORT}"
JAR=$(mktemp)
HDR=$(mktemp)

cleanup() {
  docker rm -f "$APP" "$IDP" "$PG" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -f "$JAR" "$HDR"
}
trap cleanup EXIT
cleanup

expect() { # expected, actual, what
  if [ "$1" != "$2" ]; then
    echo "FAIL: $3: expected '$1', got '$2'" >&2
    exit 1
  fi
  echo "ok: $3"
}

start_idp() { # email, group (may be empty), claim missing (true/false)
  docker rm -f "$IDP" >/dev/null 2>&1 || true
  docker run -d --name "$IDP" --network "$NET" -e EMAIL="$1" -e GROUP="$2" \
    -e CLAIM_MISSING="${3:-false}" -p "$IDP_PORT:8080" \
    -v "$ROOT/scripts/fake-idp.mjs:/app/fake-idp.mjs:ro" \
    --entrypoint node node:22-alpine /app/fake-idp.mjs >/dev/null
  for _ in $(seq 1 40); do
    if [ -n "$(curl -s -o /dev/null -w '%{http_code}' --max-time 1 "http://127.0.0.1:$IDP_PORT/")" ]; then
      return 0
    fi
    sleep 0.5
  done
  echo "FAIL: the fake IdP did not answer" >&2
  exit 1
}

login() { # jar; leaves the callback's headers in $HDR, prints where it redirected
  local loc state
  rm -f "$1"
  loc=$(curl -s -c "$1" -D - -o /dev/null "$BASE/api/admin/login" \
    | awk 'tolower($1) == "location:" {print $2}' | tr -d '\r')
  state=$(printf '%s' "$loc" | sed -E 's/.*[?&]state=([^&]*).*/\1/')
  curl -s -b "$1" -c "$1" -o /dev/null -D "$HDR" "$BASE/api/auth/callback?code=fakecode&state=$state"
  awk 'tolower($1) == "location:" {print $2}' "$HDR" | tr -d '\r'
}

permissions() { # jar
  curl -s -b "$1" "$BASE/api/admin/user" \
    | python3 -c 'import json,sys; print(",".join(p["permission"] for p in json.load(sys.stdin)["permissions"]))'
}

account() { # jar -> "<id> <email>"
  curl -s -b "$1" "$BASE/api/admin/user" \
    | python3 -c 'import json,sys; u=json.load(sys.stdin)["user"]; print(u["id"], u["email"])'
}

status() { # jar, method, path, [body]
  curl -s -b "$1" -o /dev/null -w '%{http_code}' -X "$2" \
    -H 'Content-Type: application/json' ${4:+-d "$4"} "$BASE$3"
}

docker network create "$NET" >/dev/null
docker build -q -t "$IMAGE" "$ROOT" >/dev/null

docker run -d --name "$PG" --network "$NET" -e POSTGRES_PASSWORD=smoke -e POSTGRES_DB=unleash \
  postgres:16 >/dev/null
for _ in $(seq 1 60); do docker exec "$PG" pg_isready -U postgres -q 2>/dev/null && break; sleep 1; done

start_idp alice@example.com feature-toggle-dev

docker run -d --name "$APP" --network "$NET" \
  -e DATABASE_URL="postgres://postgres:smoke@$PG:5432/unleash" -e DATABASE_SSL=false \
  -e AUTH0_DOMAIN="$IDP:8080" -e AUTH0_ISSUER="http://$IDP:8080" \
  -e AUTH0_CLIENT_ID=smoke -e AUTH0_CLIENT_SECRET=smoke \
  -e AUTH0_CALLBACK_URL="$BASE/api/auth/callback" \
  -e SECRET=smoke-secret -e ENVIRONMENT=dev -e LOG_LEVEL=warn \
  -p "$PORT:4242" "$IMAGE" >/dev/null

for _ in $(seq 1 90); do
  curl -sf -o /dev/null --max-time 2 "$BASE/health" 2>/dev/null && break
  sleep 1
done
curl -sf -o /dev/null "$BASE/health"

echo "--- unauthenticated admin API ---"
expect 401 "$(status "$JAR" GET /api/admin/user)" "no session is refused"

echo "--- a member of the group ---"
expect "/" "$(login "$JAR")" "the member is logged in"
expect ADMIN "$(permissions "$JAR")" "the group member is Admin"
expect 201 "$(status "$JAR" POST /api/admin/projects/default/features '{"name":"smoke-admin"}')" "the Admin may create a flag"

echo "--- the same account once it leaves the group ---"
start_idp alice@example.com ''
expect "/" "$(login "$JAR")" "the non-member is still logged in, not refused"
expect "" "$(permissions "$JAR")" "the non-member is Viewer (no ADMIN permission)"
expect "2 alice@example.com" "$(account "$JAR")" "the account is the existing user, not a new one"
expect 200 "$(status "$JAR" GET /api/admin/projects/default/features)" "the Viewer may read the flags"
expect 403 "$(status "$JAR" POST /api/admin/projects/default/features '{"name":"smoke-viewer"}')" "the Viewer may not create a flag"
expect 0 "$(grep -ci 'max-age' "$HDR" || true)" "the state cookie is cleared without a Max-Age"

echo "--- the same account back in the group ---"
start_idp alice@example.com feature-toggle-dev
expect "/" "$(login "$JAR")" "the returning member is logged in"
expect ADMIN "$(permissions "$JAR")" "promotion back to Admin reaches the existing account"

echo "--- a new account with no group ---"
start_idp bob@example.com ''
expect "/" "$(login "$JAR")" "the new non-member is logged in"
expect "" "$(permissions "$JAR")" "a new non-member is created as Viewer"
expect "bob@example.com" "$(account "$JAR" | cut -d' ' -f2)" "the new account carries the right email"

echo "--- a profile with no group claim ---"
start_idp carol@example.com '' true
expect "/api/admin/error-login" "$(login "$JAR")" "a missing claim is refused, not treated as an empty group"
expect 401 "$(status "$JAR" GET /api/admin/user)" "no session was started for it"

echo "all scenarios passed"
