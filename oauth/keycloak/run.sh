#!/usr/bin/env bash
# Starts a Keycloak server in Docker with the realm of realm.json, fetches
# real tokens from it and gives them to cb2-oauth. The password in
# realm.json is for this throwaway server only.
#
# usage: run.sh <command>...
#
# The command gets TOKENS, a JSON file with the access and ID tokens of each
# client, ISSUER, the address of the realm, and KEYCLOAK_CONTAINER, whose
# network another container can join to reach it under the same address.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE=quay.io/keycloak/keycloak:26.8.3@sha256:d4b6ba7b426d96b94d4b47d631d6eaa435c86a4857785491522aec92c51bc222
PORT="${KEYCLOAK_PORT:-18080}"
NAME="cb2-oauth-keycloak-$$"
export KEYCLOAK_CONTAINER="$NAME"
export ISSUER="http://localhost:$PORT/realms/main"
TOKENS="$(mktemp)"
export TOKENS
trap 'docker rm -f "$NAME" > /dev/null 2>&1 || true; rm -f "$TOKENS"' EXIT

docker run -d --name "$NAME" -p "127.0.0.1:$PORT:$PORT" -v "$HERE/realm.json:/opt/keycloak/data/import/realm.json:ro" \
    "$IMAGE" start-dev --http-port="$PORT" --import-realm > /dev/null
for _ in $(seq 90); do
    ! curl -fs "$ISSUER" > /dev/null 2>&1 || break
    sleep 2
done
curl -fs "$ISSUER" > /dev/null || {
    docker logs "$NAME" | tail -30 >&2
    exit 1
}

login() {
    curl -fsS "$ISSUER/protocol/openid-connect/token" -d grant_type=password -d "client_id=$1" \
        -d username=ana -d password=only-for-this-test -d scope=openid
}
printf '{"web":%s,"rfc9068":%s,"no_audience":%s}' "$(login web)" "$(login web-rfc9068)" "$(login web-without-audience)" > "$TOKENS"
"$@"
