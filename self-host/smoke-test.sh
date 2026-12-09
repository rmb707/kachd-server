#!/usr/bin/env bash
# End-to-end smoke test for a running Kachd instance (Docker Compose or bare metal).
#
#   ./smoke-test.sh                       # defaults to http://127.0.0.1:8080
#   ./smoke-test.sh https://chat.example.com
#
# Registers a throw-away account, creates a community, posts a message and reads
# it back. Requires curl and jq. Exits non-zero on the first failure.
set -euo pipefail

BASE="${1:-http://127.0.0.1:8080}"
BASE="${BASE%/}"
SUFFIX="$(date +%s)$RANDOM"
USER="smoke${SUFFIX}"

fail() { echo "FAIL: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null || fail "$1 is required"; }
need curl
need jq

api() { # method path [json] → body; fails on non-2xx or ok!=true
  local method="$1" path="$2" body="${3:-}" out
  if [[ -n "$body" ]]; then
    out="$(curl -fsS -X "$method" "$BASE$path" -H 'content-type: application/json' ${TOKEN:+-H "authorization: Bearer $TOKEN"} -d "$body")" \
      || fail "$method $path"
  else
    out="$(curl -fsS -X "$method" "$BASE$path" ${TOKEN:+-H "authorization: Bearer $TOKEN"})" || fail "$method $path"
  fi
  [[ "$(jq -r .ok <<<"$out")" == "true" ]] || fail "$method $path → $out"
  jq -c .data <<<"$out"
}

echo "→ discovery";   api GET /.well-known/kachd-instance | jq -r '"  instance: \(.instanceName) v\(.serverVersion), registration=\(.registrationMode)"'
echo "→ health";      api GET /api/health/db | jq -r '"  db upToDate=\(.upToDate) schema=\(.schemaVersion)"'
echo "→ register $USER"
TOKEN="$(api POST /api/v1/auth/register "{\"email\":\"$USER@smoke.test\",\"username\":\"$USER\",\"password\":\"smoke-test-password\"}" | jq -r .token)"
[[ -n "$TOKEN" && "$TOKEN" != null ]] || fail "no token"
echo "→ bootstrap";   api GET /api/v1/bootstrap | jq -r '"  user: \(.user.username) owner=\(.user.isInstanceOwner)"'
echo "→ community"
COMMUNITY="$(api POST /api/v1/communities "{\"name\":\"Smoke $SUFFIX\",\"visibility\":\"private\"}")"
CID="$(jq -r .id <<<"$COMMUNITY")"
CHANNEL="$(api GET "/api/v1/communities/$CID/channels" | jq -r '.[] | select(.name=="general") | .id')"
[[ -n "$CHANNEL" ]] || fail "no #general channel"
echo "→ message"
MID="$(api POST "/api/v1/channels/$CHANNEL/messages" '{"content":"hello from smoke-test"}' | jq -r .id)"
api GET "/api/v1/channels/$CHANNEL/messages?limit=5" | jq -e --arg m "$MID" '.items | any(.id == $m)' >/dev/null || fail "message not listed"
echo "→ cleanup";     api DELETE "/api/v1/communities/$CID" >/dev/null
api POST /api/v1/auth/logout '{}' >/dev/null
echo "OK: $BASE passed the smoke test"
