#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Start Lykoi with its demo data, from a fresh checkout, and say where to open it.
# Needs Docker with Compose and openssl. Run from anywhere: ./deploy/demo.sh
#
# The first run writes deploy/.env with random secrets; later runs keep it. The demo
# loads only into an empty install: to start again, run the "down -v" it prints.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
cd "$here/.."
env_file=deploy/.env
compose() {
  docker compose -f deploy/docker-compose.yml --env-file "$env_file" --profile demo "$@"
}

fail() {
  printf 'demo.sh: %s\n' "$1" >&2
  exit 1
}

command -v docker >/dev/null 2>&1 || fail "Docker is not installed: https://docs.docker.com/get-docker/"
docker compose version >/dev/null 2>&1 || fail "Docker Compose v2 is missing (docker compose)."
docker info >/dev/null 2>&1 || fail "Docker is not running. Start it and run this again."

started=$(date +%s)

if [ ! -f "$env_file" ]; then
  command -v openssl >/dev/null 2>&1 || fail "openssl is needed to make the secrets."
  password=$(openssl rand -hex 24)
  # A Fernet key: 32 random bytes, URL-safe base64.
  key=$(openssl rand -base64 32 | tr '+/' '-_')
  umask 077
  awk -v password="$password" -v key="$key" '
    /^POSTGRES_PASSWORD=/ { print "POSTGRES_PASSWORD=" password; next }
    /^LYKOI_SECRET_KEY=/ { print "LYKOI_SECRET_KEY=" key; next }
    { print }
  ' deploy/.env.example >"$env_file"
  echo "Wrote $env_file with new secrets. Keep it: LYKOI_SECRET_KEY reads stored credentials."
elif ! grep -q '^LYKOI_SECRET_KEY=.' "$env_file"; then
  fail "$env_file has no LYKOI_SECRET_KEY. Set one, or move the file away to make a new one."
fi

port=$(sed -n 's/^LYKOI_API_PORT=\([0-9][0-9]*\).*/\1/p' "$env_file" | tail -n 1)
port=${port:-8000}

# A release in deploy/.env (LYKOI_IMAGE_REGISTRY) runs its published images; without one,
# the images are built from this checkout.
registry=$(sed -n 's/^LYKOI_IMAGE_REGISTRY=\(.*\)$/\1/p' "$env_file" | tail -n 1)
if [ -n "$registry" ]; then
  version=$(sed -n 's/^LYKOI_VERSION=\(.*\)$/\1/p' "$env_file" | tail -n 1)
  echo "Downloading Lykoi ${version:-dev} from ${registry} and starting it with the demo."
  compose pull --quiet
  compose up -d --no-build --wait --quiet-pull
else
  echo "Building and starting Lykoi with the demo. The first time takes a few minutes."
  compose up -d --build --wait --quiet-pull
fi

demo=$(compose ps -aq demo)
[ -n "$demo" ] || fail "The demo service did not start. See: docker compose logs demo"
code=$(docker wait "$demo")
token=$(docker logs "$demo" 2>/dev/null | sed -n 's/^\(lykoi_[A-Za-z0-9_-]\{20,\}\)$/\1/p' | tail -n 1)
elapsed=$(($(date +%s) - started))

echo
if [ "$code" = 0 ] && [ -n "$token" ]; then
  echo "Lykoi is running with the demo, ready in ${elapsed} s."
  echo
  echo "  Open    http://127.0.0.1:$port"
  echo "  Token   $token"
  echo
  echo "Paste the token to sign in. It is shown once: keep it while you try Lykoi."
elif docker logs "$demo" 2>&1 | grep -q 'already has sources'; then
  echo "Lykoi is running at http://127.0.0.1:$port, with the demo loaded before."
  echo "Its token was shown then. To make a new one:"
  echo
  echo "  docker compose -f deploy/docker-compose.yml --env-file $env_file exec api \\"
  echo "    python -m lykoi.api.admin create-token demo"
else
  docker logs "$demo" >&2 || true
  fail "The demo did not load (exit $code)."
fi
echo
echo "Stop:        docker compose -f deploy/docker-compose.yml --env-file $env_file --profile demo down"
echo "Start again: the same with down -v, which deletes the demo data, then ./deploy/demo.sh"
