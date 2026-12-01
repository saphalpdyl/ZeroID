#!/usr/bin/env bash
# One-shot local setup for ZeroID (idempotent: safe to run again).
#
#   ./scripts/dev-setup.sh
#
# 1. Creates .env with random secrets (if missing)
# 2. Starts Postgres, Redis and MailHog (docker compose)
# 3. Applies migration 003 to an existing database volume if needed
# 4. Builds the Go tools
# 5. Creates the private CA, the ZeroID server cert and the portal/admin
#    client certs (zero-trust: every service-to-service call is mTLS)
# 6. Generates the TOTP keyring and CSRF key (files, never in the DB)
# 7. Registers the portal and admin certificates as parties with an IP
#    allowlist
# 8. Writes service/.env and web/.env.local
# 9. Seeds fictional demo accounts
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$(pwd)
umask 077

rand() { openssl rand -base64 33 | tr -d '/+=\n' | cut -c1-32; }
say() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }

if [[ ! -f .env ]]; then
  say "Creating .env with random secrets"
  OWNER=$(rand); APP=$(rand); SEED=$(rand); REDIS=$(rand); CAPASS=$(rand)
  SMTP_PORT=1025
  if ss -ltn 2>/dev/null | grep -q '127.0.0.1:1025 '; then SMTP_PORT=1026; fi
  cat > .env <<ENV
POSTGRES_PASSWORD=$OWNER
ZEROID_APP_DB_PASSWORD=$APP
SEED_PASSWORD=$SEED
DATABASE_URL=postgres://zeroid_app:$APP@localhost:5432/zeroid?sslmode=disable
ADMIN_DATABASE_URL=postgres://zeroid_owner:$OWNER@localhost:5432/zeroid?sslmode=disable
REDIS_PASSWORD=$REDIS
ZEROID_CA_PASSPHRASE=$CAPASS
MAILHOG_SMTP_PORT=$SMTP_PORT
MAILHOG_UI_PORT=8025
ENV
fi
set -a; source .env; set +a
MAILHOG_SMTP_PORT=${MAILHOG_SMTP_PORT:-1025}

say "Starting Postgres, Redis, MailHog"
docker compose up -d --wait

say "Ensuring migrations 003/004 are applied (fresh volumes get them automatically)"
psql_q() { docker compose exec -T postgres psql -U zeroid_owner -d zeroid -tAc "$1"; }
apply() { docker compose exec -T postgres psql -v ON_ERROR_STOP=1 -U zeroid_owner -d zeroid -f "/zeroid-db/migrations/$1"; }
psql_q "SELECT 1 FROM pg_tables WHERE tablename='service_parties'" | grep -q 1 || apply 003_core_service.sql
psql_q "SELECT 1 FROM pg_tables WHERE tablename='authorization_codes'" | grep -q 1 || apply 004_oauth.sql

say "Building Go tools"
(cd service && go build -o bin/ ./cmd/...)
BIN="$ROOT/service/bin"

say "Private CA and certificates"
if [[ ! -f ca/root.key.enc ]]; then "$BIN/zeroid-ca" init -dir ca; fi
[[ -f certs/zeroid.crt ]] || "$BIN/zeroid-ca" issue -dir ca -kind server -name zeroid -dns localhost -ip 127.0.0.1,::1 -out certs/zeroid
[[ -f certs/portal.crt ]] || "$BIN/zeroid-ca" issue -dir ca -kind client -name portal -out certs/portal
[[ -f certs/admin.crt  ]] || "$BIN/zeroid-ca" issue -dir ca -kind client -name admin -out certs/admin
chmod 644 ca/root.crt certs/*.crt

say "Runtime key material"
[[ -f secrets/totp.keys ]] || "$BIN/zeroid-admin" gen-keys -dir secrets

say "Registering parties (cert fingerprint -> role, IP allowlist)"
LIST=$("$BIN/zeroid-admin" party list)
grep -q '^portal ' <<<"$LIST" || "$BIN/zeroid-admin" party add -name portal -role portal -cert certs/portal.crt -cidr 127.0.0.1/32,::1/128
grep -q '^admin '  <<<"$LIST" || "$BIN/zeroid-admin" party add -name admin  -role admin  -cert certs/admin.crt  -cidr 127.0.0.1/32
# The portal is an OAuth client: ZeroID only sends authorization codes to
# this exact, registered redirect URI.
"$BIN/zeroid-admin" party redirects -name portal -uri http://localhost:3000/auth/callback

if [[ ! -f service/.env ]]; then
  say "Writing service/.env"
  sed -e "s#^DATABASE_URL=.*#DATABASE_URL=$DATABASE_URL#" \
      -e "s#^REDIS_PASSWORD=.*#REDIS_PASSWORD=$REDIS_PASSWORD#" \
      -e "s#^SMTP_PORT=.*#SMTP_PORT=$MAILHOG_SMTP_PORT#" \
      service/.env.example > service/.env
fi
if [[ ! -f web/.env.local ]]; then
  say "Writing web/.env.local"
  { cat web/.env.example; echo "PORTAL_COOKIE_SECRET=$(openssl rand -base64 32)"; } > web/.env.local
fi

say "Seeding demo accounts"
(cd service && DATABASE_URL=$DATABASE_URL SEED_PASSWORD=$SEED_PASSWORD go run ./cmd/seed)

cat <<DONE

ZeroID is set up.
  1. ZeroID:            ./scripts/run-service.sh   -> sign-in pages http://127.0.0.1:4400, mTLS API :8443
  2. Example portal:    cd web && npm ci && npm run dev   -> http://localhost:3000 ("Sign in with ZeroID")
  3. MailHog inbox:     http://localhost:${MAILHOG_UI_PORT:-8025}
  Demo accounts: alice@zeroid.test / bob@zeroid.test  password: $SEED_PASSWORD
  Admin API:  curl --cacert ca/root.crt --cert certs/admin.crt --key certs/admin.key https://localhost:8443/admin/events
DONE
