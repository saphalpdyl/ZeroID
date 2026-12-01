#!/usr/bin/env bash
# ZeroID security demonstrations (CSC 327 final presentation).
#
#   ./scripts/demo.sh reset        run BEFORE presenting: clears rate limits,
#                                  unlocks demo accounts, restores the portal party
#   ./scripts/demo.sh bruteforce   1. Brute-force protection   (A07)  attack mode
#   ./scripts/demo.sh access       2. Broken access control /
#                                     zero-trust mTLS          (A01)  attack mode
#   ./scripts/demo.sh db           3. Database security &
#                                     encryption               (A04)  defense mode
#   ./scripts/demo.sh xss          extra: XSS + CSRF + input validation (A05/A01)
#   ./scripts/demo.sh all          everything above, in order
#
# Needs the stack running (dev-setup.sh, run-service.sh, portal). Only ever
# targets this machine's own ZeroID.
set -euo pipefail
cd "$(dirname "$0")/.."
set -a; source .env; set +a

API=https://localhost:8443
ZID=${ZEROID_URL:-http://127.0.0.1:4400}
ADMIN=(--cacert ca/root.crt --cert certs/admin.crt --key certs/admin.key)
PORTAL=(--cacert ca/root.crt --cert certs/portal.crt --key certs/portal.key)
BIN=service/bin/zeroid-admin
[[ -x $BIN ]] || (cd service && go build -o bin/ ./cmd/...)

title() { printf '\n\033[1;45m %s \033[0m\n' "$*"; }
step()  { printf '\n\033[1;36m▶ %s\033[0m\n' "$*"; }
cmd()   { printf '\033[2m$ %s\033[0m\n' "$*"; }
note()  { printf '\033[33m  %s\033[0m\n' "$*"; }
pause() { # DEMO_PAUSE_SECS=N: timed pauses (recording); DEMO_NO_PAUSE=1: none
  if [[ -n "${DEMO_PAUSE_SECS:-}" ]]; then sleep "$DEMO_PAUSE_SECS"
  elif [[ "${DEMO_NO_PAUSE:-}" != 1 ]]; then read -rp $'\033[2m  [enter]\033[0m ' _; fi; }
events() { python3 security-tests/events.py "${1:-}" "${2:-40}"; }  # audit log via admin mTLS API
psql_owner() { docker compose exec -T postgres psql -U zeroid_owner -d zeroid -P pager=off "$@"; }

reset() {
  title "Reset demo state"
  docker compose exec -T redis redis-cli -a "$REDIS_PASSWORD" --no-auth-warning FLUSHDB >/dev/null && echo "  rate-limit counters cleared"
  for u in alice@zeroid.test bob@zeroid.test; do
    curl -s "${ADMIN[@]}" -H 'Content-Type: application/json' -d "{\"email\":\"$u\"}" "$API/admin/users/unlock" >/dev/null && echo "  unlocked $u"
  done
  $BIN party restore -name portal >/dev/null 2>&1 && echo "  portal party restored" || echo "  portal party already active"
}

bruteforce() {
  title "1 · Brute-force protection — OWASP A07 Identification & Authentication Failures"
  note "Without it: an attacker guesses passwords forever (credential stuffing)."
  note "Defense: Argon2id (slow per guess) + lockout after 5 failures + Redis rate limits per IP and per account,"
  note "and even the right password still needs a replay-protected TOTP code."
  note "Code: service/server/flows.go (handleLogin, recordFailure), service/store/users.go (RecordFailedLogin),"
  note "      service/ratelimit/ratelimit.go, service/secure/password.go"
  pause
  step "Attack: 7 wrong passwords against bob@zeroid.test, then the CORRECT password"
  cmd "python3 security-tests/brute_force.py --email bob@zeroid.test"
  python3 security-tests/brute_force.py --email bob@zeroid.test || true
  pause
  step "Every attempt is in the append-only audit log (admin API, mTLS)"
  events bob@zeroid.test 60 | tail -10
  note "The lockout also revoked all of bob's sessions, including sessions in connected apps."
}

access() {
  title "2 · Broken access control / zero trust — OWASP A01"
  note "Without it: anything 'inside the network' can call the identity API, and a sign-in"
  note "could be redirected to an attacker's site to steal the authorization code."
  note "Defense: internal API is mTLS-only; a cert must be signed by OUR CA, registered to a party,"
  note "from an allowlisted IP, with the right role. Redirect URIs must match exactly."
  note "Code: service/server/middleware.go (partyAuth, wrapInternal), service/server/routes.go,"
  note "      service/server/flows.go (handleAuthorize), db/migrations/003_core_service.sql"
  pause
  step "a) No client certificate → TLS handshake refused"
  cmd "curl --cacert ca/root.crt $API/healthz"
  curl -s --cacert ca/root.crt "$API/healthz" && echo || echo "  ✗ refused (curl exit $?) — no certificate, no connection"
  step "b) Forged certificate named 'portal' but self-signed (not from our CA) → refused"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /tmp/rogue.key -out /tmp/rogue.crt -days 1 -subj /CN=portal 2>/dev/null
  cmd "curl --cert /tmp/rogue.crt --key /tmp/rogue.key $API/healthz"
  curl -s --cacert ca/root.crt --cert /tmp/rogue.crt --key /tmp/rogue.key "$API/healthz" && echo || echo "  ✗ refused (curl exit $?) — certificate not signed by the ZeroID CA"
  pause
  step "c) The portal's real certificate tries an ADMIN endpoint → 403 (wrong role)"
  cmd "curl --cert certs/portal.crt … $API/admin/events"
  curl -s "${PORTAL[@]}" -w "  HTTP %{http_code}\n" "$API/admin/events"
  step "d) The admin certificate is allowed"
  cmd "curl --cert certs/admin.crt … $API/healthz"
  curl -s "${ADMIN[@]}" -w "  HTTP %{http_code}\n" "$API/healthz"
  pause
  step "e) A sign-in request that would send the code to an attacker's site → error page, no redirect"
  U="$ZID/authorize?response_type=code&client_id=portal&redirect_uri=https://evil.example/steal&state=abcdefgh&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256"
  cmd "curl '$ZID/authorize?client_id=portal&redirect_uri=https://evil.example/steal&…'"
  curl -s -o /dev/null -w "  HTTP %{http_code}, redirect to: [%{redirect_url}]\n" "$U"
  pause
  step "f) Instant revocation: revoke the portal's party → it is cut off on its very next request"
  cmd "$BIN party revoke -name portal"; $BIN party revoke -name portal
  curl -s "${PORTAL[@]}" -w "  HTTP %{http_code}\n" "$API/healthz"
  note "(reload http://localhost:3000/portal now: signed out, ZeroID no longer answers the portal)"
  pause
  cmd "$BIN party restore -name portal"; $BIN party restore -name portal
  curl -s "${PORTAL[@]}" -w "  HTTP %{http_code}\n" "$API/healthz"
  step "Rejected service calls are audited"
  events "" 60 | grep service_auth | tail -4 || true
}

db() {
  title "3 · Database security & encryption — OWASP A04 Cryptographic Failures"
  note "Scenario: the database is stolen. What does the attacker get?"
  note "Defense: Argon2id password hashes; TOTP secrets AES-256-GCM encrypted with a key that is NOT in the DB"
  note "(secrets/totp.keys, mode 0600); tokens, codes and session IDs stored only as SHA-256; least-privilege DB role."
  note "Code: service/secure/password.go, service/secure/aead.go, db/migrations/001_init.sql (CHECK constraints),"
  note "      db/migrations/002_app_role.sql"
  pause
  step "Passwords: Argon2id PHC strings (64 MiB memory-hard, per-user salt)"
  psql_owner -c "SELECT email, left(password_hash, 60) || '…' AS password_hash FROM users WHERE email LIKE '%zeroid.test' AND email NOT LIKE 'test%' ORDER BY created_at LIMIT 4;"
  step "TOTP secrets: AES-256-GCM ciphertext + nonce (key lives outside the DB, bound to the user ID)"
  psql_owner -c "SELECT u.email, left(encode(t.secret_ciphertext,'hex'),32) || '…' AS ciphertext, encode(t.secret_nonce,'hex') AS nonce, t.key_version FROM totp_credentials t JOIN users u ON u.id=t.user_id WHERE u.email NOT LIKE 'test%' ORDER BY t.created_at DESC LIMIT 3;"
  step "Sessions, one-time tokens, recovery codes: hashes only"
  psql_owner -c "SELECT 'session' AS kind, left(encode(session_hash,'hex'),24)||'…' AS stored_value FROM sessions ORDER BY created_at DESC LIMIT 2;"
  psql_owner -c "SELECT purpose, left(encode(token_hash,'hex'),24)||'…' AS stored_value FROM one_time_tokens ORDER BY created_at DESC LIMIT 2;"
  psql_owner -c "SELECT left(code_hash, 50)||'…' AS recovery_code_hash FROM recovery_codes LIMIT 2;"
  pause
  step "The database itself refuses a plaintext password (CHECK constraint)"
  cmd "UPDATE users SET password_hash = 'hunter2' …"
  psql_owner -c "UPDATE users SET password_hash = 'hunter2' WHERE email = 'carol@zeroid.test';" 2>&1 | grep -E "ERROR|UPDATE" || true
  step "The app's own DB role cannot erase the audit log (append-only)"
  cmd "SET ROLE zeroid_app; DELETE FROM auth_events;"
  psql_owner -c "SET ROLE zeroid_app; DELETE FROM auth_events;" 2>&1 | grep -E "ERROR|DELETE" || true
  step "The TOTP key is a file outside the database, readable only by its owner"
  ls -l secrets/totp.keys | awk '{print "  " $1, $3, $NF}'
  note "Stolen database = a contact list, not working logins."
}

xss() {
  title "Extra · XSS, CSRF and input validation — OWASP A05 / A01"
  note "Code: service/server/web.go (parseForm, render, CSP), service/server/templates/*.html (html/template)"
  python3 security-tests/xss_csrf_demo.py
}

case "${1:-}" in
  reset) reset ;;
  bruteforce) bruteforce ;;
  access) access ;;
  db) db ;;
  xss) xss ;;
  all) reset; bruteforce; access; db; xss ;;
  *) sed -n '2,15p' "$0"; exit 2 ;;
esac
