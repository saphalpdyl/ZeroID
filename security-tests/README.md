# Security tests (Samip)

Attack scripts for the live security demos. **Only run them against your own
local ZeroID** (course rule). They need only Python 3, no installs.

| Script | Demo | OWASP | Defense it proves |
|---|---|---|---|
| `brute_force.py` | Brute-force protection | A07 | Lockout after 5 failures (`service/store/users.go` → `RecordFailedLogin`) |
| `sql_injection.py` | SQL injection | A05 | Validation + parameterized queries (`service/store/*.go`) |
| `xss_csrf_demo.py` | XSS, CSRF, malformed input (Saphal) | A05/A01 | Script payload escaped + CSP forbids scripts; missing/foreign/mismatched CSRF → 403; extra/repeated/oversized fields → 400; attacker redirect URI refused |
| `events.py` | Audit-log viewer | A09 | Prints recent `auth_events` through the admin mTLS API |
| `e2e_flow.py` | Whole redirect sign-in journey + abuse cases, 59 checks (Saphal) | A01/A04/A06/A07/A08/A09 | Portal → ZeroID `/authorize` → register/verify → enroll TOTP + recovery codes → back to portal with code → mTLS exchange; cookie isolation between the apps, single-use tokens and codes, TOTP replay, auth-code replay revokes the session, CSRF/Origin/strict fields, unregistered redirect URIs refused, "sign out everywhere" kills the portal session, reset needs 2FA, audit log via admin mTLS API |

## Before running

1. Start everything: `./scripts/dev-setup.sh` (also seeds the test
   accounts), `./scripts/run-service.sh`, `cd web && npm run dev`.
2. The scripts attack ZeroID's own sign-in pages (`ZEROID_URL`, default
   http://127.0.0.1:4400), which are HTML forms. `common.py`'s `Client`
   behaves like a browser: it keeps cookies, sends the signed CSRF field and
   a same-origin `Origin`, and does not follow redirects, so tests can watch
   the redirect chain between ZeroID and the portal.

Rate limits are real: running the scripts many times in a row from the same
machine will start returning HTTP 429 (per-IP window: 30 logins / 10 min).
To reset the counters in dev: `docker compose exec redis redis-cli -a "$REDIS_PASSWORD" FLUSHDB`.

```bash
python security-tests/brute_force.py --email bob@zeroid.test
python security-tests/sql_injection.py
python security-tests/e2e_flow.py        # waits ~30 s once for a fresh TOTP step
# unlock bob after the brute-force demo (admin mTLS API):
curl --cacert ca/root.crt --cert certs/admin.crt --key certs/admin.key \
  -H 'Content-Type: application/json' -d '{"email":"bob@zeroid.test"}' https://localhost:8443/admin/users/unlock
```

Both print `PASS`/`FAIL` per check and exit non-zero on failure, so the output
can go straight into the report as test evidence.

`brute_force.py` locks the test account. Use `--email bob@zeroid.test` to keep
`alice` free for the main demo, or wait out the lockout.

## Database-level evidence (no running app needed)

```bash
cd service
TEST_DATABASE_URL=postgres://zeroid_app:<password>@localhost:5432/zeroid go test ./store -v
```

Covers SQL injection, lockout after 5, TOTP replay, single-use and expiring
tokens (including 10 parallel attempts), idle/revoked sessions and the
append-only audit log.

## Presentation demos

`./scripts/demo.sh {reset|bruteforce|access|db|xss|all}` wraps these scripts with explanations (threat, impact, defense, code location). Outputs from the final run are saved in `reports/demo-logs/`.

## Scans (results in `reports/`)

Run against the integrated system: ZeroID's pages and the portal's production build.

**Semgrep:** 0 findings over 88 files (`reports/semgrep.json`). Metrics are off and rulesets are explicit:

```bash
docker run --rm -v "$PWD:/src:ro" -w /src semgrep/semgrep semgrep scan --metrics=off \
  --config p/default --config p/golang --config p/typescript --config p/nextjs \
  --config p/secrets --config p/python --exclude node_modules --exclude .next .
```

Some findings are suppressed in code with `nosemgrep` and a written reason on the same line:
- **Django CSRF rule on ZeroID's Go templates:** not Django. Each form gets the CSRF field from a shared partial, and `TestTemplatesRenderAndEscape` fails if any form lacks it.
- **`template.URL` for the enrollment QR code:** the data URI comes from our own PNG encoder.
- **Buffered write of rendered `html/template` output:** already escaped.
- **Operator-run test scripts calling `urllib`:** the URL is one the operator configures.

**OWASP ZAP:** quick scan (spider + active scan) of each origin. Both results: **0 High, 0 Medium, 0 Low**, informational only.

| Target | Report |
|---|---|
| ZeroID pages, http://127.0.0.1:4400 | `reports/zap-zeroid-pages.json` |
| Acme portal, http://localhost:3000 (production build) | `reports/zap-portal.json` |

```bash
cd web && npm run build && npm start      # scan the production build, not dev
zap.sh -cmd -quickurl http://127.0.0.1:4400/ -quickout zap-zeroid.json
zap.sh -cmd -quickurl http://localhost:3000/ -quickout zap-portal.json
```

`npm audit --omit=dev`: 0 vulnerabilities (postcss pinned to 8.5.33 via `overrides`).
