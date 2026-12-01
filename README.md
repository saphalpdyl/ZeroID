# ZeroID by ZeroT

**CSC 327 · Secure Software Development** — Saphal Poudyal · Samip Devkota · Aadarsha Tiwari

ZeroID is a hardened identity provider with zero-trust infrastructure. Customer apps don't handle passwords at all. Like the IRS sending you to **ID.me**, a customer app redirects you to **ZeroID's own sign-in pages**. You register, verify your email, enroll an authenticator with recovery codes, and sign in with **password + TOTP**. ZeroID then sends you back with a single-use code. The customer app exchanges that code for a session, **server-to-server over mTLS** with certificates from ZeroID's own private CA.

```
                     1. "Sign in with ZeroID"                  3. back with ?code&state
 Browser ──────────▶ Acme portal (web/, :3000) ◀──────────────────────────────┐
    │                     │  4. exchange code (PKCE)                          │
    │                     │     + check session on every request              │
    │                     └──── HTTPS + mTLS (client cert "portal") ────┐     │
    │ 2. redirect                                                       ▼     │
    └──────────────────▶ ZeroID public pages (:4400)        ZeroID internal API (:8443, mTLS only)
                         /authorize /login /totp /enroll     /oauth/token /oauth/session /admin/*
                         html/template, no JavaScript        party registry + IP allowlist
                                 └──────── one Go binary (service/) ────────┘
                                   PostgreSQL · Redis (rate limits) · SMTP/MailHog
 Private CA (cmd/zeroid-ca): separate offline tool; issues all certs; root key encrypted
```

**Three pieces:**

| Piece | What it is | Where |
|---|---|---|
| **ZeroID** (identity provider) | One Go service with two listeners: **public** sign-in pages for browsers, and an **internal** API that only accepts mTLS from registered parties | `service/` |
| **Acme Records** (example customer app) | Next.js portal, an OAuth client / relying party. It has no password form; it gets identity only through the code exchange | `web/` |
| **Private CA** (pseudo-service) | CLI run only to issue certificates; `zeroid-admin` registers which certificates ZeroID trusts | `service/cmd/zeroid-ca`, `service/cmd/zeroid-admin` |

## Quick start (local dev)

Needs Docker, Go 1.25+, Node 22, OpenSSL.

```bash
./scripts/dev-setup.sh           # .env with random secrets, Postgres/Redis/MailHog, CA + certs,
                                 # keys, party registration + redirect URI, demo accounts
./scripts/run-service.sh         # ZeroID: pages on http://127.0.0.1:4400, mTLS API on :8443
cd web && npm ci && npm run dev  # Acme portal on http://localhost:3000
```

Open **http://localhost:3000** and click **Sign in with ZeroID**.

- MailHog inbox: http://localhost:8025 (verification and reset emails)
- Demo accounts: `alice@zeroid.test`, `bob@zeroid.test` (verified), `carol@zeroid.test` (unverified); password = `SEED_PASSWORD` in `.env`. They enroll an authenticator on first sign-in.
- ZeroID account page: http://127.0.0.1:4400/account
- Admin API: `curl --cacert ca/root.crt --cert certs/admin.crt --key certs/admin.key https://localhost:8443/admin/events`

**Why `127.0.0.1` for ZeroID and `localhost` for the portal?** Browsers don't separate cookies by port. Different host names keep each app's cookies to itself, the way two real domains (`id.zeroid.example`, `acme.example`) would. If ports 1025/8025/4400 are taken, change them in `.env` / `service/.env` (setup picks 1026 for SMTP automatically when 1025 is busy).

## Repository layout

| Path | What | Owner |
|---|---|---|
| `service/server/` | ZeroID: public pages (`flows.go`, `account.go`, `templates/`), internal API (`api.go`), route tables (`routes.go`), middleware | Saphal |
| `service/secure/` | Argon2id, AES-256-GCM keyring, RFC 6238 TOTP, tokens, CSRF, recovery codes | Saphal |
| `service/pki/`, `service/cmd/zeroid-ca/` | Private CA (X.509, ECDSA P-256, encrypted root key) | Saphal |
| `service/cmd/zeroid-admin/` | Key generation; register/revoke parties; redirect URIs | Saphal |
| `service/ratelimit/` | Redis fixed-window limiter (fails closed) | Saphal |
| `db/migrations/` | Schema + least-privilege role (Samip); `003` parties/events, `004` OAuth (Saphal) | Samip / Saphal |
| `service/store/` | pgx data layer, parameterized queries only | Samip (OAuth/parties: Saphal) |
| `service/validation/`, `service/smtp/` | Server-side validation, SMTP sender | Aadarsha |
| `service/server/templates/`, `static/style.css` | ZeroID's forms, ported from Aadarsha's Next.js forms (same fields, rules and styling) to Go `html/template` | Aadarsha → Saphal |
| `web/app/portal/`, `web/lib/session.ts` | Customer portal pages | Samip |
| `web/app/auth/*`, `web/lib/oauth.ts`, `web/lib/zeroid.ts`, `web/server.mjs` | "Sign in with ZeroID" (PKCE, callback, logout), mTLS client | Saphal |
| `web/middleware.ts` | Portal CSP (nonce) and headers | Aadarsha |
| `security-tests/` | Attack scripts, end-to-end test, scan reports | Samip / Saphal |

## Sign-in flow

1. **Acme** `/auth/start` creates `state` + a PKCE verifier and stores them in an encrypted, HttpOnly, 10-minute cookie. It then redirects to ZeroID `/authorize?client_id=portal&redirect_uri=…&state=…&code_challenge=…&code_challenge_method=S256`.
2. **ZeroID** checks that the client is registered and that `redirect_uri` matches one of its registered URIs exactly. If either check fails it shows an error page and never redirects. A valid request is stored server-side, and the browser only holds a random ID.
3. **ZeroID** `/login` takes the password. The password alone only earns a **single-use ticket**: 60 s for `/totp`, or 10 min for first-time `/enroll`. First-time users scan a QR code, confirm a code and get **10 recovery codes** shown once. Returning users enter a replay-protected TOTP code, or a recovery code at `/recovery`.
4. **ZeroID** starts its own session and redirects back to Acme with a **single-use, 60-second authorization code** bound to the client, the redirect URI and the PKCE challenge.
5. **Acme** `/auth/callback` checks `state`, then calls `POST /oauth/token` **over mTLS** with the code and PKCE verifier. It gets back an opaque session handle, which it stores in an HttpOnly cookie.
6. On every page view Acme calls `GET /oauth/session` over mTLS. The session lives in ZeroID, so idle/absolute expiry, logout, **sign out everywhere**, lockout and password reset take effect in Acme immediately.

Every Acme sign-in requires password + TOTP (hard 2FA). ZeroID's own session cookie is SameSite=Strict, so it never rides along on a request started by another site.

## ZeroID public pages (`:4400`)

All rendered by Go `html/template`, with **no JavaScript at all**. The CSP is `default-src 'none'`, with styles and images from ZeroID only and form posts only to ZeroID (plus the waiting app's origin during sign-in). Every POST needs a same-origin `Origin`, the signed CSRF token, and **only** the listed fields, each at most once.

| Route | Purpose |
|---|---|
| `GET /authorize`, `GET /authorize/cancel` | Start / decline an app sign-in |
| `GET,POST /login` | Password step |
| `GET,POST /totp`, `GET,POST /recovery` | Second factor |
| `GET,POST /enroll`, `POST /continue` | First-time authenticator + recovery codes, then back to the app |
| `GET,POST /register`, `GET,POST /verify-email`, `POST /verify-email/resend` | Account creation (verify link shows a confirm button, so link scanners can't burn it) |
| `GET,POST /forgot-password`, `GET,POST /reset-password` | Reset: emailed 15-minute token **plus** TOTP or a recovery code |
| `GET /account`, `POST /account/stepup`, `POST /account/recovery-codes`, `POST /account/revoke-all`, `POST /logout` | ZeroID account; regenerating codes and signing out everywhere need TOTP within 5 min |

## ZeroID internal API (`:8443`, mTLS only)

| Route | Party role | Purpose |
|---|---|---|
| `POST /oauth/token` | portal | `{grant_type, code, redirect_uri, code_verifier}` → `{session_token, expires_in, user}`. A replayed code is refused **and the session it produced is revoked** |
| `GET /oauth/session` | portal | Header `X-ZeroID-Session` → user, session times, recent events (`web/lib/session.ts`) |
| `POST /oauth/session/revoke` | portal | App logout |
| `GET /admin/events?limit=N` | admin | Audit log |
| `POST /admin/users/unlock`, `POST /admin/users/revoke-sessions` | admin | `{email}` |
| `GET /healthz` | any | DB + Redis health |

A client session can only be used by the party it belongs to, and ZeroID's own session can't be used by any app (scoped sessions, migration 004).

## Security architecture (proposal → implementation)

| OWASP 2025 | Mitigation | Where |
|---|---|---|
| **A01** Broken Access Control | Deny-by-default route tables on both listeners; internal API needs a CA-signed client cert **registered** to a party, from an allowlisted IP, with the right role; exact redirect-URI matching (no open redirects); `state` + PKCE; scoped sessions; Origin + signed CSRF on every form; TOTP within 5 min for sensitive actions | `server/routes.go`, `server/web.go`, `server/flows.go` |
| **A03** Supply Chain | Go modules pinned (`go.sum`); npm pinned exactly, `save-exact`, `min-release-age=7`, patched `postcss`; minimal deps (pgx, x/crypto, go-redis, rsc.io/qr); `npm audit`: 0 | `service/go.mod`, `web/package.json`, `web/.npmrc` |
| **A04** Cryptographic Failures | Argon2id (64 MiB, t=3) passwords; AES-256-GCM TOTP secrets with user-ID AAD and a versioned keyring from a 0600 file (never the DB); TLS 1.3 mTLS between services; CA root key encrypted with an Argon2id-derived key; only SHA-256 of tokens, codes and session IDs stored; portal's OAuth cookie AES-256-GCM | `secure/`, `pki/`, `web/lib/oauth.ts` |
| **A05** Injection | pgx placeholders only; strict form/JSON parsing (unknown or repeated fields and oversized bodies rejected); validation at every entry point; `html/template` context-aware escaping; script-free CSP on ZeroID, nonce CSP on the portal | `store/`, `server/web.go`, `validation/` |
| **A06** Insecure Design | Single-use hashed tokens: verify/reset 15 min, login ticket 60 s (retries keep the original deadline), auth code 60 s; 10-min idle / 1-hour absolute sessions; generic responses against enumeration; dummy hash for unknown users; reset needs 2FA | `server/flows.go`, `server/account.go` |
| **A07** Authentication Failures | Replay-protected TOTP; lockout after 5 consecutive failures across password, TOTP, recovery and step-up (counter resets only after the **second** factor) which also revokes every session, including apps'; Redis rate limits per IP and per account (fail closed); `__Host-` HttpOnly Secure cookies; new session ID every sign-in | `server/flows.go`, `ratelimit/` |
| **A08** Data Integrity | Server-side sessions only (apps hold an opaque handle); immediate revocation everywhere; no long-lived tokens or JWTs; client-supplied state never trusted (authorization parameters live server-side) | `server/api.go`, `store/oauth.go` |
| **A09** Logging & Alerting | Every auth event → append-only `auth_events` + structured JSON log, including OAuth authorize/token, CSRF rejects, rate limits, rejected service certificates and code replays; access is not granted if the event can't be recorded; no secrets in logs | `server/middleware.go` (`audit`) |

### Zero-trust service authentication

1. `zeroid-ca` issues short-lived (90-day) ECDSA certificates: `serverAuth` for ZeroID, `clientAuth` for each party (the portal, admin tooling).
2. ZeroID's internal listener requires a client certificate signed by that CA (TLS 1.3).
3. The certificate's SHA-256 fingerprint must be registered in `service_parties`, unrevoked, with the source IP inside the party's `allowed_cidrs`. A `portal` party also has its exact redirect URIs. The service's DB role can only **read** this table; parties are managed with the owner role:

```bash
set -a; source .env; set +a
service/bin/zeroid-admin party list
service/bin/zeroid-admin party redirects -name portal -uri http://localhost:3000/auth/callback
service/bin/zeroid-admin party revoke -name portal    # the portal is cut off on its next request
```

## Security demonstrations (presentation)

```bash
./scripts/demo.sh reset        # before presenting: clear rate limits, unlock demo accounts
./scripts/demo.sh bruteforce   # 1. brute force → lockout (A07), attack mode
./scripts/demo.sh access       # 2. zero-trust access control / mTLS (A01), attack mode
./scripts/demo.sh db           # 3. database security & encryption (A04), defense mode
./scripts/demo.sh xss          # extra: XSS, CSRF, malformed input (A05/A01)
```

Each demo prints the threat, what happens without the protection, the defense, and the source files, then runs the test. It pauses for Enter between steps. Captured outputs are in `security-tests/reports/demo-logs/`.

## Testing

```bash
cd service && go test ./...                                   # unit tests: crypto, PKI, PKCE, templates, validation
TEST_DATABASE_URL=$DATABASE_URL go test ./store               # DB integration tests (Samip)
python3 security-tests/e2e_flow.py                            # full redirect journey, 59 checks
python3 security-tests/brute_force.py --email bob@zeroid.test # lockout demo
python3 security-tests/sql_injection.py                       # injection demo
```

Scan results are in `security-tests/reports/`: **Semgrep 0 findings** (88 files); **OWASP ZAP 0 High / 0 Medium / 0 Low** on both ZeroID's pages and the portal (informational only). See [security-tests/README.md](security-tests/README.md).

## Configuration

- Root `.env`: Docker passwords, DB URLs, Redis password, CA passphrase (generated by `dev-setup.sh`; never commit).
- `service/.env`: ZeroID (see `service/.env.example`). Set `ZEROID_PUBLIC_URL` (must be `https://` outside loopback); optionally `ZEROID_PUBLIC_TLS_CERT/KEY` to serve the pages over HTTPS.
- `web/.env.local`: `ZEROID_API_URL` (mTLS), `ZEROID_PUBLIC_URL`, `ZEROID_CLIENT_ID`, `ZEROID_REDIRECT_URI`, the portal's cert/key/CA paths, `PORTAL_COOKIE_SECRET`.

Key material lives in `ca/`, `certs/`, `secrets/` and the `.env` files, all git-ignored.

## Known limitations

- First-time authenticator enrollment is trust-on-first-use after email verification + password: whoever holds both first can enroll.
- Because ZeroID's session cookie is SameSite=Strict, following a link from another site (e.g. the portal's "Manage your ZeroID security") asks you to sign in again. That's deliberate.
- Per-IP limits key on the socket IP; behind NAT many users share one bucket (per-account limits and lockout still apply individually). Behind a reverse proxy, the client IP would need trusted forwarding.
- Dev serves both apps over `http://` on loopback (browsers treat it as a secure context, so `Secure` cookies work). Anywhere else, use HTTPS (`ZEROID_PUBLIC_TLS_*`, a TLS-terminating proxy, or the portal's `ZEROID_WEB_TLS_*`).
- Locked accounts answer `423`, which reveals that the account exists and is locked (a usability trade-off).
- The code exchange returns an opaque ZeroID session handle, not standard OIDC ID tokens: off-the-shelf OIDC client libraries won't work without an adapter.
