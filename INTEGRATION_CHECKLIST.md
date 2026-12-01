# Integration status

ZeroID is one working system with three pieces:
- **ZeroID** (Go): the identity provider. Its own sign-in pages, plus an internal mTLS API.
- **Acme Records** (Next.js): an example customer app that signs users in through ZeroID.
- **The private CA**: the trust layer behind the mTLS.

Who did what:
- **Aadarsha:** the form design, validation rules, CSP and SMTP sender. The forms were ported from Next.js to ZeroID's Go templates with the same fields, rules and styling.
- **Samip:** the schema, the store and the portal pages.
- **Saphal:** the core service, crypto, CA/mTLS, the OAuth flow, rate limits and integration.

## How the pieces connect
- **Acme → ZeroID (browser):** a redirect to `/authorize` with `state` + PKCE. The user signs in on ZeroID's pages, and ZeroID redirects back with a 60-second single-use code.
- **Acme → ZeroID (server):** HTTPS with mutual TLS using Acme's client certificate. Acme calls `POST /oauth/token` for the code exchange and `GET /oauth/session` on every page view (`web/lib/zeroid.ts`).
- **ZeroID → its backends:** Postgres (Samip's `store` package, least-privilege role), Redis (rate limits) and SMTP (Aadarsha's sender). The TOTP and CSRF keys are loaded from files.

## Demo sequence (10 minutes; speaker notes are in the slides)
0. Before class: start the stack (`docker compose up -d`, `./scripts/run-service.sh`, `cd web && npm run build && npm start`), then run `./scripts/demo.sh reset`. Have a phone authenticator app ready.
1. **Live app (Aadarsha):** open http://localhost:3000, click **Sign in with ZeroID** (the URL changes to ZeroID, with a "Signing in to portal" banner), then **Create account**. Open MailHog (http://localhost:8025) and click **Confirm my email**. Sign in from Acme again, scan the QR code, save the recovery codes, and **Continue** back to the Acme portal. Sign out, then sign in with password + TOTP; try a wrong code first.
2. **Demo 1, brute force (Samip):** `./scripts/demo.sh bruteforce`
3. **Demo 2, zero trust / access control (Saphal):** `./scripts/demo.sh access` (press Enter between steps; optionally reload Acme while the portal is revoked).
4. **Demo 3, database security (Samip):** `./scripts/demo.sh db`
5. If there is time: `./scripts/demo.sh xss`. Afterwards: `./scripts/demo.sh reset`.

## Remaining limitations
See "Known limitations" in README.md.
