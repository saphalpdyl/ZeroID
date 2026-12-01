"""End-to-end test of the whole ZeroID journey (Saphal — integration).

    python security-tests/e2e_flow.py

Two browsers' worth of cookie jars, exactly like a real user:
  - `portal` talks only to the customer app (Acme Records, localhost:3000)
  - `zid` talks only to ZeroID's own sign-in pages (127.0.0.1:4400)
The test follows the redirect chain between them by hand:

  portal /auth/start -> ZeroID /authorize -> /login -> /totp|/enroll|/recovery
  -> back to portal /auth/callback?code&state -> portal exchanges code over mTLS

Covers the functional objective (register, verify email, enroll TOTP +
recovery codes, password + TOTP, reach the portal) and the security around
it: no cookies shared between the apps, single-use tokens and codes, TOTP
replay, authorization-code replay, CSRF/Origin, registered redirect URIs,
2FA-gated password reset, "sign out everywhere" reaching the portal, and the
audit log over the admin mTLS API.

Needs: dev stack running (scripts/dev-setup.sh, run-service.sh, npm run dev).
"""
import hashlib
import base64
import html
import json
import os
import re
import secrets
import ssl
import sys
import time
import urllib.parse
import urllib.request

from common import BASE_URL, PORTAL_URL, Client, totp

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAILHOG = os.environ.get("MAILHOG_URL", "http://localhost:8025")
ZEROID_API = os.environ.get("ZEROID_API", "https://localhost:8443")

failures = 0


def check(label, cond, extra=""):
    global failures
    failures += 0 if cond else 1
    print(f"  {'PASS' if cond else 'FAIL'}  {label}{('  -> ' + str(extra)) if extra and not cond else ''}")
    return cond


def mail_token(to, path, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        with urllib.request.urlopen(f"{MAILHOG}/api/v2/search?kind=to&query={to}", timeout=5) as r:  # nosemgrep: dynamic-urllib-use-detected -- operator-run test tool; URL comes from the operator's own config
            items = json.load(r).get("items", [])
        for m in items:  # newest first
            body = m["Content"]["Body"].replace("=\r\n", "")
            found = re.search(path + r"\?token=([A-Za-z0-9_-]{20,})", body)
            if found:
                return found.group(1)
        time.sleep(0.5)
    return None


def mtls(cert, path, payload=None, headers=None):
    """Call ZeroID's internal API with a party certificate."""
    ctx = ssl.create_default_context(cafile=os.path.join(ROOT, "ca/root.crt"))
    ctx.load_cert_chain(os.path.join(ROOT, f"certs/{cert}.crt"), os.path.join(ROOT, f"certs/{cert}.key"))
    data = json.dumps(payload).encode() if payload is not None else None
    hdrs = {"Content-Type": "application/json", **(headers or {})}
    req = urllib.request.Request(ZEROID_API + path, data=data, headers=hdrs, method="POST" if data else "GET")
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=10) as r:  # nosemgrep: dynamic-urllib-use-detected -- operator-run test tool; URL comes from the operator's own config
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def wait_next_step():
    """Sleep until a new 30-second TOTP step starts (codes are single-use)."""
    time.sleep(30 - time.time() % 30 + 1)


def start_signin(portal, zid):
    """Portal 'Sign in with ZeroID' -> ZeroID /authorize -> /login."""
    r = portal.get("/auth/start")
    assert r.status == 303 and r.location.startswith(BASE_URL + "/authorize?"), (r.status, r.location)
    r = zid.get(r.location)
    assert r.status == 303 and r.location == "/login", (r.status, r.location)
    return zid.get("/login")


def land_on_portal(portal, location):
    """Follow ZeroID's redirect back into the portal's callback."""
    if not location.startswith(PORTAL_URL + "/auth/callback?"):
        return None
    r = portal.get(location)
    return r


email = f"e2e-{secrets.token_hex(4)}@zeroid.test"
password = "Correct-Horse-" + secrets.token_hex(6)
portal, zid = Client(PORTAL_URL), Client(BASE_URL)
print(f"Account under test: {email}\nZeroID: {BASE_URL}   portal: {PORTAL_URL}\n")

print("1. Registration + email verification (on ZeroID)")
r = zid.post("/register", {"email": email, "password": "short", "confirm": "short"})
check("weak password rejected server-side (400)", r.status == 400, r.status)
r = zid.post("/register", {"email": email, "password": password, "confirm": password})
check("register accepted (202)", r.status == 202, r.status)
r = zid.post("/register", {"email": email, "password": password, "confirm": password})
check("duplicate register gives the SAME answer (no enumeration)", r.status == 202, r.status)
token = mail_token(email, "/verify-email")
check("verification email delivered to MailHog", token is not None)
r = zid.get(f"/verify-email?token={token}")
check("opening the link does not consume it (prefetch-safe confirm page)", r.status == 200 and "Confirm my email" in r.text, r.status)
r = zid.post("/verify-email", {"token": token})
check("email verified (303 -> /login)", r.status == 303 and "verified" in r.location, f"{r.status} {r.location}")
r = zid.post("/verify-email", {"token": token})
check("verification token is single-use (400 on reuse)", r.status == 400, r.status)

print("\n2. Portal redirects to ZeroID; first sign-in enrolls the authenticator")
page = start_signin(portal, zid)
check("ZeroID login page shows which app is asking", "Signing in to" in page.text and "portal" in page.text)
check("ZeroID pages contain no <script>", "<script" not in page.text.lower())
r = zid.post("/login", {"email": email, "password": password})
check("password step -> /enroll (no session yet)", r.status == 303 and r.location == "/enroll" and not zid.cookie("zeroid_sso"), f"{r.status} {r.location}")
r = zid.get("/enroll")
m = re.search(r'<p class="secret"><code>([A-Z2-7 ]+)</code>', r.text)
secret = m.group(1).replace(" ", "") if m else ""
check("enrollment page shows QR + manual key", r.status == 200 and 'src="data:image/png;base64,' in r.text and len(secret) == 32, r.status)
wrong = "000000" if totp(secret) != "000000" else "111111"
r = zid.post("/enroll", {"code": wrong})
check("wrong enrollment code rejected (401), same key still shown", r.status == 401 and secret[:4] in r.text, r.status)
r = zid.post("/enroll", {"code": totp(secret)})
codes = [html.unescape(c) for c in re.findall(r"<li><code>([0-9a-z-]+)</code></li>", r.text)]
check("enrollment confirmed, 10 recovery codes shown once", r.status == 200 and len(codes) == 10, f"{r.status} {len(codes)}")
r = zid.post("/continue", {})
check("Continue -> redirect back to the registered portal callback with code+state",
      r.status == 303 and r.location.startswith(PORTAL_URL + "/auth/callback?code="), f"{r.status} {r.location[:80]}")
first_callback = r.location
r = land_on_portal(portal, r.location)
check("portal exchanged the code (mTLS) and set its own session", r is not None and r.status == 303 and r.location.endswith("/portal") and portal.cookie("portal_session"), r and r.status)
r = portal.get("/portal")
check("portal page shows the signed-in user", r.status == 200 and email in r.text, r.status)
check("cookie isolation: portal never received a ZeroID cookie", not any(k.startswith("__Host-zeroid") for k in portal.cookies), list(portal.cookies))
check("cookie isolation: ZeroID never received a portal cookie", not any("portal" in k for k in zid.cookies), list(zid.cookies))

print("\n3. Authorization-code replay")
code = urllib.parse.parse_qs(urllib.parse.urlparse(first_callback).query)["code"][0]
status, body = mtls("portal", "/oauth/token", {"grant_type": "authorization_code", "code": code,
                                                 "redirect_uri": PORTAL_URL + "/auth/callback", "code_verifier": "x" * 43})
check("replayed code refused (invalid_grant)", status == 400 and body.get("error") == "invalid_grant", f"{status} {body}")
r = portal.get("/portal")
check("...and the session issued from it is revoked (RFC 6749 §4.1.2)", r.status in (303, 307) and "/login" in r.location, f"{r.status} {r.location}")
status, body = mtls("admin", "/oauth/token", {"grant_type": "authorization_code", "code": code, "redirect_uri": "x", "code_verifier": "x" * 43})
check("admin certificate cannot use the token endpoint (403)", status == 403, status)

print("\n4. Password + TOTP sign-in, replay protection, logout")
wait_next_step()
start_signin(portal, zid)
r = zid.post("/login", {"email": email, "password": password})
check("password step -> /totp", r.status == 303 and r.location == "/totp", f"{r.status} {r.location}")
tcode = totp(secret)
r = zid.post("/totp", {"code": tcode})
r = land_on_portal(portal, r.location)
check("password + TOTP -> back in the portal", r is not None and portal.get("/portal").status == 200)
sess_before = portal.cookie("portal_session")
r = portal.post("/auth/logout", {}, csrf=False)
check("portal logout (303 -> /login)", r.status == 303 and "/login" in r.location, f"{r.status} {r.location}")
portal.cookies["__Host-portal_session"] = sess_before
r = portal.get("/portal")
check("old portal session cookie is dead (revoked in ZeroID)", r.status in (303, 307), r.status)
portal.cookies.pop("__Host-portal_session", None)
start_signin(portal, zid)
zid.post("/login", {"email": email, "password": password})
r = zid.post("/totp", {"code": tcode})
check("same TOTP code replayed -> rejected", r.status == 401 and "already used" in r.message, f"{r.status} {r.message}")

print("\n5. Recovery codes are single-use")
start_signin(portal, zid)
zid.post("/login", {"email": email, "password": password})
r = zid.post("/recovery", {"code": codes[0].upper().replace("-", "")})
check("recovery code (typed loosely) signs in", r.status == 303 and land_on_portal(portal, r.location) is not None, f"{r.status} {r.location[:60]}")
start_signin(portal, zid)
zid.post("/login", {"email": email, "password": password})
r = zid.post("/recovery", {"code": codes[0]})
check("same recovery code reused -> rejected", r.status == 401, r.status)

print("\n6. Request-forgery and redirect protections")
r = zid.post("/login", {"email": email, "password": password}, csrf=False)
check("POST without CSRF token -> 403", r.status == 403, r.status)
r = zid.post("/login", {"email": email, "password": password}, origin=False)
check("POST without same-origin Origin -> 403", r.status == 403, r.status)
r = zid.post("/login", {"email": email, "password": password, "is_admin": "1"})
check("unexpected form field -> 400 (strict input)", r.status == 400, r.status)
ch = base64.urlsafe_b64encode(hashlib.sha256(b"v" * 43).digest()).rstrip(b"=").decode()
r = zid.get(f"/authorize?response_type=code&client_id=portal&redirect_uri=https://evil.example/cb&state=abcdefgh&code_challenge={ch}&code_challenge_method=S256")
check("unregistered redirect_uri -> error page, NOT a redirect", r.status == 400 and not r.location, f"{r.status} {r.location}")
r = zid.get(f"/authorize?response_type=code&client_id=nope&redirect_uri={PORTAL_URL}/auth/callback&state=abcdefgh&code_challenge={ch}&code_challenge_method=S256")
check("unknown client_id -> error page", r.status == 400 and not r.location, r.status)
r = portal.get("/auth/callback?code=" + "a" * 43 + "&state=forged")
check("portal rejects a callback whose state it did not issue (login CSRF)", r.status == 303 and "error=state" in r.location, r.location)

print("\n7. 'Sign out everywhere' on ZeroID reaches the portal")
start_signin(portal, zid)
zid.post("/login", {"email": email, "password": password})
r = zid.post("/recovery", {"code": codes[1]})
land_on_portal(portal, r.location)
check("signed in to the portal again", portal.get("/portal").status == 200)
r = zid.get("/account")
check("ZeroID account page available with the ZeroID session", r.status == 200 and email in r.text, r.status)
r = zid.post("/account/revoke-all", {})
check("sign out everywhere (303)", r.status == 303, r.status)
r = portal.get("/portal")
check("portal session died instantly (server-side, no long-lived tokens)", r.status in (303, 307), r.status)

print("\n8. Password reset needs the second factor and revokes sessions")
r = zid.post("/forgot-password", {"email": email})
check("forgot-password accepted (202)", r.status == 202, r.status)
rtoken = mail_token(email, "/reset-password")
check("reset email delivered", rtoken is not None)
new_password = "New-Battery-Staple-" + secrets.token_hex(4)
r = zid.post("/reset-password", {"token": rtoken, "password": new_password, "confirm": new_password, "code": ""})
check("reset WITHOUT 2FA code refused (401)", r.status == 401, r.status)
r = zid.post("/reset-password", {"token": rtoken, "password": new_password, "confirm": new_password, "code": codes[2]})
check("reset with recovery code succeeds", r.status == 303 and "reset" in r.location, f"{r.status} {r.location}")
r = zid.post("/reset-password", {"token": rtoken, "password": new_password, "confirm": new_password, "code": codes[3]})
check("reset token is single-use", r.status == 400, r.status)
r = zid.post("/login", {"email": email, "password": password})
check("old password no longer works", r.status == 401, r.status)
r = zid.post("/login", {"email": email, "password": new_password})
check("new password works (password step)", r.status == 303, r.status)

print("\n9. Audit log (admin API over mTLS)")
status, body = mtls("admin", "/admin/events?limit=300")
events = body.get("events", [])
types = {e["type"] for e in events if e.get("email") == email}
for t in ["register", "email_verify", "login_password", "login_totp", "login_recovery_code", "totp_enroll",
          "oauth_authorize", "oauth_token", "logout", "session_revoked", "password_reset_request", "password_reset"]:
    check(f"event logged: {t}", t in types)
check("CSRF rejection logged", any(e["type"] == "csrf_rejected" for e in events))
check("code replay logged", any(e.get("detail", {}).get("reason") == "authorization_code_replayed" for e in events))
raw = json.dumps(events)
check("no password / code / token in the audit log", all(x not in raw for x in [password, new_password, token, codes[0], code]))

print()
if failures:
    sys.exit(f"FAIL: {failures} check(s) failed")
print("PASS: full ZeroID redirect sign-in journey works end to end")
