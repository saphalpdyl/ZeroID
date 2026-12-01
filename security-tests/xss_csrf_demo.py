"""XSS, CSRF and input-validation demo against ZeroID's sign-in pages (Saphal).

    python security-tests/xss_csrf_demo.py

Attack mode, against your OWN local ZeroID only. Each check prints PASS/FAIL
and the script exits non-zero on failure.

  XSS   (OWASP A05)  script payloads are escaped by html/template, and the CSP
                     forbids every script anyway
  CSRF  (OWASP A01)  a forged cross-site POST is refused: no CSRF token,
                     foreign Origin, or a token from another session
  Input (OWASP A05)  unknown fields, repeated fields, oversized bodies and
                     wrong content types are rejected before any logic runs
"""
import sys
import urllib.request

from common import BASE_URL, Client

failures = 0


def check(label, cond, detail=""):
    global failures
    failures += 0 if cond else 1
    print(f"  {'PASS' if cond else 'FAIL'}  {label}" + (f"\n        {detail}" if detail else ""))


c = Client()
payload = '"><script>alert(document.cookie)</script>'

print("XSS — Cross-Site Scripting (OWASP A05 Injection)")
r = c.get("/login")
csp = r.headers.get("Content-Security-Policy", "")
check("CSP forbids all scripts (default-src 'none', no script-src)",
      "default-src 'none'" in csp and "script-src" not in csp, f"CSP: {csp}")
r = c.post("/login", {"email": payload + "@x.com", "password": "anything-123456"})
reflected = r.text[r.text.find('id="email"'):][:220]
check("payload typed into the email field comes back HTML-escaped, never as a tag",
      "<script>" not in r.text and "&lt;script&gt;" in r.text, f"re-rendered input: {reflected.split('>')[0]}>")
r = c.post("/register", {"email": payload + "@x.com", "password": "a-long-enough-pass", "confirm": "a-long-enough-pass"})
check("register refuses the payload as an email (server-side validation, HTTP 400)", r.status == 400, f"HTTP {r.status}: {r.message}")

print("\nCSRF — Cross-Site Request Forgery (OWASP A01 Broken Access Control)")
r = c.post("/logout", {}, csrf=False)
check("POST without the CSRF token -> 403", r.status == 403, f"HTTP {r.status}: {r.message}")
r = c.request("POST", "/logout", {}, origin=False, headers={"Origin": "https://evil.example"})
check("POST from a foreign Origin (https://evil.example) -> 403", r.status == 403, f"HTTP {r.status}")
other = Client()
other.fetch_csrf()
stolen = other.cookie("zeroid_csrf")
r = c.request("POST", "/logout", {"csrf": stolen}, csrf=False)
check("POST with a token that does not match this browser's cookie -> 403", r.status == 403, f"HTTP {r.status}")

print("\nInput validation — malformed / unexpected input (OWASP A05)")
r = c.post("/login", {"email": "alice@zeroid.test", "password": "x", "role": "admin"})
check("unexpected extra field (role=admin) -> 400", r.status == 400, f"HTTP {r.status}: {r.message}")
token = c.cookie("zeroid_csrf") or c.fetch_csrf()  # body with a repeated field, built by hand
req = urllib.request.Request(BASE_URL + "/login", method="POST",
                             data=f"csrf={token}&email=a@b.co&email=c@d.co&password=x".encode(),
                             headers={"Content-Type": "application/x-www-form-urlencoded", "Origin": BASE_URL,
                                      "Cookie": "; ".join(f"{k}={v}" for k, v in c.cookies.items())})
try:
    status = urllib.request.urlopen(req, timeout=10).status  # nosemgrep: dynamic-urllib-use-detected -- operator-run test tool; URL comes from the operator's own config
except urllib.error.HTTPError as e:
    status = e.code
check("same field sent twice (parameter pollution) -> 400", status == 400, f"HTTP {status}")
r = c.post("/login", {"email": "a@b.co", "password": "x" * 9000})
check("oversized body (9 KB, limit 8 KB) -> rejected", r.status in (400, 413), f"HTTP {r.status}")
r = c.post("/login", {"email": "not-an-email", "password": "x"})
check("malformed email -> 400 with a generic message", r.status == 400, f"HTTP {r.status}: {r.message}")
r = c.get("/authorize?response_type=code&client_id=portal&redirect_uri=https://evil.example/cb&state=abcdefgh"
          "&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256")
check("sign-in request with an unregistered redirect_uri -> error page, no redirect", r.status == 400 and not r.location,
      f"HTTP {r.status}: {r.message}")

print()
if failures:
    sys.exit(f"FAIL: {failures} check(s) failed")
print("PASS: XSS, CSRF and malformed input are all refused")
