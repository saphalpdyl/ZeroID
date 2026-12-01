"""Shared settings for the ZeroID attack scripts (Samip; updated by Saphal).

Only run these against your OWN local ZeroID (course rule). Standard library
only - no installs needed.

ZeroID's sign-in pages are server-rendered HTML forms on ZeroID's own origin
(like ID.me). Every POST needs a same-origin Origin header and the signed CSRF
token from the page, so `Client` behaves like a browser: it keeps cookies,
fetches the token, and does NOT follow redirects (so tests can watch the
redirect chain between ZeroID and the customer portal).
"""
import base64
import hashlib
import hmac
import html
import os
import re
import struct
import time
import urllib.error
import urllib.parse
import urllib.request

# ZeroID's public sign-in pages.
BASE_URL = os.environ.get("ZEROID_URL", "http://127.0.0.1:4400")
# The example customer portal (relying party).
PORTAL_URL = os.environ.get("PORTAL_URL", "http://localhost:3000")

LOGIN_PATH = "/login"
REGISTER_PATH = "/register"

# HTTP statuses that mean "you are locked out / rate limited".
LOCKOUT_STATUSES = {423, 429}

# Text that must NEVER appear in a response: it would mean a raw database
# error leaked to the user (information disclosure, OWASP A10/A05).
DB_ERROR_MARKERS = ["syntax error", "sqlstate", "pgx", "pq:", "postgres", "relation \"", "column \""]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


class Response:
    def __init__(self, status, headers, text):
        self.status, self.headers, self.text = status, headers, text

    @property
    def location(self):
        return self.headers.get("Location", "") if self.headers else ""

    @property
    def message(self):
        """The page's error/notice text (ZeroID renders it in a <p role=...>)."""
        m = re.search(r'<p class="note (?:error|success)" role="(?:alert|status)">(.*?)</p>', self.text, re.S)
        return html.unescape(m.group(1)).strip() if m else ""


class Client:
    """Minimal browser for one origin: cookie jar, CSRF field, Origin header."""

    def __init__(self, base_url=BASE_URL):
        self.base = base_url.rstrip("/")
        self.cookies = {}

    def _store_cookies(self, headers):
        for raw in (headers.get_all("Set-Cookie") or []) if headers else []:
            name, _, value = raw.split(";", 1)[0].partition("=")
            attrs = raw.lower()
            if "max-age=-1" in attrs or "max-age=0" in attrs or "expires=thu, 01 jan 1970" in attrs or value == "":
                self.cookies.pop(name.strip(), None)
            else:
                self.cookies[name.strip()] = value.strip()

    def cookie(self, suffix):
        for k, v in self.cookies.items():
            if k.endswith(suffix):
                return v
        return None

    def request(self, method, path, form=None, csrf=True, origin=True, headers=None):
        url = path if path.startswith("http") else self.base + path
        hdrs = dict(headers or {})
        body = None
        if method == "POST":
            data = dict(form or {})
            if csrf:
                token = self.cookie("zeroid_csrf") or self.fetch_csrf()
                if token:
                    data["csrf"] = token
            body = urllib.parse.urlencode(data).encode()
            hdrs["Content-Type"] = "application/x-www-form-urlencoded"
            if origin:
                hdrs["Origin"] = self.base
        if self.cookies:
            hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        req = urllib.request.Request(url, data=body, method=method, headers=hdrs)
        try:
            with _opener.open(req, timeout=20) as r:  # nosemgrep: dynamic-urllib-use-detected -- operator-run test tool; URL comes from the operator's own config
                resp = Response(r.status, r.headers, r.read().decode(errors="replace"))
        except urllib.error.HTTPError as e:
            resp = Response(e.code, e.headers, e.read().decode(errors="replace"))
        except urllib.error.URLError as e:
            raise SystemExit(f"Cannot reach {url} ({e.reason}). Is ZeroID running?")
        self._store_cookies(resp.headers)
        return resp

    def get(self, path, **kw):
        return self.request("GET", path, **kw)

    def post(self, path, form=None, **kw):
        return self.request("POST", path, form, **kw)

    def fetch_csrf(self):
        self.get("/login")  # any ZeroID page sets the signed CSRF cookie
        return self.cookie("zeroid_csrf")


_shared = None


def post(path, payload):
    """POST a form to ZeroID; return (status, message, raw_text)."""
    global _shared
    if _shared is None:
        _shared = Client()
    r = _shared.post(path, payload)
    return r.status, r.message, r.text


def totp(secret_b32, at=None):
    """RFC 6238 code for a base32 secret (what an authenticator app shows)."""
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    step = int((at or time.time()) // 30)
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    return f"{(struct.unpack('>I', mac[off:off + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"
