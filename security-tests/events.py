"""Print recent ZeroID audit events (admin API over mTLS) as a table.

    python security-tests/events.py [email] [limit]
"""
import json
import os
import ssl
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
API = os.environ.get("ZEROID_API", "https://localhost:8443")
want = sys.argv[1] if len(sys.argv) > 1 else ""
limit = sys.argv[2] if len(sys.argv) > 2 else "40"

ctx = ssl.create_default_context(cafile=os.path.join(ROOT, "ca/root.crt"))
ctx.load_cert_chain(os.path.join(ROOT, "certs/admin.crt"), os.path.join(ROOT, "certs/admin.key"))
with urllib.request.urlopen(f"{API}/admin/events?limit={limit}", context=ctx, timeout=10) as r:  # nosemgrep: dynamic-urllib-use-detected -- operator-run tool; URL from the operator's own config
    events = json.load(r)["events"]
for e in reversed(events):
    if want and e.get("email") != want:
        continue
    d = e.get("detail") or {}
    why = d.get("reason") or d.get("stage") or d.get("action") or ""
    ok = "ok  " if e["success"] else "FAIL"
    print(f"  {e['at'][11:19]}  {e['type']:<22} {ok}  {e.get('email', ''):<24} {e.get('ip', ''):<10} {why}")
