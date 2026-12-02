#!/usr/bin/env python3
"""A deliberately broken API for trying authz-matrix. Run locally only: it has access control bugs on purpose.

Users (bearer tokens are fixed test values):
  alice  tenant acme    token-alice
  bob    tenant acme    token-bob
  carol  tenant globex  token-carol
  admin  tenant acme    token-admin
"""

import json
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USERS = {
    "token-alice": {"id": 1, "name": "alice", "tenant": "acme", "role": "user", "email": "alice@acme.example"},
    "token-bob": {"id": 2, "name": "bob", "tenant": "acme", "role": "user", "email": "bob@acme.example"},
    "token-carol": {"id": 3, "name": "carol", "tenant": "globex", "role": "user", "email": "carol@globex.example"},
    "token-admin": {"id": 9, "name": "admin", "tenant": "acme", "role": "admin", "email": "admin@acme.example"},
}
INVOICES = {
    1001: {"id": 1001, "owner": 1, "tenant": "acme", "customer": "Northwind Traders", "amount": 4820.50, "iban": "DE89370400440532013000"},
    1002: {"id": 1002, "owner": 1, "tenant": "acme", "customer": "Fabrikam Ltd", "amount": 129.00, "iban": "GB29NWBK60161331926819"},
}
CALLS = []
REPORT = {"id": 7, "tenant": "acme", "title": "Q3 revenue", "rows": [["July", 18200], ["August", 20110], ["September", 19870]]}


class Handler(BaseHTTPRequestHandler):
    server_version = "authz-lab/1.0"

    def log_message(self, *args):
        pass

    def user(self):
        return USERS.get(self.headers.get("Authorization", "").replace("Bearer ", "", 1))

    def reply(self, status, payload):
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        user, path = self.user(), self.path.split("?")[0]
        if path == "/api/health":
            return self.reply(200, {"status": "ok"})
        if path == "/api/reports/7/export":            # BUG: no sign-in check at all
            return self.reply(200, REPORT)
        if user is None:
            return self.reply(401, {"error": "sign in first"})
        if path == "/api/me":                          # correct: everyone sees only themselves
            return self.reply(200, user)
        if path == "/api/dashboard":                   # correct, and changes on every call
            return self.reply(200, {"user": user["name"], "tenant": user["tenant"], "server_time": time.time_ns()})
        if path == "/api/invoices/1001":               # BUG: any signed-in user can read any invoice
            return self.reply(200, INVOICES[1001])
        if path == "/api/invoices/1002":               # correct: owner or admin of the same tenant
            invoice = INVOICES[1002]
            if invoice["owner"] == user["id"] or (user["role"] == "admin" and user["tenant"] == invoice["tenant"]):
                return self.reply(200, invoice)
            return self.reply(403, {"error": "not your invoice"})
        if path == "/api/tenants/acme/users":          # BUG: tenant in the URL is never compared with the caller
            return self.reply(200, [u for u in USERS.values() if u["tenant"] == "acme"])
        if path == "/api/admin/audit":                 # correct: admins only
            if user["role"] != "admin":
                return self.reply(403, {"error": "admins only"})
            return self.reply(200, {"events": [{"actor": "alice", "action": "invoice.create", "id": 1002}]})
        return self.reply(404, {"error": "not found"})

    def write(self):
        """Write endpoints. Nothing is stored; CALLS records what arrived so tests can check it."""
        user, path = self.user(), self.path.split("?")[0]
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        CALLS.append((self.command, path, raw.decode("utf-8", "replace"), user["name"] if user else None))
        try:
            body = json.loads(raw) if raw else {}
        except ValueError:
            body = {}
        if path == "/api/webhooks/test":               # BUG: no sign-in check on a write
            if not body.get("url"):
                return self.reply(422, {"error": "url is required"})
            return self.reply(200, {"sent": True})
        if user is None:
            return self.reply(401, {"error": "sign in first"})
        if path == "/api/admin/settings":              # BUG: the input is validated before the role is checked
            if "retention_days" not in body:
                return self.reply(422, {"error": "retention_days is required"})
            if user["role"] != "admin":
                return self.reply(403, {"error": "admins only"})
            return self.reply(200, {"saved": True})
        if path.startswith("/api/admin/users/"):       # correct: role first, then the record
            if user["role"] != "admin":
                return self.reply(403, {"error": "admins only"})
            return self.reply(404, {"error": "no such user"})
        if path == "/api/invoices":                    # correct: every user may create an invoice
            if not body.get("customer"):
                return self.reply(422, {"error": "customer is required"})
            return self.reply(201, {"id": 1003})
        if path.startswith("/api/invoices/") and self.command == "DELETE":
            return self.reply(404, {"error": "no such invoice"})
        if path in ("/api/jobs/run", "/api/sessions/revoke-all"):   # acts without a body
            return self.reply(200, {"done": True})
        return self.reply(200, {"saved": True})        # for example notes: accepts anything from a signed-in user

    do_POST = do_PUT = do_PATCH = do_DELETE = write


def make_server(port=8081):
    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8081
    print(f"lab API on http://127.0.0.1:{port} (local only, broken on purpose). Ctrl+C to stop.")
    make_server(port).serve_forever()
