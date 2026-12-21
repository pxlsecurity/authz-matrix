import json
import os
import sys
import tempfile
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "lab"))

from authz_matrix import cli, compare, core, importers, writes  # noqa: E402
from authz_matrix.httpc import Client  # noqa: E402
import server  # noqa: E402


class LabRun(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = server.make_server(0)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        raw = json.load(open(os.path.join(ROOT, "lab", "config.json")))
        raw["base_url"] = f"http://127.0.0.1:{cls.port}"
        raw["scope"] = [f"127.0.0.1:{cls.port}"]
        raw["rate"] = 0
        cls.tmp = tempfile.mkdtemp()
        cls.cfg_path = os.path.join(cls.tmp, "config.json")
        json.dump(raw, open(cls.cfg_path, "w"))
        cls.cfg = core.load_config(cls.cfg_path)
        cls.rows = {r.name: r for r in core.run(cls.cfg)}

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()

    def verdicts(self, name):
        return {c.identity: c.verdict for c in self.rows[name].cells}

    def test_broken_object_check_is_found(self):
        v = self.verdicts("invoice 1001")
        self.assertEqual((v["bob"], v["carol"], v["admin"], v["anonymous"]), ("SAME", "SAME", "ALLOWED", "DENIED"))

    def test_correct_object_check_is_clean(self):
        v = self.verdicts("invoice 1002")
        self.assertEqual((v["bob"], v["carol"], v["admin"], v["anonymous"]), ("DENIED", "DENIED", "ALLOWED", "DENIED"))

    def test_cross_tenant_read_is_found(self):
        v = self.verdicts("tenant users")
        self.assertEqual((v["bob"], v["carol"]), ("ALLOWED", "SAME"))

    def test_missing_sign_in_is_found(self):
        v = self.verdicts("report export")
        self.assertEqual((v["carol"], v["anonymous"]), ("SAME", "SAME"))

    def test_own_data_is_not_a_finding(self):
        self.assertEqual(set(self.verdicts("own profile").values()) - {"OWNER"}, {"DIFFERENT", "DENIED"})
        self.assertFalse(self.rows["dashboard"].findings())

    def test_admin_only_endpoint_is_clean(self):
        self.assertEqual(set(self.verdicts("audit log").values()) - {"OWNER"}, {"DENIED"})

    def test_writes_are_not_sent_by_default(self):
        self.assertFalse(self.rows["add note"].cells)
        self.assertIn("--allow-writes", self.rows["add note"].note)

    def test_summary_and_exit_code(self):
        kinds = sorted((f["row"].name, f["kind"]) for f in core.summarise(list(self.rows.values()), self.cfg["identities"]))
        self.assertEqual(kinds, [("invoice 1001", "cross-user"), ("report export", "cross-user"),
                                 ("report export", "no-auth"), ("tenant users", "cross-user")])
        out = os.path.join(self.tmp, "out")
        self.assertEqual(cli.main(["run", self.cfg_path, "-o", out, "--evidence"]), 1)
        report = json.load(open(os.path.join(out, "report.json")))
        self.assertEqual(len(report["findings"]), 4)
        self.assertIn("iban", " ".join(report["findings"][0]["identities"][0]["proof"]))
        for name in ("report.md", "report.html"):
            self.assertIn("invoice 1001", open(os.path.join(out, name)).read())
        evidence = os.listdir(os.path.join(out, "evidence"))
        self.assertTrue(evidence)
        self.assertNotIn("token-", "".join(open(os.path.join(out, "evidence", f)).read() for f in evidence
                                           if "own_profile" not in f))

    def test_out_of_scope_is_never_sent(self):
        cfg = dict(self.cfg, requests=[{"url": "http://192.0.2.1/secret", "owner": "alice"}])
        rows = core.run(cfg)
        self.assertEqual((rows[0].cells, rows[0].note), ([], "out of scope: not sent"))


def har(port, token, paths):
    headers = [{"name": "Accept", "value": "application/json"}] + ([{"name": "Authorization", "value": "Bearer " + token}] if token else [])
    return {"log": {"entries": [{"request": {"method": m, "url": f"http://127.0.0.1:{port}{p}", "headers": headers}}
                                for m, p in paths]}}


class InitFromHar(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = server.make_server(0)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()

    def make(self, tokens):
        work = tempfile.mkdtemp()
        paths = [("GET", "/api/me"), ("GET", "/api/invoices/1001"), ("GET", "/api/invoices/1002"),
                 ("GET", "/api/tenants/acme/users"), ("GET", "/api/admin/audit"), ("GET", "/api/dashboard"),
                 ("POST", "/api/invoices/1001/notes"), ("GET", "/static/app.js")]
        args = ["init", "-o", os.path.join(work, "t")]
        for name, token in tokens:
            path = os.path.join(work, name + ".har")
            json.dump(har(self.port, token, paths), open(path, "w"))
            args += ["--har", f"{name}={path}"]
        return work, args

    def test_init_then_run(self):
        work, args = self.make([("alice", "token-alice"), ("carol", "token-carol")])
        self.assertEqual(cli.main(args), 0)
        folder = os.path.join(work, "t")
        config = json.load(open(os.path.join(folder, "config.json")))
        self.assertEqual(config["scope"], [f"127.0.0.1:{self.port}"])
        self.assertEqual(list(config["identities"]), ["alice", "carol", "anonymous"])
        self.assertEqual(config["session_check"]["url"], f"http://127.0.0.1:{self.port}/api/me")
        self.assertNotIn("token-", open(os.path.join(folder, "config.json")).read())
        self.assertNotIn("token-", open(os.path.join(folder, "requests.json")).read())
        self.assertEqual(os.stat(os.path.join(folder, "secrets.env")).st_mode & 0o777, 0o600)
        self.assertEqual(len(json.load(open(os.path.join(folder, "requests.json")))), 7)   # static file dropped
        out = os.path.join(work, "out")
        code = cli.main(["run", os.path.join(folder, "config.json"), "--env-file", os.path.join(folder, "secrets.env"),
                         "-o", out, "--rate", "0"])
        self.assertEqual(code, 1)
        report = json.load(open(os.path.join(out, "report.json")))
        self.assertEqual(sorted(f["request"] for f in report["findings"]),
                         ["GET /api/invoices/1001", "GET /api/tenants/acme/users"])
        self.assertEqual(report["warnings"], [])
        self.assertEqual(cli.main(args), 2)                                                # refuses to overwrite

    def test_expired_session_stops_the_run(self):
        work, args = self.make([("alice", "token-alice"), ("carol", "token-expired")])
        self.assertEqual(cli.main(args), 0)
        folder = os.path.join(work, "t")
        run = ["run", os.path.join(folder, "config.json"), "--env-file", os.path.join(folder, "secrets.env"),
               "-o", os.path.join(work, "out"), "--rate", "0"]
        self.assertEqual(cli.main(run), 2)
        self.assertFalse(os.path.exists(os.path.join(work, "out", "report.json")))
        self.assertEqual(cli.main(run + ["--skip-check", "--no-fail"]), 0)
        report = json.load(open(os.path.join(work, "out", "report.json")))
        self.assertIn("'carol' was refused on every request", report["warnings"][0])
        self.assertIn("## Warnings", open(os.path.join(work, "out", "report.md")).read())


class Units(unittest.TestCase):
    def test_similarity(self):
        a = json.dumps({"id": 1, "name": "x", "items": [1, 2, 3]})
        self.assertEqual(compare.similarity(a, json.dumps({"items": [3, 2, 1], "name": "x", "id": 1})), 1.0)
        self.assertLess(compare.similarity(a, json.dumps({"id": 2, "name": "y", "items": [9]})), 0.2)
        self.assertGreater(compare.similarity("<p>Invoice for Northwind 4820</p>", "<p>Invoice  for Northwind 4820</p>"), 0.99)

    def test_missing_env_var_is_an_error(self):
        path = os.path.join(tempfile.mkdtemp(), "c.json")
        json.dump({"scope": ["x"], "identities": {"a": {"headers": {"Authorization": "Bearer ${NOPE_NOT_SET_1}"}}},
                   "requests": [{"path": "/"}]}, open(path, "w"))
        with self.assertRaises(core.ConfigError):
            core.load_config(path)

    def test_har_import_drops_sign_in_headers_and_static_files(self):
        har = {"log": {"entries": [
            {"request": {"method": "GET", "url": "https://app.example/api/a", "headers": [
                {"name": "Authorization", "value": "Bearer secret"}, {"name": "Accept", "value": "application/json"}]}},
            {"request": {"method": "GET", "url": "https://app.example/static/app.js", "headers": []}},
            {"request": {"method": "GET", "url": "https://other.example/api/b", "headers": []}},
            {"request": {"method": "GET", "url": "https://app.example/api/a", "headers": []}}]}}
        path = os.path.join(tempfile.mkdtemp(), "x.har")
        json.dump(har, open(path, "w"))
        items = importers.from_har(path, "alice", ["app.example"])
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["headers"], {"Accept": "application/json"})


BURP_XML = """<?xml version="1.0"?>
<!DOCTYPE items [
<!ELEMENT items (item*)>
<!ATTLIST items burpVersion CDATA "">
<!ELEMENT item (time, url, host, port, protocol, method, path, extension, request, status, responselength, mimetype, response, comment)>
]>
<items burpVersion="2026.11.2" exportTime="Tue Dec 01 10:00:00 EET 2026">
  <item>
    <time>Tue Dec 01 09:58:11 EET 2026</time>
    <url><![CDATA[https://app.example/api/orders/77?expand=lines&x=1]]></url>
    <host ip="192.0.2.10">app.example</host>
    <port>443</port>
    <protocol>https</protocol>
    <method><![CDATA[GET]]></method>
    <path><![CDATA[/api/orders/77?expand=lines&x=1]]></path>
    <extension>null</extension>
    <request base64="true"><![CDATA[{get}]]></request>
    <status>200</status>
    <responselength>120</responselength>
    <mimetype>JSON</mimetype>
    <response base64="true"><![CDATA[SFRUUC8yIDIwMCBPSw0KDQp7fQ==]]></response>
    <comment></comment>
  </item>
  <item>
    <time>Tue Dec 01 09:58:15 EET 2026</time>
    <url><![CDATA[https://app.example/api/orders]]></url>
    <host ip="192.0.2.10">app.example</host>
    <port>443</port>
    <protocol>https</protocol>
    <method><![CDATA[POST]]></method>
    <path><![CDATA[/api/orders]]></path>
    <extension>null</extension>
    <request base64="false"><![CDATA[{post}]]></request>
    <status>201</status>
    <responselength>20</responselength>
    <mimetype>JSON</mimetype>
    <response base64="false"><![CDATA[HTTP/2 201 Created]]></response>
    <comment></comment>
  </item>
  <item>
    <time>Tue Dec 01 09:58:16 EET 2026</time>
    <url><![CDATA[https://app.example/assets/app.9f3.js]]></url>
    <host ip="192.0.2.10">app.example</host>
    <port>443</port>
    <protocol>https</protocol>
    <method><![CDATA[GET]]></method>
    <path><![CDATA[/assets/app.9f3.js]]></path>
    <extension>js</extension>
    <request base64="true"><![CDATA[{asset}]]></request>
    <status>200</status>
    <responselength>9</responselength>
    <mimetype>script</mimetype>
    <response base64="true"><![CDATA[SFRUUC8yIDIwMCBPSw==]]></response>
    <comment></comment>
  </item>
  <item>
    <time>Tue Dec 01 09:58:17 EET 2026</time>
    <url><![CDATA[https://cdn.other.example/api/track]]></url>
    <host ip="192.0.2.99">cdn.other.example</host>
    <port>443</port>
    <protocol>https</protocol>
    <method><![CDATA[GET]]></method>
    <path><![CDATA[/api/track]]></path>
    <extension>null</extension>
    <request base64="true"><![CDATA[{other}]]></request>
    <status>204</status>
    <responselength>0</responselength>
    <mimetype></mimetype>
    <response base64="true"><![CDATA[]]></response>
    <comment></comment>
  </item>
</items>
"""


class BurpImport(unittest.TestCase):
    """The file layout follows real "Save items" exports from Burp Suite 2026.11 (checked against three of them)."""

    def test_import_burp(self):
        import base64
        b64 = lambda text: base64.b64encode(text.replace("\n", "\r\n").encode()).decode()
        get = ("GET /api/orders/77?expand=lines&x=1 HTTP/2\nHost: app.example\nCookie: sid=SECRETSID\n"
               "Authorization: Bearer SECRETTOKEN\nAccept: application/json\nUser-Agent: Mozilla/5.0\n\n")
        post = ("POST /api/orders HTTP/2\r\nHost: app.example\r\nContent-Type: application/json\r\n"
                "X-Csrf-Token: SECRETCSRF\r\nContent-Length: 14\r\n\r\n{\"item\": \"a:b\"}")
        asset = "GET /assets/app.9f3.js HTTP/2\nHost: app.example\n\n"
        other = "GET /api/track HTTP/2\nHost: cdn.other.example\n\n"
        xml = BURP_XML.replace("{get}", b64(get)).replace("{post}", post).replace("{asset}", b64(asset)).replace("{other}", b64(other))
        path = os.path.join(tempfile.mkdtemp(), "items.xml")
        with open(path, "w", newline="") as handle:
            handle.write(xml)
        items = importers.from_burp(path, "alice", ["app.example"])
        self.assertEqual([(i["method"], i["url"]) for i in items],
                         [("GET", "https://app.example/api/orders/77?expand=lines&x=1"), ("POST", "https://app.example/api/orders")])
        self.assertEqual(items[0]["headers"], {"Accept": "application/json", "User-Agent": "Mozilla/5.0"})
        self.assertEqual(items[1]["headers"], {"Content-Type": "application/json"})
        self.assertEqual(items[1]["body"], '{"item": "a:b"}')
        self.assertEqual({i["owner"] for i in items}, {"alice"})
        self.assertNotIn("SECRET", json.dumps(items))
        self.assertEqual(len(importers.from_burp(path, "alice")), 3)                      # no scope: other host kept
        self.assertEqual(len(importers.from_burp(path, "alice", ["app.example"], True)), 3)  # static file kept on request
        out = os.path.join(tempfile.mkdtemp(), "r.json")
        self.assertEqual(cli.main(["import-burp", path, "--owner", "alice", "--scope", "app.example", "-o", out]), 0)
        self.assertEqual(len(json.load(open(out))), 2)



class WriteSweep(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = server.make_server(0)
        port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        raw = json.load(open(os.path.join(ROOT, "lab", "config.json")))
        raw["base_url"], raw["scope"], raw["rate"] = f"http://127.0.0.1:{port}", [f"127.0.0.1:{port}"], 0
        cls.tmp = tempfile.mkdtemp()
        cls.cfg_path = os.path.join(cls.tmp, "config.json")
        json.dump(raw, open(cls.cfg_path, "w"))
        cls.cfg = core.load_config(cls.cfg_path)
        del server.CALLS[:]
        cls.targets = writes.plan(cls.cfg)
        cls.client = Client(rate=0)
        cls.names = writes.sweep(cls.cfg, cls.client, cls.targets)
        cls.calls = list(server.CALLS)
        cls.by_name = {t.name: t for t in cls.targets}

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()

    def verdicts(self, name):
        return {n: c[0] for n, c in self.by_name[name].cells.items()}

    def test_only_empty_bodies_were_sent(self):
        self.assertTrue(self.calls)
        self.assertEqual({body for _, _, body, _ in self.calls}, {"{}"})

    def test_identifiers_and_query_strings_are_removed(self):
        paths = {path for _, path, _, _ in self.calls}
        self.assertIn("/api/admin/users/0", paths)
        self.assertIn("/api/invoices/0", paths)
        self.assertIn("/api/invoices/0/notes", paths)
        self.assertFalse(any("1001" in p or "1002" in p or p.endswith("/users/2") for p in paths))
        self.assertIn("PUT /api/admin/settings", self.by_name)

    def test_operations_that_act_without_a_body_are_not_sent(self):
        sent = {path for _, path, _, _ in self.calls}
        for path, reason in (("/api/jobs/run", "run"), ("/api/sessions/revoke-all", "revoke")):
            self.assertNotIn(path, sent)
            self.assertIn(reason, self.by_name["POST " + path].skip)
        self.assertNotIn(("DELETE", "/api/invoices"), {(m, p) for m, p, _, _ in self.calls})
        self.assertIn("whole collection", self.by_name["DELETE /api/invoices"].skip)

    def test_write_without_sign_in_is_found(self):
        self.assertEqual(self.verdicts("POST /api/webhooks/test")["anonymous"], "REACHED")
        no_auth, _ = writes.findings(self.cfg, self.targets, self.names)
        self.assertEqual([t.name for t, _ in no_auth], ["POST /api/webhooks/test"])

    def test_validation_before_the_role_check_is_listed_first(self):
        v = self.verdicts("PUT /api/admin/settings")
        self.assertEqual((v["bob"], v["carol"], v["anonymous"]), ("REACHED", "REACHED", "REFUSED"))
        _, review = writes.findings(self.cfg, self.targets, self.names)
        self.assertEqual(review[0][0].name, "PUT /api/admin/settings")
        self.assertTrue(review[0][2])

    def test_correct_role_check_is_clean(self):
        v = self.verdicts("PATCH /api/admin/users/0")
        self.assertEqual((v["alice"], v["bob"], v["anonymous"], v["admin"]), ("REFUSED", "REFUSED", "REFUSED", "UNCLEAR"))
        _, review = writes.findings(self.cfg, self.targets, self.names)
        self.assertNotIn("PATCH /api/admin/users/0", [t.name for t, _, _, _ in review])

    def test_accepted_empty_write_and_not_found(self):
        self.assertEqual(self.verdicts("POST /api/invoices/0/notes")["bob"], "ACCEPTED")
        self.assertEqual(self.verdicts("DELETE /api/invoices/0")["bob"], "UNCLEAR")

    def test_command_plans_first_and_sends_only_when_told(self):
        out = os.path.join(self.tmp, "w")
        del server.CALLS[:]
        self.assertEqual(cli.main(["writes", self.cfg_path, "-o", out]), 0)
        self.assertEqual(server.CALLS, [])
        plan = open(os.path.join(out, "writes-plan.md")).read()
        self.assertIn("POST /api/jobs/run", plan)
        self.assertFalse(os.path.exists(os.path.join(out, "writes.json")))
        self.assertEqual(cli.main(["writes", self.cfg_path, "-o", out, "--send", "--as", "bob", "--as", "anonymous",
                                   "--include", "jobs/run"]), 1)
        self.assertIn(("POST", "/api/jobs/run", "{}", "bob"), server.CALLS)
        self.assertEqual({user for _, _, _, user in server.CALLS if user} - {"alice", "bob", "carol", "admin"}, set())
        self.assertNotIn("carol", {user for m, p, _, user in server.CALLS if p != "/api/me"})
        report = json.load(open(os.path.join(out, "writes.json")))
        self.assertEqual(report["no_sign_in_needed"][0]["endpoint"], "POST /api/webhooks/test")
        self.assertIn("REACHED", open(os.path.join(out, "writes.html")).read())
        self.assertNotIn("token-", open(os.path.join(out, "writes.json")).read())

    def test_endpoints_from_spa_endpoint_map(self):
        path = os.path.join(self.tmp, "endpoints.json")
        with open(path, "w") as handle:
          json.dump({"tool": "spamap", "endpoints": [
            {"method": "DELETE", "path": "/api/admin/users/{t}", "kind": "api"},
            {"method": "PUT", "path": "{base}/users/{id}/roles", "kind": "api"},
            {"method": "GET", "path": "/api/orders", "kind": "api"},
            {"method": "POST", "path": "https://other.example.org/api/x", "kind": "api"},
            {"method": "WS", "path": "/socket", "kind": "socket"}]}, handle)
        targets = {t.name: t for t in writes.plan(self.cfg, path)}
        self.assertEqual(targets["DELETE /api/admin/users/0"].skip, "")
        self.assertEqual(targets["PUT /users/0/roles"].skip, "")              # {base} defaults to the site root
        self.assertEqual(targets["POST /api/x"].skip, "out of scope")
        self.assertNotIn("GET /api/orders", targets)
        with_base = {t.name: t for t in writes.plan(self.cfg, path, base_path="/api/v2")}
        self.assertEqual(with_base["PUT /api/v2/users/0/roles"].skip, "")

    def test_neutral_segments(self):
        for segment, expected in (("1001", "0"), ("{id}", "0"), (":userId", "0"), ("invoices", "invoices"),
                                  ("3f2b8c1e-9d4a-4c6b-8a1f-0e2d3c4b5a69", writes.NIL_UUID),
                                  ("64f1a2b3c4d5e6f7a8b9c0d1", "0" * 24), ("ECBB9508D1B63F4B", "0" * 16),
                                  ("settings", "settings"), ("v2", "v2")):
            self.assertEqual(writes.neutral_segment(segment)[0], expected, segment)


class EmptyAnswers(unittest.TestCase):
    def test_answers_without_data_are_not_findings(self):
        from authz_matrix.compare import holds_no_data
        for text in ('{"status":"success","data":[]}', '{"user":{}}', '{"ok":true}', "[]", "OK", '{"count":0}'):
            self.assertTrue(holds_no_data(text), text)
        for text in ('{"id":7,"owner":"alice"}', '[{"email":"a@b.example","id":1}]', "<html>" + "invoice 1001 " * 5,
                     # A single value is data (report, 19 Dec 2026).
                     '{"iban":"DE89370400440532013000"}', '{"data":{"apiKey":"k_live_abc123"}}', '{"balance":1250}',
                     '"DE89370400440532013000"', "DE89370400440532013000", '{"email":"a@b.example","status":"ok"}'):
            self.assertFalse(holds_no_data(text), text)
        for text in ('{"error":null}', '{"status":"ok"}', "Unauthorized", "Not Found", ""):
            self.assertTrue(holds_no_data(text), text)


class OwnerRecordInsideAList(unittest.TestCase):
    """The owner's one record inside an unfiltered list of twenty is a leak, however low the similarity (report,
    19 Dec 2026). Reported by musehunt15."""

    OWNER = {"id": 4711, "type": "account", "currency": "EUR", "status": "active", "owner": "alice",
             "iban": "DE89370400440532013000", "email": "alice@example.test", "balance": "1520.75"}

    @staticmethod
    def record(n):
        return {"id": 5000 + n, "type": "account", "currency": "EUR", "status": "active", "owner": f"user{n:02d}",
                "iban": f"DE0012345678901234{n:04d}", "email": f"user{n:02d}@example.test", "balance": f"{n}00.10"}

    def run_with(self, answers):
        from authz_matrix.httpc import Response

        class Rec:
            def send(inner, method, url, hdrs, body_=None):
                who = {"Bearer alice": "alice", "Bearer bob": "bob"}.get(hdrs.get("Authorization"), "anon")
                status, body = answers[who]
                return Response(status, {}, json.dumps(body).encode(), "")
        cfg = {"identities": {"alice": core.Identity("alice", {"Authorization": "Bearer alice"}),
                              "bob": core.Identity("bob", {"Authorization": "Bearer bob"}),
                              "anon": core.Identity("anon", {}, True)},
               "base_url": "https://app.example.test/", "scope": ["app.example.test"], "rate": 0, "timeout": 5,
               "requests": [{"method": "GET", "path": "/api/accounts"}], "default_owner": "alice",
               "threshold": 0.9, "partial": 0.5, "denied_patterns": []}
        row = core.run(cfg, client=Rec())[0]
        return {c.identity: c for c in row.cells}

    def everyone(self):
        rows = [self.record(n) for n in range(19)]
        rows.insert(7, dict(self.OWNER))
        return rows

    def test_owner_record_in_unfiltered_list_is_found(self):
        listing = self.everyone()
        self.assertLess(compare.similarity(json.dumps([self.OWNER]), json.dumps(listing)), 0.2)
        cells = self.run_with({"alice": (200, [self.OWNER]), "bob": (200, listing), "anon": (200, {"data": listing})})
        for name in ("bob", "anon"):
            self.assertIn(cells[name].verdict, (core.SAME, core.PARTIAL), (name, cells[name].note))
            self.assertTrue(any("DE89370400440532013000" in p for p in cells[name].proof), cells[name].proof)
        self.assertEqual(cells["bob"].verdict, core.SAME)

    def test_own_record_only_stays_different(self):
        mine = self.record(3)
        cells = self.run_with({"alice": (200, [self.OWNER]), "bob": (200, [mine]), "anon": (200, {"data": [mine]})})
        for name in ("bob", "anon"):
            self.assertEqual(cells[name].verdict, core.DIFFERENT, (name, cells[name].note))
            self.assertEqual(cells[name].proof, [])

    def test_owner_record_alone_is_same(self):
        cells = self.run_with({"alice": (200, [self.OWNER]), "bob": (200, [self.OWNER]), "anon": (200, self.OWNER)})
        self.assertEqual(cells["bob"].verdict, core.SAME)
        self.assertEqual(cells["anon"].verdict, core.SAME)

    def test_denied_status_with_owner_record_in_list(self):
        cells = self.run_with({"alice": (200, [self.OWNER]), "bob": (403, {"error": "forbidden", "data": self.everyone()}),
                               "anon": (403, {"error": "forbidden"})})
        self.assertEqual(cells["bob"].verdict, core.SAME, cells["bob"].note)
        self.assertIn("owner's data", cells["bob"].note)
        self.assertTrue(cells["bob"].proof)
        self.assertEqual(cells["anon"].verdict, core.DENIED)


class RateLimitAcrossThreads(unittest.TestCase):
    """Concurrent callers must not share a send slot (report, 19 Dec 2026). Reported by musehunt15."""

    def test_threads_are_spaced(self):
        import time
        client = Client(rate=10)  # 0.1 s between sends
        stamps, lock = [], threading.Lock()

        def call():
            client._wait()
            with lock:
                stamps.append(time.monotonic())
        started = time.monotonic()
        threads = [threading.Thread(target=call) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertGreaterEqual(time.monotonic() - started, 0.65)
        stamps.sort()
        gaps = [b - a for a, b in zip(stamps, stamps[1:])]
        self.assertGreaterEqual(min(gaps), 0.08, gaps)


if __name__ == "__main__":
    unittest.main()


class SignInHeadersStayOutOfFiles(unittest.TestCase):
    """Every sign-in header is stripped from imported requests and redacted in evidence (report, 19 Dec 2026)."""

    def test_every_identity_header_is_stripped_and_redacted(self):
        names = core.IDENTITY_HEADERS
        self.assertTrue(set(names) <= core.STRIP_HEADERS)
        for name in names + ("set-cookie", "X-Session-Token", "Api-Key", "X-CSRFToken", "X-Access-Token"):
            self.assertTrue(cli._secret_header(name) and cli._secret_header(name.title()), name)
            self.assertTrue(core.strips(name), name)
        for name in ("Accept", "Content-Type", "X-Request-Id", "If-None-Match"):
            self.assertFalse(core.strips(name) and name.lower() not in core.STRIP_HEADERS, name)

    def test_har_import_keeps_no_sign_in_values(self):
        headers = [{"name": n.title(), "value": "secret-" + n} for n in core.IDENTITY_HEADERS]
        headers.append({"name": "Accept", "value": "application/json"})
        har = {"log": {"entries": [{"request": {"method": "GET", "url": "https://app.example.test/api/items/1",
                                                "headers": headers}, "response": {"status": 200}}]}}
        path = os.path.join(tempfile.mkdtemp(), "a.har")
        json.dump(har, open(path, "w"))
        dumped = json.dumps(importers.from_har(path, "alice", scope=("app.example.test",)))
        self.assertNotIn("secret-", dumped)
        self.assertIn("application/json", dumped)
        found = importers.identity_from_har(path, scope=("app.example.test",))
        self.assertEqual(set(k.lower() for k in found), set(core.IDENTITY_HEADERS))


class WriteIntentBehindSafeMethods(unittest.TestCase):
    """Overrides and GraphQL mutations on GET/HEAD are writes (report, 19 Dec 2026)."""

    class Recorder:
        def __init__(self):
            self.sent = []

        def send(self, method, url, headers, body):
            self.sent.append((method, url))
            from authz_matrix.httpc import Response
            return Response(200, {}, b'{"id": 1, "name": "x"}', "")

    def cfg(self, requests):
        return {"identities": {"alice": core.Identity("alice", {}), "bob": core.Identity("bob", {})},
                "requests": requests, "base_url": "https://app.example.test/", "scope": ["app.example.test"],
                "default_owner": "alice", "threshold": 0.9, "partial": 0.6, "rate": 0, "timeout": 5}

    def test_write_markers_are_skipped_without_allow_writes(self):
        writes = [
            {"method": "GET", "path": "/a", "headers": {"X-HTTP-Method-Override": "DELETE"}},
            {"method": "HEAD", "path": "/b", "headers": {"x-method-override": "put"}},
            {"method": "GET", "path": "/c?_method=DELETE"},
            {"method": "GET", "path": "/graphql?query=mutation{deleteUser(id:1){id}}"},
            {"method": "GET", "path": "/graphql", "body": {"query": "mutation { deleteUser(id:1) { id } }"}},
            {"method": "GET", "path": "/graphql", "body": '[{"query": "subscription S { x }"}]'},
            # Spellings from the follow-up report (19 Dec 2026).
            {"method": "GET", "path": "/graphql?query=mutation,{deleteUser(id:1){id}}"},
            {"method": "GET", "path": "/graphql?query=,mutation{deleteUser(id:1){id}}"},
            {"method": "GET", "path": "/graphql?query=%EF%BB%BFmutation{deleteUser(id:1){id}}"},
            {"method": "GET", "path": "/graphql", "body": '[{"query": "mutation,{deleteUser(id:1){id}}"}]'},
            {"method": "GET", "path": "/items/1", "headers": {"X_HTTP_METHOD_OVERRIDE": "DELETE"}},
            {"method": "GET", "path": "/items/1?a=1;_method=DELETE"},
            {"method": "GET", "path": "/items/1", "body": '{"_method": "DELETE"}'},
            {"method": "GET", "path": '/graphql?operationName=DeleteUser&extensions={"persistedQuery":{"version":1,"sha256Hash":"ab"}}'},
            # Second follow-up (19 Dec 2026): CR-terminated comment, documentId / doc_id.
            {"method": "GET", "path": "/graphql?query=%23%20c%0Dmutation%7BdeleteUser(id%3A1)%7Bid%7D%7D"},
            {"method": "GET", "path": "/graphql?query=%23%20c%E2%80%A8mutation%7BdeleteUser(id%3A1)%7Bid%7D%7D"},
            {"method": "GET", "path": "/graphql?documentId=abc123&operationName=DeleteUser"},
            {"method": "GET", "path": "/graphql?doc_id=abc123&operationName=DeleteUser"},
            {"method": "GET", "path": "/graphql", "body": '{"documentId":"abc123","operationName":"DeleteUser","variables":{"id":1}}'},
            {"method": "GET", "path": "/api", "body": '{"doc_id":"abc123","variables":{"id":1}}'},
            {"method": "GET", "path": "/gql?queryId=abc123"},
        ]
        for spec in writes:
            self.assertTrue(core.write_intent(spec["method"], "https://app.example.test" + spec["path"],
                                              spec.get("headers"), spec.get("body")), spec)
        rec = self.Recorder()
        rows = core.run(self.cfg(writes), client=rec)
        self.assertEqual(rec.sent, [])
        self.assertTrue(all("--allow-writes" in r.note for r in rows))

    def test_reads_still_run(self):
        reads = [
            {"method": "GET", "path": "/items/1", "headers": {"X-HTTP-Method-Override": "GET"}},
            {"method": "GET", "path": '/graphql?query={ user(id:1) { name mutationCount } }'},
        ]
        for spec in reads:
            self.assertEqual(core.write_intent(spec["method"], "https://app.example.test" + spec["path"],
                                               spec.get("headers"), spec.get("body")), "", spec)
        rec = self.Recorder()
        cfg = self.cfg(reads)
        del cfg["identities"]["bob"]
        core.run(cfg, client=rec)
        self.assertEqual(len(rec.sent), 2 * 2)   # owner asked twice per safe read


class CustomSignInHeaders(unittest.TestCase):
    """Sign-in headers outside the fixed list, and configured identity headers (report, 19 Dec 2026)."""

    def test_import_strips_and_extracts_them(self):
        names = ["X-Session-Token", "Api-Key", "X-CSRFToken"]
        headers = [{"name": n, "value": "secret-" + n} for n in names] + [{"name": "Accept", "value": "application/json"}]
        har = {"log": {"entries": [{"request": {"method": "GET", "url": "https://app.example.test/api/me",
                                                "headers": headers}, "response": {"status": 200}}]}}
        path = os.path.join(tempfile.mkdtemp(), "a.har")
        json.dump(har, open(path, "w"))
        dumped = json.dumps(importers.from_har(path, "alice", scope=("app.example.test",)))
        self.assertNotIn("secret-", dumped)
        found = importers.identity_from_har(path, scope=("app.example.test",))
        self.assertEqual(set(found), set(names))

    def test_owner_header_is_not_sent_as_others(self):
        sent = []

        class Rec:
            def send(self, method, url, headers, body):
                from authz_matrix.httpc import Response
                sent.append(headers)
                return Response(200, {}, b"{}", "")

        idents = {"alice": core.Identity("alice", {"X-Custom-Sign": "owner-value-123"}),
                  "bob": core.Identity("bob", {"Authorization": "Bearer bob-value"}),
                  "anon": core.Identity("anon", {}, True)}
        cfg = {"identities": idents, "base_url": "https://app.example.test/", "scope": ["app.example.test"],
               "default_owner": "alice", "threshold": 0.9, "partial": 0.6, "rate": 0, "timeout": 5,
               "requests": [{"method": "GET", "path": "/api/me", "headers": {"X-Custom-Sign": "owner-value-123"}}]}
        try:
            core.run(cfg, client=Rec())
        except Exception:
            pass   # only the outgoing headers matter here
        others = [h for h in sent if h.get("Authorization") == "Bearer bob-value" or not any(
            k in h for k in ("X-Custom-Sign", "Authorization"))]
        self.assertTrue(sent)
        self.assertFalse(any(h.get("X-Custom-Sign") == "owner-value-123" and "Authorization" in h for h in sent))
        self.assertEqual(sum(1 for h in sent if h.get("X-Custom-Sign") == "owner-value-123"), 2)   # owner twice only

    def test_evidence_removes_rotated_and_configured_values(self):
        from authz_matrix.httpc import Response
        folder = tempfile.mkdtemp()
        idents = {"alice": core.Identity("alice", {"X-Custom-Sign": "owner-value-123"})}
        keep = cli._evidence_writer(folder, idents)
        row = core.Row(name="me", method="GET", url="https://app.example.test/api/me", owner="alice")
        keep(row, "alice", Response(200, {"X-Session-Token": "rotated-1", "Api-Key": "rotated-2",
                                          "X-Custom-Sign": "rotated-3", "X-Echo": "owner-value-123"},
                                    b'{"token": "owner-value-123"}', ""))
        text = "".join(open(os.path.join(folder, f)).read() for f in os.listdir(folder))
        for value in ("rotated-1", "rotated-2", "rotated-3", "owner-value-123"):
            self.assertNotIn(value, text)


class GraphQLFailSafe(unittest.TestCase):
    def test_word_anywhere_counts_and_hidden_operations_are_writes(self):
        url = "https://app.example.test/graphql"
        self.assertTrue(core.write_intent("GET", url + "?query=" + "%7Bnote(text%3A%22mutation%22)%7D"))
        self.assertTrue(core.write_intent("GET", url + "?operationName=Q"))
        self.assertEqual(core.write_intent("GET", url + "?query=%7Bme%7Bid%7D%7D&operationName=Me"), "")
        self.assertEqual(core.write_intent("GET", "https://app.example.test/api/items?hash=1"), "")


class ConfiguredHeaderEverywhere(unittest.TestCase):
    """The configured-header strip reaches the writes sweep and the session check too (report, 19 Dec 2026)."""

    def setUp(self):
        from authz_matrix.httpc import Response
        self.sent = []

        class Rec:
            def send(inner, method, url, headers, body=None):
                self.sent.append(dict(headers))
                return Response(200, {}, b'{"id": 1}', "")
        self.client = Rec()
        self.cfg = {"identities": {"alice": core.Identity("alice", {"X-Identity": "alice-key-123"}),
                                   "bob": core.Identity("bob", {"Authorization": "Bearer bob"}),
                                   "anon": core.Identity("anon", {}, True)},
                    "base_url": "https://app.example.test/", "scope": ["app.example.test"], "rate": 0, "timeout": 5,
                    "requests": [], "default_owner": "alice", "threshold": 0.9, "partial": 0.6, "denied_patterns": []}

    def leaked(self):
        return [h for h in self.sent if h.get("X-Identity") == "alice-key-123" and "Authorization" in h
                or h.get("X-Identity") == "alice-key-123" and len([k for k in h if k != "User-Agent"]) == 1]

    def test_writes_sweep(self):
        target = writes.Target(method="POST", url="https://app.example.test/api/invoices", name="invoices",
                               original="POST /api/invoices", headers={"X-Identity": "alice-key-123"})
        try:
            writes.sweep(self.cfg, self.client, [target])
        except Exception:
            pass
        self.assertEqual(len(self.sent), 3)
        others = [h for h in self.sent if h.get("Authorization") == "Bearer bob" or "X-Identity" not in h and "Authorization" not in h]
        self.assertEqual(len(others), 2)
        self.assertFalse(any(h.get("X-Identity") == "alice-key-123" for h in others))

    def test_session_check(self):
        self.cfg["session_check"] = {"path": "/api/me", "headers": {"X-Identity": "alice-key-123"}}
        core.check_sessions(self.cfg, self.client)
        bob = [h for h in self.sent if h.get("Authorization") == "Bearer bob"]
        self.assertEqual(len(bob), 1)
        self.assertNotIn("X-Identity", bob[0])


class DeniedStatusWithOwnerData(unittest.TestCase):
    """A 401/403/404/405 or a sign-in redirect whose body carries the owner's record is a leak (report, 19 Dec 2026)."""

    RECORD = b'{"id": 4711, "owner": "alice", "iban": "DE89370400440532013000", "email": "alice@example.test", "balance": "1520.75"}'

    def run_with(self, status, headers=None, body=None):
        from authz_matrix.httpc import Response
        record = self.RECORD

        class Rec:
            def send(inner, method, url, hdrs, body_=None):
                if hdrs.get("Authorization") == "Bearer alice":
                    return Response(200, {}, record, "")
                return Response(status, dict(headers or {}), record if body is None else body, "")
        cfg = {"identities": {"alice": core.Identity("alice", {"Authorization": "Bearer alice"}),
                              "bob": core.Identity("bob", {"Authorization": "Bearer bob"}),
                              "anon": core.Identity("anon", {}, True)},
               "base_url": "https://app.example.test/", "scope": ["app.example.test"], "rate": 0, "timeout": 5,
               "requests": [{"method": "GET", "path": "/api/accounts/4711"}], "default_owner": "alice",
               "threshold": 0.9, "partial": 0.6, "denied_patterns": []}
        row = core.run(cfg, client=Rec())[0]
        return {c.identity: c for c in row.cells}

    def test_owner_record_under_denied_status_is_same(self):
        for status, headers in ((401, None), (403, None), (404, None), (405, None), (302, {"location": "/login"})):
            cells = self.run_with(status, headers)
            for name in ("bob", "anon"):
                cell = cells[name]
                self.assertEqual(cell.verdict, core.SAME, (status, name, cell.note))
                self.assertIn("owner's data", cell.note)
                self.assertTrue(cell.proof, (status, name))
            self.assertIn(str(status) if status != 302 else "redirect", cells["bob"].note)

    def test_genuine_denials_stay_denied(self):
        cells = self.run_with(403, body=b'{"error": "forbidden"}')
        self.assertEqual(cells["bob"].verdict, core.DENIED)
        self.assertEqual(cells["bob"].proof, [])
        cells = self.run_with(302, {"location": "/login"}, body=b"")
        self.assertEqual(cells["anon"].verdict, core.DENIED)
        self.assertEqual(cells["anon"].proof, [])


class SubsetOfOwnersList(unittest.TestCase):
    """A verbatim subset of the owner's list is the owner's data (report, 19 Dec 2026)."""

    def record(self, i, who="alice"):
        return {"id": 5000 + i, "owner": who, "iban": f"DE8937040044053201{i:04d}", "email": f"{who}{i}@mail.example",
                "type": "account", "currency": "EUR", "status": "active"}

    def test_subset_scores_as_owner_data(self):
        from authz_matrix.compare import containment
        owner = json.dumps([self.record(i) for i in range(20)])
        for k in (1, 3):
            self.assertGreaterEqual(containment(owner, json.dumps([self.record(i) for i in range(k)])), 0.99)

    def test_own_record_is_not(self):
        from authz_matrix.compare import containment
        owner = json.dumps([self.record(i) for i in range(20)])
        self.assertLess(containment(owner, json.dumps([self.record(99, "bob")])), 0.5)


class DoubleEncodedPayload(unittest.TestCase):
    """JSON inside a JSON string is compared value by value (report, 19 Dec 2026)."""

    def wrap(self, record, call):
        return json.dumps({"encoding": "json", "payload": json.dumps(dict(record, generated_at=call, accessed_by=call))})

    def test_owner_record_in_encoded_payload_is_found(self):
        from authz_matrix.compare import containment
        alice = {"id": 7001, "name": "Alice Example", "iban": "DE89370400440532013000", "email": "alice@mail.example"}
        bob = {"id": 7002, "name": "Bob Example", "iban": "DE02120300000000202051", "email": "bob@mail.example"}
        owner = self.wrap(alice, "2026-12-19T10:00:00Z")
        self.assertGreaterEqual(containment(owner, self.wrap(alice, "2026-12-19T10:00:05Z")), 0.5)
        self.assertLess(containment(owner, self.wrap(bob, "2026-12-19T10:00:05Z")), 0.5)


class OwnerRecordsMixedIntoOtherList(unittest.TestCase):
    """Owner records inside the caller's own list are found by presence, not share (report, 19 Dec 2026)."""

    def rec(self, i, who):
        return {"id": 9000 + i, "owner": who, "iban": f"DE89370400440532{i:06d}", "email": f"{who}{i}@mail.example",
                "type": "account", "currency": "EUR", "status": "active"}

    def verdict(self, other):
        from authz_matrix.httpc import Response
        owner = [self.rec(i, "alice") for i in range(20)]
        base = Response(200, {}, json.dumps(owner).encode(), "")
        resp = Response(200, {}, json.dumps(other).encode(), "")
        cfg = {"threshold": 0.9, "partial": 0.5, "denied_patterns": []}
        return core.classify(base, resp, cfg, False, 0.9)[0]

    def test_mixed_lists(self):
        alice = [self.rec(i, "alice") for i in range(20)]
        bob = [self.rec(i, "bob") for i in range(100, 120)]
        self.assertEqual(self.verdict(alice[:1] + bob[:19]), core.PARTIAL)
        self.assertEqual(self.verdict(alice[:3] + bob[:17]), core.PARTIAL)
        self.assertEqual(self.verdict(bob), core.DIFFERENT)


class SchemeAndPortScope(unittest.TestCase):
    """Sign-in headers captured over https stay on that scheme and port; scope can pin both (report: musehunt15)."""

    def setUp(self):
        from authz_matrix.httpc import Response
        self.sent = []

        class Rec:
            def send(inner, method, url, headers, body=None):
                self.sent.append((url, dict(headers)))
                return Response(200, {}, b'{"id": 1, "email": "alice@example.test"}', "")
        self.client = Rec()

    def capture(self, urls):
        headers = [{"name": "Cookie", "value": "session=alice-secret-1"}, {"name": "Accept", "value": "*/*"}]
        har = {"log": {"entries": [{"request": {"method": "GET", "url": u, "headers": headers}} for u in urls]}}
        path = os.path.join(tempfile.mkdtemp(), "alice.har")
        json.dump(har, open(path, "w"))
        return path

    def signed(self, url):
        return [h for u, h in self.sent if u == url and ("Cookie" in h or "Authorization" in h)]

    def test_https_identity_is_not_sent_to_plain_http_or_another_port(self):
        port = 18765
        planted = f"http://127.0.0.1:{port}/api/me"
        path = self.capture(["https://127.0.0.1/api/me", "https://127.0.0.1/api/items/1", planted])
        work = tempfile.mkdtemp()
        base = ["init", "--har", f"alice={path}", "--scope", "127.0.0.1", "--no-anonymous"]
        self.assertEqual(cli.main(base + ["-o", os.path.join(work, "a")]), 0)
        config = json.load(open(os.path.join(work, "a", "config.json")))
        self.assertEqual(config["identities"]["alice"]["origins"], ["https://127.0.0.1:443"])
        self.assertNotIn("alice-secret", json.dumps(config))
        urls = [r["url"] for r in json.load(open(os.path.join(work, "a", "requests.json")))]
        self.assertNotIn(planted, urls)                                       # dropped by default
        self.assertEqual(cli.main(base + ["-o", os.path.join(work, "b"), "--keep-other-origins"]), 0)
        folder = os.path.join(work, "b")
        self.assertIn(planted, [r["url"] for r in json.load(open(os.path.join(folder, "requests.json")))])
        cli.load_env_file(os.path.join(folder, "secrets.env"))
        cfg = core.load_config(os.path.join(folder, "config.json"))
        cfg["identities"]["bob"] = core.Identity("bob", {"Authorization": "Bearer bob-1"},
                                                 origins=[("https", "127.0.0.1", 443)])
        cfg["requests"].append({"url": f"https://127.0.0.1:{port}/api/me", "owner": "alice"})
        rows = {r.url: r for r in core.run(cfg, client=self.client)}
        self.assertFalse(self.signed(planted))
        self.assertFalse(any(u.startswith("http://") or f":{port}" in u for u, _ in self.sent))
        self.assertIn("not sent", rows[planted].note)
        self.assertIn("not sent", rows[f"https://127.0.0.1:{port}/api/me"].note)
        self.assertTrue(self.signed("https://127.0.0.1/api/me"))
        self.assertFalse(core.check_sessions(dict(cfg, session_check={"url": "https://127.0.0.1/api/me"}), self.client))
        failed = core.check_sessions(dict(cfg, session_check={"url": planted}), self.client)
        self.assertEqual(len(failed), 2)
        self.assertFalse(self.signed(planted))
        # The last line: the header builder itself leaves the headers off.
        headers = core._headers_for({}, cfg["identities"]["alice"], cfg["identities"], planted, cfg)
        self.assertNotIn("Cookie", headers)
        # The operator can allow it explicitly.
        cfg["identities"]["alice"].allow_insecure = True
        self.assertIn("Cookie", core._headers_for({}, cfg["identities"]["alice"], cfg["identities"], planted, cfg))

    def test_import_har_drops_other_origins(self):
        planted = "http://app.example.test:8080/api/me"
        path = self.capture(["https://app.example.test/api/me", planted])
        out = os.path.join(tempfile.mkdtemp(), "r.json")
        cli.main(["import-har", path, "--owner", "alice", "--scope", "app.example.test", "-o", out])
        self.assertEqual([r["url"] for r in json.load(open(out))], ["https://app.example.test/api/me"])
        cli.main(["import-har", path, "--owner", "alice", "--scope", "app.example.test", "-o", out,
                  "--keep-other-origins"])
        self.assertEqual(len(json.load(open(out))), 2)

    def test_hand_written_identity_stays_off_plain_http_when_the_site_uses_https(self):
        idents = {"alice": core.Identity("alice", {"Authorization": "Bearer alice-1"}),
                  "anon": core.Identity("anon", {}, True)}
        cfg = {"identities": idents, "base_url": "https://app.example.test", "scope": ["app.example.test"],
               "default_owner": "alice", "threshold": 0.9, "partial": 0.6, "denied_patterns": [],
               "requests": [{"path": "/api/me"}, {"url": "http://app.example.test:8080/api/me"}]}
        rows = core.run(cfg, client=self.client)
        self.assertTrue(self.signed("https://app.example.test/api/me"))
        self.assertFalse(self.signed("http://app.example.test:8080/api/me"))
        self.assertIn("plain http", rows[1].note)
        self.assertTrue(core.run(dict(cfg, allow_http_identities=True), client=self.client)[1].cells)

    def test_scope_entries_with_scheme_and_port(self):
        url = "https://app.example.com/api/me"
        for entry in ("app.example.com:443", "https://app.example.com", "https://app.example.com:443",
                      "APP.example.com", "https://app.example.com/"):
            self.assertTrue(core.in_scope(url, [entry.lower()]), entry)
        self.assertTrue(core.in_scope("https://app.example.com:443/x", ["https://app.example.com"]))
        self.assertFalse(core.in_scope("http://app.example.com/api/me", ["https://app.example.com"]))
        self.assertFalse(core.in_scope("http://app.example.com:8080/api/me", ["app.example.com:443"]))
        self.assertFalse(core.in_scope("https://app.example.com:8443/api/me", ["https://app.example.com"]))
        self.assertTrue(core.in_scope("http://app.example.com/api/me", ["app.example.com:80"]))
        self.assertTrue(core.in_scope("http://app.example.com:8080/api/me", ["app.example.com"]))   # bare host
        self.assertFalse(core.in_scope("https://evil.example.com/", ["app.example.com"]))
        self.assertTrue(core.in_scope("http://[::1]:8080/", ["[::1]:8080"]))
        with self.assertRaises(core.ConfigError):
            core.parse_scope_entry("ftp://app.example.com")
        path = self.capture([url, "http://app.example.com/api/me"])
        items = importers.from_har(path, "alice", ["app.example.com:443"])
        self.assertEqual([i["url"] for i in items], [url])
        headers, origins = importers.identity_from_har(path, ["https://app.example.com"], with_origins=True)
        self.assertEqual((list(headers), origins), (["Cookie"], [("https", "app.example.com", 443)]))


class WriteActionNormalised(unittest.TestCase):
    """Action-style operations are recognised behind encoding, path parameters and camelCase (report by Mehmet)."""

    def plan(self, paths):
        cfg = {"base_url": "https://app.example.test", "scope": ["app.example.test"], "identities": {},
               "requests": [{"method": "POST", "path": p} for p in paths]}
        return {t.original: t for t in writes.plan(cfg)}

    def test_bypass_spellings_are_flagged(self):
        paths = ["/api/%64elete", "/api/%2564elete", "/api/delete;jsessionid=abc", "/api/bulkDelete",
                 "/api/hardDelete", "/api/forceLogout", "/api/truncate", "/api/claim", "/api/redeem", "/api/payout",
                 "/api/HardDelete", "/api/destroy", "/api/drop", "/api/void", "/api/spend", "/api/burn",
                 "/api/grant", "/api/settle", "/api/unlink", "/api/detach", "/api/disconnect", "/api/wipe",
                 "/api/delete", "/api/delete/123", "/api/users/delete-all", "/api/logout"]
        for path, target in self.plan(paths).items():
            self.assertIn("acts without a body", target.skip, path)

    def test_ordinary_addresses_are_not_flagged(self):
        for path, target in self.plan(["/api/me", "/api/runtime-info", "/api/settings", "/api/users",
                                       "/api/dropdown-options", "/api/grants"]).items():
            self.assertEqual(target.skip, "", path)

    def test_path_parameters_are_not_sent(self):
        target = self.plan(["/api/notes;jsessionid=abc"])["/api/notes;jsessionid=abc"]
        self.assertNotIn("jsessionid", target.url)


class SecretsInQueryAndBody(unittest.TestCase):
    """Sign-in values in the query string, the body and the address leave the request list (report by Mehmet)."""

    def har(self, query, body, auth):
        return {"log": {"entries": [
            {"request": {"method": "GET", "url": f"https://user:hunter2@app.example.test/api/me?access_token={query}&page=1",
                         "headers": [{"name": "Authorization", "value": auth}]}},
            {"request": {"method": "POST", "url": "https://app.example.test/api/session/refresh",
                         "headers": [{"name": "Authorization", "value": auth},
                                     {"name": "Content-Type", "value": "application/x-www-form-urlencoded"}],
                         "postData": {"text": f"refresh_token={body}&keep=yes"}}},
            {"request": {"method": "POST", "url": "https://app.example.test/api/items;jsessionid=" + query,
                         "headers": [], "postData": {"text": json.dumps({"id_token": body, "name": "x"})}}}]}}

    def init(self):
        work = tempfile.mkdtemp()
        paths = []
        for name, query, body in (("alice", "QUERYSECRET", "BODYSECRET"), ("bob", "BOBQUERY", "BOBBODY")):
            path = os.path.join(work, name + ".har")
            json.dump(self.har(query, body, "Bearer " + name.upper() + "-HEADER"), open(path, "w"))
            paths += ["--har", f"{name}={path}"]
        self.assertEqual(cli.main(["init", "-o", os.path.join(work, "t"), "--scope", "app.example.test"] + paths), 0)
        return os.path.join(work, "t")

    def test_request_list_holds_no_secret(self):
        folder = self.init()
        stored = open(os.path.join(folder, "requests.json")).read() + open(os.path.join(folder, "config.json")).read()
        for value in ("QUERYSECRET", "BODYSECRET", "ALICE-HEADER", "hunter2", "user:"):
            self.assertNotIn(value, stored)
        self.assertIn("{{secret:access_token}}", stored)
        env = open(os.path.join(folder, "secrets.env")).read()
        self.assertIn("QUERYSECRET", env)
        self.assertIn("BOBBODY", env)
        dumped = json.dumps(importers.from_har(os.path.join(os.path.dirname(folder), "alice.har"), "alice",
                                               ["app.example.test"]))
        self.assertNotIn("QUERYSECRET", dumped)
        self.assertNotIn("BODYSECRET", dumped)

    def test_each_identity_sends_only_its_own_value(self):
        folder = self.init()
        cli.load_env_file(os.path.join(folder, "secrets.env"))
        cfg = core.load_config(os.path.join(folder, "config.json"))
        sent = []

        class Rec:
            def send(self, method, url, headers, body=None):
                from authz_matrix.httpc import Response
                sent.append((headers.get("Authorization"), url, body or ""))
                return Response(200, {}, b'{"id": 1, "name": "alice-owned-record"}', "")

        core.run(cfg, client=Rec(), allow_writes=True)
        self.assertTrue(sent)
        for auth, url, body in sent:
            text = url + body
            self.assertNotIn("{{secret", text)
            if auth == "Bearer ALICE-HEADER":
                self.assertTrue("QUERYSECRET" in text or "BODYSECRET" in text, text)
            else:
                self.assertNotIn("QUERYSECRET", text)
                self.assertNotIn("BODYSECRET", text)
            if auth is None:                                                       # anonymous: parameter left out
                self.assertNotIn("access_token", text)
                self.assertNotIn("refresh_token", text)
                self.assertNotIn("id_token", text)
        bob = [u + b for a, u, b in sent if a == "Bearer BOB-HEADER"]
        self.assertTrue(any("access_token=BOBQUERY" in t for t in bob))
        self.assertTrue(any("refresh_token=BOBBODY" in t for t in bob))
        self.assertIn("https://app.example.test/api/me?access_token=QUERYSECRET&page=1",
                      [u for a, u, b in sent if a == "Bearer ALICE-HEADER"])

    def test_evidence_and_reports_hold_no_secret(self):
        folder = self.init()
        cli.load_env_file(os.path.join(folder, "secrets.env"))
        cfg = core.load_config(os.path.join(folder, "config.json"))
        evidence = tempfile.mkdtemp()

        class Echo:
            def send(self, method, url, headers, body=None):
                from authz_matrix.httpc import Response
                return Response(200, {}, json.dumps({"url": url, "body": body or ""}).encode(), "")

        rows = core.run(cfg, client=Echo(), allow_writes=True, keep=cli._evidence_writer(evidence, cfg["identities"]))
        from authz_matrix import report
        text = report.to_markdown(rows, cfg) + report.to_json(rows, cfg) + report.to_html(rows, cfg)
        text += "".join(open(os.path.join(evidence, f)).read() for f in os.listdir(evidence))
        for value in ("QUERYSECRET", "BODYSECRET", "BOBQUERY", "BOBBODY"):
            self.assertNotIn(value, text)
