import json
import os
import sys
import tempfile
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "lab"))

from authz_matrix import cli, compare, core, importers  # noqa: E402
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



class EmptyAnswers(unittest.TestCase):
    def test_answers_without_data_are_not_findings(self):
        from authz_matrix.compare import holds_no_data
        for text in ('{"status":"success","data":[]}', '{"user":{}}', '{"ok":true}', "[]", "OK", '{"count":0}'):
            self.assertTrue(holds_no_data(text), text)
        for text in ('{"id":7,"owner":"alice"}', '[{"email":"a@b.example","id":1}]', "<html>" + "invoice 1001 " * 5):
            self.assertFalse(holds_no_data(text), text)

if __name__ == "__main__":
    unittest.main()
