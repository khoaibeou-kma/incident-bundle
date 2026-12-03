import base64
import contextlib
import io
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from test_bundle import ALERT, CONN

from incident_bundle.cli import main
from incident_bundle.search import request


class Server:
    def __init__(self, handler):
        self.calls = []
        calls = self.calls

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.respond(None)

            def do_POST(self):
                self.respond(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))

            def respond(self, body):
                calls.append((self.command, self.path, self.headers.get("Authorization"), body))
                response = handler(self.path, body)
                code, data = response if isinstance(response, tuple) else (200, response)
                self.send_response(code)
                if code == 302:
                    self.send_header("Location", data)
                self.end_headers()
                self.wfile.write(json.dumps(data).encode())

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()


def hit(src, index, key):
    return {"_source": src, "_index": index, "_id": key}


def result(hits, total=None):
    return {
        "timed_out": False,
        "_shards": {"failed": 0},
        "hits": {
            "total": {"value": len(hits) if total is None else total, "relation": "eq"},
            "hits": hits,
        },
    }


class SearchTests(unittest.TestCase):
    def setUp(self):
        self.ctx = contextlib.ExitStack()
        self.addCleanup(self.ctx.close)
        self.root = Path(self.ctx.enter_context(tempfile.TemporaryDirectory()))
        self.ctx.enter_context(
            patch.dict(
                os.environ,
                {
                    "SIEM_USERNAME": "reader",
                    "SIEM_PASSWORD": "siem-pass",
                    "NSM_USERNAME": "sensor",
                    "NSM_PASSWORD": "nsm-pass",
                    "SIEM_CA": "",
                },
            )
        )

    def server(self, handler):
        srv = Server(handler)
        self.ctx.callback(srv.close)
        return srv

    def run_live(self, siem, nsm, name="case", expected=0, extra=()):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            rc = main(
                [
                    "build",
                    "--alert-index",
                    "alerts-test",
                    "--alert-id",
                    "a+b/c",
                    "--siem-url",
                    siem,
                    "--nsm-url",
                    nsm,
                    "--limit",
                    "1",
                    "--out",
                    str(self.root / name),
                    *extra,
                ]
            )
        self.assertEqual(rc, expected, output.getvalue())
        return output.getvalue()

    def test_routes_filters_caps_tls_independent_credentials(self):
        siem = self.server(lambda path, body: hit(ALERT, "alerts-test", "a+b/c"))
        source = {
            **CONN,
            "@timestamp": CONN["ts"],
            "ts": CONN["ts"],
            "log_source_file": "/logs/zeek/conn.log",
        }

        def nsm_reply(path, body):
            if path.startswith("/suricata"):
                doc = {
                    "@timestamp": CONN["ts"],
                    "src_ip": "2001:db8::1",
                    "dest_ip": "192.0.2.5",
                    "event_type": "alert",
                    "flow_id": 982341,
                    "alert": {"signature_id": 342},
                }
                return {
                    **result([hit(doc, "suricata-test", "1")]),
                    "timed_out": True,
                    "_shards": {"failed": 1},
                }
            if "dns.log" in json.dumps(body):
                dns = {
                    **source,
                    "log_source_file": "dns.log",
                    "query": "example.com",
                }
                return result([hit(dns, "zeek-test", "dns")])
            return result([hit(source, "zeek-test", "conn")], total=3)

        nsm = self.server(nsm_reply)
        self.run_live(siem.url, nsm.url)
        self.assertEqual(siem.calls[0][:2], ("GET", "/alerts-test/_doc/a%2Bb%2Fc"))
        self.assertEqual(
            [c[1] for c in nsm.calls], ["/zeek-*/_search", "/suricata-*/_search", "/zeek-*/_search"]
        )
        for cmd, path, auth, body in nsm.calls:
            self.assertEqual(cmd, "POST")
            self.assertEqual(base64.b64decode(auth[6:]), b"sensor:nsm-pass")
            self.assertEqual(body["size"], 1)
            filters = body["query"]["bool"]["filter"]
            self.assertEqual(
                filters[0]["range"]["@timestamp"],
                {"gte": 1793966100123, "lte": 1793966700124, "format": "epoch_millis"},
            )
            self.assertTrue(body["track_total_hits"])
        self.assertEqual(base64.b64decode(siem.calls[0][2][6:]), b"reader:siem-pass")
        self.assertIn({"term": {"id.resp_h": "192.0.2.5"}}, nsm.calls[0][-1]["query"]["bool"]["filter"])
        self.assertIn({"term": {"src_ip": "2001:db8::1"}}, nsm.calls[1][-1]["query"]["bool"]["filter"])
        self.assertIn(
            {"terms": {"id.orig_h": ["2001:db8::1"]}}, nsm.calls[2][-1]["query"]["bool"]["filter"]
        )
        case = json.loads((self.root / "case/case.json").read_bytes())
        self.assertTrue(case["sources"]["zeek_conn"]["truncated"])
        self.assertEqual(case["sources"]["suricata"]["state"], "partial")
        self.assertEqual(case["sources"]["suricata"]["selected"], 1)
        self.assertFalse(case["sources"]["suricata"]["truncated"])
        self.assertEqual(case["alert"]["ref"], {"_index": "alerts-test", "_id": "a+b/c"})
        self.assertEqual({link["kind"] for link in case["correlations"]}, {"role_match", "dns_uid"})
        self.assertNotIn("siem-pass", (self.root / "case/evidence.jsonl").read_text())

    def test_nsm_down_and_fatal_siem_error(self):
        siem = self.server(lambda path, body: hit(ALERT, "alerts-test", "a+b/c"))
        down = Server(lambda p, b: None)
        down.close()
        self.run_live(siem.url, down.url)
        case = json.loads((self.root / "case/case.json").read_bytes())
        self.assertEqual(case["sources"]["zeek_conn"]["state"], "unavailable")
        self.assertIn("NSM", case["sources"]["suricata"]["warnings"][0])
        self.assertIn("SIEM", self.run_live(down.url, down.url, "fatal", 1))
        self.assertFalse((self.root / "fatal").exists())
        self.assertIn(
            "HTTP 404", self.run_live(self.server(lambda p, b: (404, {})).url, down.url, "absent", 1)
        )

    def test_redirect_cannot_forward_authorization(self):
        target = self.server(lambda p, b: {})
        first = self.server(lambda p, b: (302, target.url))
        with self.assertRaisesRegex(ValueError, "HTTP 302"):
            request(first.url, "/query", "SIEM", 1)
        self.assertFalse(target.calls)

    def test_no_ip_skips_nsm_and_malformed_hit_is_reported(self):
        empty = {**ALERT, "alert": {**ALERT["alert"], "sample": {}}}
        siem = self.server(lambda p, b: hit(empty, "alerts-test", "a+b/c"))
        nsm = self.server(lambda p, b: result([{"_source": CONN}]))
        self.run_live(siem.url, nsm.url)
        self.assertFalse(nsm.calls)
        other = self.server(lambda p, b: hit(ALERT, "alerts-test", "a+b/c"))
        self.run_live(other.url, nsm.url, "bad")
        case = json.loads((self.root / "bad/case.json").read_bytes())
        self.assertEqual(case["sources"]["zeek_conn"]["invalid"], 1)
        self.assertEqual(case["sources"]["zeek_conn"]["state"], "partial")

    def test_rejects_invalid_credentials_endpoint_and_wrong_id(self):
        wrong = self.server(lambda p, b: hit(ALERT, "alerts-test", "wrong"))
        self.assertIn("different", self.run_live(wrong.url, wrong.url, "bad", 1))
        with self.assertRaisesRegex(ValueError, "without credentials"):
            request("https://secret@localhost", "/", "SIEM", 1)
        with patch.dict(os.environ, {"SIEM_PASSWORD": ""}):
            with self.assertRaisesRegex(ValueError, "set both"):
                request(wrong.url, "/", "SIEM", 1)
