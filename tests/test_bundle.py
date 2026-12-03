import contextlib
import csv
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from incident_bundle.bundle import PAYLOAD, cell
from incident_bundle.cli import FIXTURES, INPUTS, main
from incident_bundle.data import NS, stamp, utc

BASE = {
    "@timestamp": "2026-11-06T12:00:00.123456789Z",
    "source": {"ip": "2001:db8::1", "port": 42000},
    "destination": {"ip": "192.0.2.5", "port": 443},
    "network.transport": "TCP",
}
ALERT = {
    "@timestamp": "2026-11-06T12:15:00Z",
    "rule": {"id": "lab-rule", "title": "Synthetic signal"},
    "alert": {"fingerprint": "repeated-across-alerts", "count": 3, "sample": BASE},
}
CONN = {
    "ts": "2026-11-06T19:00:00.123456789+07:00",
    "uid": "C1",
    "id.orig_h": "2001:0db8::1",
    "id.resp_h": "192.0.2.5",
    "id.orig_p": 42000,
    "id.resp_p": 443,
    "proto": "tcp",
}


class CaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def file(self, name, contents):
        path = self.root / name
        path.write_text(contents, encoding="utf-8")
        return path

    def run_cli(self, *args, expected=0):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = main(list(map(str, args)))
        self.assertEqual(rc, expected, out.getvalue())
        return out.getvalue()

    def build(self, name="case", alert=ALERT, **inputs):
        opts = []
        for k, v in inputs.items():
            opts.extend(["--" + k.replace("_", "-"), v])
        folder = self.root / name
        self.run_cli(
            "build", "--alert", self.file("alert.json", json.dumps(alert)), "--out", folder, *opts
        )
        return self.read(folder)

    def read(self, folder):
        case = json.loads((folder / "case.json").read_text("utf-8"))
        records = [
            json.loads(line) for line in (folder / "evidence.jsonl").read_text("utf-8").splitlines()
        ]
        return case, records

    def test_packaged_demo_repeat_file_build_and_references(self):
        a, b, c = [self.root / i for i in ("a", "b", "c")]
        self.run_cli("demo", "--out", a)
        self.run_cli("demo", "--out", b)
        opts = []
        for name, filename in INPUTS.items():
            opts.extend(["--" + name.replace("_", "-"), FIXTURES / "main" / filename])
        self.run_cli("build", "--alert", FIXTURES / "main/alert.json", "--out", c, *opts)
        for name in (*PAYLOAD, "manifest.json"):
            self.assertEqual((a / name).read_bytes(), (b / name).read_bytes())
            self.assertEqual((a / name).read_bytes(), (c / name).read_bytes())
        case, evidence = self.read(a)
        for k in ("alert", "zeek_conn", "zeek_dns", "suricata"):
            self.assertEqual(case["sources"][k]["selected"], 1, k)
        conn_state = case["sources"]["zeek_conn"]
        self.assertEqual(
            conn_state["excluded"], {"destination.ip mismatch": 1, "outside alert window": 1}
        )
        self.assertIn("dns_answer", [r["kind"] for r in case["correlations"]])
        reports = [r["fields"] for r in evidence if r["source"] == "ioc_report"]
        self.assertTrue(
            any(
                r["ioc"] == "example.com" and r["mode"] == "demo" and r["verdict"] == "SUSPICIOUS"
                for r in reports
            )
        )
        self.assertTrue(all(info["invalid"] == 0 for info in case["sources"].values()))
        ids = {r["evidence_id"] for r in evidence}
        for link in case["correlations"]:
            self.assertLessEqual({link["from"], link["to"]}, ids)
        for r in evidence:
            raw = (FIXTURES / "main" / r["ref"]["file"]).read_text("utf-8").splitlines()
            self.assertTrue(raw[r["ref"]["line"] - 1].strip())
        with (a / "timeline.csv").open(encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f))
        times = [stamp(r["timestamp_utc"]) for r in rows]
        self.assertEqual(len(rows), 4)
        self.assertEqual(times, sorted(times))
        self.assertTrue({r["evidence_id"] for r in rows} <= ids)
        self.run_cli("verify", a)
        self.assertIn("already exists", self.run_cli("demo", "--out", a, expected=1))

    def test_ssh_candidate_and_no_ioc(self):
        folder = self.root / "ssh"
        self.run_cli(
            "build",
            "--alert",
            FIXTURES / "ssh/alert.json",
            "--zeek-conn",
            FIXTURES / "ssh/conn.log",
            "--out",
            folder,
        )
        case, _ = self.read(folder)
        self.assertEqual(case["alert"]["count"], 11)
        self.assertTrue(case["alert"]["representative_sample"])
        link = case["correlations"][0]
        self.assertEqual(link["kind"], "candidate")
        self.assertIn("alert.sample.destination.ip", link["missing"])
        self.assertIn("alert.sample.source.port = id.orig_p", link["matched"])
        self.assertEqual(case["sources"]["ioc_report"]["state"], "missing")
        self.assertTrue(all(i["state"] == "no_result" for i in case["indicators"]))

    def test_raw_precision_timezone_boundaries_tuple_and_malformed_line(self):
        base = stamp(BASE["@timestamp"])
        self.assertEqual(base, stamp(CONN["ts"]))
        self.assertEqual(stamp("1793966400.123456789"), base)
        rows = []
        for offset in (-300 * NS, 300 * NS, 300 * NS + 1):
            s, n = divmod(base + offset, NS)
            rows.append(json.dumps(CONN).replace(json.dumps(CONN["ts"]), f"{s}.{n:09}"))
        for key, val in (
            ("id.orig_h", "192.0.2.5"),
            ("id.resp_h", "2001:db8::1"),
            ("id.resp_p", 80),
            ("id.orig_p", 42001),
            ("proto", "udp"),
        ):
            rows.append(json.dumps({**CONN, key: val}))
        rows.extend(["broken", "[]", json.dumps({**CONN, "ts": None})])
        case, records = self.build(zeek_conn=self.file("conn.log", "\n".join(rows)))
        src = case["sources"]["zeek_conn"]
        self.assertEqual((src["selected"], src["invalid"], src["state"]), (2, 3, "partial"))
        self.assertEqual(sum(src["excluded"].values()), 6)
        self.assertIn("line 9", src["warnings"][0])
        self.assertTrue(any(r.get("timestamp_original", "").endswith(".123456789") for r in records))
        self.assertEqual(utc(stamp("1969-12-31T23:59:59.9Z")), "1969-12-31T23:59:59.9Z")

    def test_uid_client_and_chronology(self):
        dns = {
            **CONN,
            "query": "example.com",
            "id.resp_h": "192.0.2.53",
            "id.resp_p": 53,
            "proto": "udp",
        }
        rows = [
            {**CONN, "query": "example.com"},
            {**dns, "uid": "C2", "answers": ["192.0.2.5"]},
            {**dns, "uid": "C3", "ts": utc(stamp(CONN["ts"]) + 1), "answers": ["192.0.2.5"]},
            {**dns, "id.orig_h": "192.0.2.9"},
        ]
        case, _ = self.build(
            zeek_conn=self.file("conn.log", json.dumps(CONN)),
            zeek_dns=self.file("dns.log", "\n".join(map(json.dumps, rows))),
        )
        self.assertCountEqual(
            [link["kind"] for link in case["correlations"]],
            ["role_match", "dns_uid", "dns_answer", "dns_client_time"],
        )
        self.assertEqual(case["sources"]["zeek_dns"]["selected"], 3)

    def test_fallback_for_missing_and_invalid_anchor(self):
        for i, raw in enumerate((None, "2026-11-06T12:00:00")):
            doc = {
                **ALERT,
                "alert": {**ALERT["alert"], "sample": {} if raw is None else {"@timestamp": raw}},
            }
            case, _ = self.build(str(i), doc)
            self.assertEqual(case["window"]["anchor_utc"], ALERT["@timestamp"])
            self.assertIn("fallback", (self.root / str(i) / "summary.md").read_text("utf-8"))
            self.assertIn("missing" if raw is None else "invalid", case["window"]["fallback_reason"])

    def test_destination_only_hits_and_duplicate_indexed_identity(self):
        doc = {
            **ALERT,
            "alert": {
                **ALERT["alert"],
                "sample": {
                    "@timestamp": BASE["@timestamp"],
                    "source.ip": "",
                    "destination.ip": "192.0.2.5",
                },
            },
        }
        hit = {
            "_index": "zeek-day",
            "_id": "saved-hit",
            "_source": {
                "@timestamp": CONN["ts"],
                "ts": CONN["ts"],
                "log_source_file": "/logs/zeek/conn.log",
                "id": {"orig_h": "2001:db8::1", "resp_h": "192.0.2.5"},
                "uid": "C1",
            },
        }
        case, records = self.build(
            alert=doc, zeek_conn=self.file("conn.log", "\n".join([json.dumps(hit)] * 2))
        )
        self.assertEqual(case["sources"]["zeek_conn"]["excluded"], {"duplicate source identity": 1})
        link = case["correlations"][0]
        self.assertEqual(link["kind"], "candidate")
        self.assertEqual(link["matched"], ["alert.sample.destination.ip = id.resp_h"])
        evidence = next(r for r in records if r["source"] == "zeek_conn")
        self.assertEqual(evidence["ref"]["_id"], "saved-hit")
        self.assertEqual(evidence["ref"]["line"], 1)

    def test_alert_identity_raw_and_hit(self):
        a, _ = self.build("a")
        b, _ = self.build("b", {**ALERT, "@timestamp": "2026-11-06T12:16:00Z"})
        self.assertNotEqual(a["case_id"], b["case_id"])
        hit = {"_index": "alerts-2026.11.06", "_id": "unique", "_source": ALERT}
        c, _ = self.build("c", hit)
        d, _ = self.build("d", {**hit, "_source": {**ALERT, "@timestamp": "2026-11-06T12:16:00Z"}})
        self.assertEqual(c["case_id"], d["case_id"])
        self.assertEqual(c["alert"]["ref"]["_id"], "unique")

    def test_ioc_states_provenance_and_redaction(self):
        row = {
            "ioc": "2001:0DB8:0::1",
            "type": "IPv6",
            "verdict": "UNKNOWN",
            "mode": "live",
            "virustotal": {"status": "request_error", "message": "PRIVATE"},
            "abuseipdb": {"status": "not_found"},
        }
        rows = [
            row,
            {**row, "verdict": "CLEAN", "mode": "demo", "abuseipdb": {"status": "ok"}},
            {**row, "ioc": None, "note": "PRIVATE"},
            {**row, "type": "IPv4"},
        ]
        case, records = self.build(ioc_report=self.file("iocs.json", json.dumps(rows, indent=2)))
        reports = [r for r in records if r["source"] == "ioc_report"]
        self.assertEqual(case["sources"]["ioc_report"]["invalid"], 1)
        self.assertEqual({r["fields"]["state"] for r in reports}, {"unknown", "verdict", "withheld"})
        self.assertTrue(all(r["fields"]["provider_errors"] == ["virustotal"] for r in reports))
        self.assertTrue(any(i["state"] == "no_result" for i in case["indicators"]))
        self.assertEqual({r["fields"]["mode"] for r in reports}, {"live", "demo"})
        hidden = next(r for r in reports if r["fields"]["ioc"] is None)
        self.assertEqual(hidden["observations"], [])
        self.assertNotIn("PRIVATE", json.dumps(records))
        self.assertEqual(
            (self.root / "iocs.json").read_text().splitlines()[hidden["ref"]["line"] - 1].strip(), "{"
        )

    def test_optional_input_states_invalid_alert_and_publication_failure(self):
        case, _ = self.build(
            zeek_conn=self.root / "absent",
            zeek_dns=self.file("empty.log", ""),
            ioc_report=self.file("export.json", "{"),
        )
        self.assertEqual(
            [case["sources"][k]["state"] for k in INPUTS], ["unavailable", "empty", "missing", "invalid"]
        )
        target = self.root / "failed"
        for i, raw in enumerate(
            (
                "{",
                "[]",
                '{"alert":{}}',
                json.dumps({**ALERT, "alert": {**ALERT["alert"], "sample": {"source.ip": "bad"}}}),
            )
        ):
            self.assertIn(
                "alert",
                self.run_cli(
                    "build", "--alert", self.file(f"bad{i}.json", raw), "--out", target, expected=1
                ),
            )
            self.assertFalse(target.exists())
        with patch("incident_bundle.bundle.dump", side_effect=OSError("out of space")):
            self.run_cli("demo", "--out", target, expected=1)
        self.assertFalse(target.exists())
        self.assertFalse(list(self.root.glob(".incident-bundle-*")))

    def test_manifest_missing_changed_and_path_substitution(self):
        target = self.root / "demo"
        self.run_cli("demo", "--out", target)
        copy = self.root / "copy"
        shutil.copytree(target, copy)
        (copy / "summary.md").write_text("tampered", "utf-8")
        self.assertIn("SHA-256 mismatch", self.run_cli("verify", copy, expected=1))
        (target / "timeline.csv").unlink()
        self.assertIn("timeline.csv", self.run_cli("verify", target, expected=1))
        manifest = json.loads((copy / "manifest.json").read_text())
        manifest["files"]["../outside"] = manifest["files"].pop("summary.md")
        (copy / "manifest.json").write_text(json.dumps(manifest))
        self.assertIn("four expected", self.run_cli("verify", copy, expected=1))

    def test_formula_cells_and_allowlist(self):
        for value in (" =1", "\tcmd", "\rrow", "+SUM(1)", "-2", "@name"):
            self.assertEqual(cell(value), "'" + value)
        eve = {
            "timestamp": CONN["ts"],
            "src_ip": "2001:db8::1",
            "dest_ip": "192.0.2.5",
            "event_type": "=2+2",
            "payload": "DO_NOT_EXPORT",
            "alert": {"signature_id": 7, "secret": "DO_NOT_EXPORT"},
        }
        self.build(suricata=self.file("eve.json", json.dumps(eve)))
        self.assertIn("'=2+2", (self.root / "case/timeline.csv").read_text())
        self.assertNotIn("DO_NOT_EXPORT", (self.root / "case/evidence.jsonl").read_text())

    def test_competing_publishers_leave_one_verifiable_bundle(self):
        out = self.root / "contested"
        cmd = [sys.executable, "-m", "incident_bundle", "demo", "--out", str(out)]
        with ThreadPoolExecutor(2) as pool:
            attempts = [pool.submit(subprocess.run, cmd, capture_output=True) for _ in range(2)]
        self.assertCountEqual([f.result().returncode for f in attempts], [0, 1])
        self.run_cli("verify", out)
        self.assertFalse(list(self.root.glob(".incident-bundle-*")))

    def test_bad_dns_answers_do_not_discard_other_rows(self):
        dns = {**CONN, "uid": "dns", "query": "example.com"}
        path = self.file(
            "dns.log",
            "\n".join(json.dumps({**dns, "answers": a}) for a in ("wrong shape", ["192.0.2.5"])),
        )
        case, _ = self.build(zeek_conn=self.file("conn.log", json.dumps(CONN)), zeek_dns=path)
        source = case["sources"]["zeek_dns"]
        self.assertEqual((source["state"], source["invalid"], source["selected"]), ("partial", 1, 1))
