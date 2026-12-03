"""Render the four case files, publish them together, and verify their manifest."""

import csv
import ctypes
import hashlib
import html
import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

from .data import stamp

PAYLOAD = ("case.json", "evidence.jsonl", "summary.md", "timeline.csv")
VERSION = "1.0"


def md(value):
    plain = " ".join(str(value).split())
    return re.sub(r"([\\\x60*_\[\]#|~])", r"\\\1", html.escape(plain, quote=False))


def cell(value):
    value = str(value)
    if value.startswith(("\t", "\r", "\n")) or value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def describe_tuple(roles):
    ends = []
    for role in ("source", "destination"):
        host = roles.get(role + ".ip", "missing")
        port = roles.get(role + ".port")
        if port is not None:
            host = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        ends.append(host)
    return md(" → ".join(ends) + " (" + roles.get("network.transport", "transport unknown") + ")")


def summary(case, evidence):
    meta, window = case["alert"], case["window"]
    alert = next(r for r in evidence if r["source"] == "alert")
    rule = meta["rule"]
    lines = [
        f"# Triage report · {case['case_id']}",
        "",
        "## Observations",
        "",
        f"- The detector recorded **{md(rule.get('title', rule['id']))}** at "
        f"{md(meta['detector_timestamp'])} ({alert['evidence_id']}). Rule count **{meta['count']}**.",
    ]
    if meta["representative_sample"]:
        lines.append(
            "- The sample represents one event from the aggregate. Other member events are absent."
        )
    lines.append(
        f"- Window **{window['from_utc']} through {window['to_utc']}**, centered on "
        f"{window['anchor_field']} at {window['anchor_utc']}."
    )
    if window["fallback_reason"]:
        lines.append(f"- **Detector-time fallback.** {window['fallback_reason']}")
    roles = meta["sample"]
    lines.append(f"- Sample endpoints {describe_tuple(roles)}.")
    lines.extend(["", "## Network links to verify", ""])
    for rec in evidence:
        links = rec.get("links", [])
        if not links:
            continue
        fields = rec["fields"]
        details = ", ".join(
            f"{k}={', '.join(v) if isinstance(v, list) else v}"
            for k, v in fields.items()
            if k in ("uid", "query", "answers", "flow_id", "alert.signature_id", "alert.signature")
        )
        lines.append(
            f"- **{md(rec['source'])}** at {rec['timestamp_utc']} ({rec['evidence_id']}). "
            f"{describe_tuple(rec['endpoints'])}. " + md(details)
        )
        for link in links:
            lines.append(
                f"  - **{md(link['kind'])}** → {link['to']}. {link['basis']} "
                f"Matched {md(', '.join(link['matched']))}."
            )
            if link["missing"]:
                lines.append("    Missing " + md(", ".join(link["missing"])) + ".")
    if not case["correlations"]:
        lines.append("No network records met the available correlation rules.")
    lines.extend(["", "## IOC context", ""])
    by_id = {r["evidence_id"]: r for r in evidence}
    for item in case["indicators"]:
        indicator = f"{md(item['type'])} **{md(item['ioc'])}**"
        observations = ", ".join(item["observations"])
        if not item["reports"]:
            lines.append(f"- {indicator} has no imported result. Observed in {observations}.")
        for eid in item["reports"]:
            report = by_id[eid]["fields"]
            providers = ", ".join(f"{p}={s}" for p, s in report["providers"].items())
            lines.append(
                f"- {indicator} · **{report['verdict']}** ({report['mode']}, ioc-enricher, "
                f"{eid}). {md(providers)}. Observed in {observations}."
            )
    for eid in case["withheld_reports"]:
        lines.append(f"- The exporter withheld the IOC ({eid}). It remains unassigned.")
    if not case["indicators"] and not case["withheld_reports"]:
        lines.append("No supported indicators were visible in the selected evidence.")
    lines.extend(
        [
            "",
            "## Source coverage and gaps",
            "",
            "| Source | State | Read | Retained | Invalid |",
            "| --- | --- | ---: | ---: | ---: |",
        ]
    )
    for name, info in case["sources"].items():
        lines.append(
            f"| {name} | {info['state']} | {info['records']} | {info['selected']} | {info['invalid']} |"
        )
    lines.append("")
    for name, info in case["sources"].items():
        for msg in info["warnings"]:
            lines.append(f"- {md(name)} · {md(msg)}")
        for why, count in sorted(info["excluded"].items()):
            places = []
            for ref in info["exclusion_examples"][why]:
                places.append(
                    f"{ref['_index']}/{ref['_id']}"
                    if "_index" in ref
                    else f"{ref['file']} line {ref['line']}"
                )
            lines.append(f"- {md(name)} excluded {count} for {md(why)} ({md(', '.join(places))}).")
    lines.extend(["", "## Investigation questions", ""])
    if not all(k in roles for k in ("source.ip", "destination.ip")):
        lines.append(
            "- Which endpoint or host log can supply the missing IP and confirm the candidate flow?"
        )
    if meta["representative_sample"]:
        lines.append("- Do the remaining events in the detector lookback share this sample's tuple?")
    if any(r["source"] == "zeek_dns" for r in evidence):
        lines.append(
            "- Can resolver or endpoint telemetry tie the lookup to the process that opened the flow?"
        )
    lines.append(
        "- Which host or application record independently confirms the activity at the sample time?"
    )
    lines.extend(
        ["", "Use evidence IDs to locate the source lines or indexed documents in evidence.jsonl."]
    )
    return "\n".join(lines) + "\n"


def dump(path, obj):
    path.write_text(
        json.dumps(obj, ensure_ascii=True, indent=2, sort_keys=True, allow_nan=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def checksum(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"missing or non-regular file: {path.name}")
    with path.open("rb") as stream:
        return {
            "size": os.fstat(stream.fileno()).st_size,
            "sha256": hashlib.file_digest(stream, "sha256").hexdigest(),
        }


def write_files(folder, case, evidence):
    dump(folder / "case.json", case)
    (folder / "summary.md").write_text(summary(case, evidence), encoding="utf-8", newline="\n")
    timed = sorted(
        (r for r in evidence if "timestamp_utc" in r),
        key=lambda r: (stamp(r["timestamp_utc"]), r["evidence_id"]),
    )
    with (folder / "timeline.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream, lineterminator="\r\n")
        cols = (
            "timestamp_utc",
            "timestamp_original",
            "source",
            "event_type",
            "matched_fields",
            "evidence_id",
        )
        writer.writerow(cols)
        for rec in timed:
            matches = sorted({f for link in rec.get("links", []) for f in link["matched"]})
            row = {**rec, "matched_fields": ", ".join(matches)}
            writer.writerow(cell(row[k]) for k in cols)
    with (folder / "evidence.jsonl").open("w", encoding="utf-8", newline="\n") as stream:
        for record in sorted(evidence, key=lambda r: r["evidence_id"]):
            stream.write(json.dumps(record, sort_keys=True, ensure_ascii=True) + "\n")
    dump(
        folder / "manifest.json",
        {"schema_version": VERSION, "files": {n: checksum(folder / n) for n in PAYLOAD}},
    )


def publish(out, case, evidence):
    out.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=".incident-bundle-", dir=out.parent))
    try:
        write_files(stage, case, evidence)
        if sys.platform.startswith("linux"):
            # POSIX rename alone may replace an existing empty directory in a publication race.
            rename = ctypes.CDLL(None, use_errno=True).renameat2
            if rename(-100, os.fsencode(stage), -100, os.fsencode(out), 1):
                err = ctypes.get_errno()
                raise OSError(err, os.strerror(err), str(out))
        else:
            if os.path.lexists(out):
                raise FileExistsError(f"output already exists: {out}")
            stage.rename(out)
    finally:
        if stage.exists():
            shutil.rmtree(stage)


def verify(folder):
    manifest = folder / "manifest.json"
    if manifest.is_symlink() or not manifest.is_file():
        raise ValueError("missing or non-regular manifest.json")
    obj = json.loads(manifest.read_bytes())
    if not isinstance(obj, dict) or obj.get("schema_version") != VERSION:
        raise ValueError("unsupported manifest version")
    files = obj.get("files")
    if not isinstance(files, dict) or set(files) != set(PAYLOAD):
        raise ValueError("manifest must list exactly the four expected case files")
    for name in PAYLOAD:
        expected = files[name]
        if not isinstance(expected, dict) or type(expected.get("size")) is not int:
            raise ValueError(f"invalid manifest entry: {name}")
        actual = checksum(folder / name)
        if actual["sha256"] != expected.get("sha256"):
            raise ValueError(f"SHA-256 mismatch: {name}")
        if actual["size"] != expected["size"]:
            raise ValueError(f"size mismatch: {name}")
