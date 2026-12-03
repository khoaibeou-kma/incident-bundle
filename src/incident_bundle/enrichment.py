"""Attach typed IOC export rows while keeping withheld indicators unassigned."""

import ipaddress
import json
import re
from collections import defaultdict
from pathlib import Path

from .data import digest, exclude, identity, ip, warning

PROVIDERS = ("virustotal", "abuseipdb")
FAILURES = {"request_error", "auth_error", "http_error", "invalid_response", "rate_limited"}
KINDS = {k.lower(): k for k in ("IPv4", "IPv6", "domain", "MD5", "SHA1", "SHA256")}


def indicator(kind, value):
    if not isinstance(value, str) or not isinstance(kind, str):
        raise ValueError("expected a typed text indicator")
    kind = KINDS.get(kind.lower())
    value = value.strip().lower()
    if kind in ("IPv4", "IPv6"):
        value = ip(value)
        if kind != f"IPv{ipaddress.ip_address(value).version}":
            raise ValueError("address family differs from IOC type")
    elif kind == "domain":
        value = value.removesuffix(".")
        if (
            len(value) > 253
            or "." not in value
            or not all(
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in value.split(".")
            )
        ):
            raise ValueError("invalid domain indicator")
    elif kind in ("MD5", "SHA1", "SHA256"):
        if not re.fullmatch("[a-f0-9]{%d}" % {"MD5": 32, "SHA1": 40, "SHA256": 64}[kind], value):
            raise ValueError("invalid digest length or encoding")
    else:
        raise ValueError("unknown IOC type")
    return kind, value


def observed(evidence):
    refs = defaultdict(set)
    for record in evidence:
        fields = record["fields"]
        sample = fields["sample"] if record["source"] == "alert" else record.get("endpoints", {})
        values = [("domain", sample.get("dns.question.name")), ("domain", fields.get("query"))]
        values.extend((k, sample.get("file.hash." + k.lower())) for k in ("MD5", "SHA1", "SHA256"))
        ips = [sample.get(role) for role in ("source.ip", "destination.ip")] + fields.get("answers", [])
        for value in ips:
            try:
                addr = ip(value)
                values.append((f"IPv{ipaddress.ip_address(addr).version}", addr))
            except ValueError:
                pass
        for kind, value in values:
            try:
                refs[indicator(kind, value)].add(record["evidence_id"])
            except ValueError:
                pass
    return refs


def array_rows(path):
    raw = Path(path).read_text("utf-8-sig")
    if not raw.strip():
        return
    if not isinstance(json.loads(raw), list):
        raise ValueError("expected an ioc-enricher JSON array")
    # The export is a single array, often pretty-printed. Preserve physical row locations.
    decoder = json.JSONDecoder()
    pos, line, idx = raw.index("[") + 1, 1, 0
    line += raw.count("\n", 0, pos)
    while True:
        start = pos
        while raw[pos].isspace() or raw[pos] == ",":
            pos += 1
        line += raw.count("\n", start, pos)
        if raw[pos] == "]":
            break
        row, end = decoder.raw_decode(raw, pos)
        yield row, {"file": Path(path).name, "line": line, "pointer": f"/{idx}"}
        line += raw.count("\n", pos, end)
        pos, idx = end, idx + 1


def export_fields(row):
    if not isinstance(row, dict) or "ioc" not in row:
        raise ValueError("expected an export row with ioc")
    if row.get("mode") not in ("demo", "live") or row.get("verdict") not in (
        "CLEAN",
        "SUSPICIOUS",
        "MALICIOUS",
        "UNKNOWN",
    ):
        raise ValueError("invalid mode or verdict")
    providers = {}
    scores = {}
    allowed = {
        "virustotal": ("malicious", "suspicious", "harmless", "reputation"),
        "abuseipdb": ("abuseConfidenceScore", "totalReports"),
    }
    for name in PROVIDERS:
        provider = row.get(name)
        if not isinstance(provider, dict) or not isinstance(provider.get("status"), str):
            raise ValueError(f"missing {name}.status")
        providers[name] = provider["status"]
        data = provider.get("data", {})
        if not isinstance(data, dict):
            raise ValueError(f"{name}.data must be an object")
        scores[name] = {k: data[k] for k in allowed[name] if type(data.get(k)) is int}
    return {
        "mode": row["mode"],
        "verdict": row["verdict"],
        "verdict_source": "ioc-enricher",
        "providers": providers,
        "provider_data": scores,
        "provider_errors": [k for k, v in providers.items() if v in FAILURES],
    }


def enrich(evidence, path, state):
    refs = observed(evidence)
    results = {key: [] for key in refs}
    withheld = []
    if path is not None:
        try:
            for row, ref in array_rows(path):
                state["records"] += 1
                try:
                    fields = export_fields(row)
                    key = None if row["ioc"] is None else indicator(row.get("type"), row["ioc"])
                except ValueError as exc:
                    state["invalid"] += 1
                    warning(state, f"{ref['file']} line {ref['line']}: {exc}")
                    continue
                eid = "ioc-" + digest(identity(ref))[:20]
                if key is None:
                    fields.update(
                        ioc=None, type=row.get("type") if row.get("type") in KINDS.values() else None
                    )
                    fields["state"] = "withheld"
                    withheld.append(eid)
                elif key in refs:
                    fields.update(type=key[0], ioc=key[1])
                    fields["state"] = "unknown" if fields["verdict"] == "UNKNOWN" else "verdict"
                    results[key].append(eid)
                else:
                    exclude(state, "IOC not observed in selected evidence", ref)
                    continue
                evidence.append(
                    {
                        "evidence_id": eid,
                        "source": "ioc_report",
                        "event_type": "ioc.export",
                        "ref": ref,
                        "fields": fields,
                        "observations": sorted(refs[key]) if key else [],
                    }
                )
                state["selected"] += 1
            if not state["records"]:
                warning(state, "IOC export is empty.", "empty")
        except OSError as exc:
            warning(state, f"Cannot read IOC export: {exc.strerror}", "unavailable")
        except (ValueError, UnicodeError) as exc:
            warning(state, f"Invalid IOC export: {exc}", "invalid")
    return [
        {
            "type": k[0],
            "ioc": k[1],
            "observations": sorted(refs[k]),
            "reports": results[k],
            "state": "reported" if results[k] else "no_result",
        }
        for k in sorted(refs)
    ], withheld
