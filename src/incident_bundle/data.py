"""Input validation, exact timestamps and source accounting."""

import hashlib
import ipaddress
import json
import re
from collections import Counter
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
from pathlib import Path

EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
NS = 1_000_000_000
ISO = re.compile(r"(\d{4}-\d\d-\d\d[Tt ]\d\d:\d\d:\d\d)(?:[.,](\d+))?(Z|z|[+-]\d\d:?\d\d)")
ROLES = ("source.ip", "destination.ip", "source.port", "destination.port", "network.transport")
ZEEK = dict(zip(ROLES, ("id.orig_h", "id.resp_h", "id.orig_p", "id.resp_p", "proto")))
EVE = dict(zip(ROLES, ("src_ip", "dest_ip", "src_port", "dest_port", "proto")))
EXTRA = {
    "zeek_conn": ("uid", "service", "conn_state"),
    "zeek_dns": ("uid", "query", "answers", "qtype_name", "rcode_name"),
    "suricata": ("event_type", "flow_id", "alert.signature_id", "alert.signature"),
}
SAMPLE = (
    "event.action",
    "event.dataset",
    "event.outcome",
    "dns.question.name",
    "file.hash.md5",
    "file.hash.sha1",
    "file.hash.sha256",
)


def field(doc, key):
    if key in doc:
        return doc[key]
    value = doc
    for part in key.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(part)
    return value


def pick(doc, keys, lists=()):
    result = {}
    for key in keys:
        value = field(doc, key)
        if key in lists:
            if value is not None and not isinstance(value, list):
                raise ValueError(f"{key} must be an array")
            if value is not None:
                result[key] = [item for item in value if isinstance(item, str)]
        elif type(value) in (str, int):
            result[key] = value
    return result


def digest(value):
    encoded = json.dumps(
        value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False
    )
    return hashlib.sha256(encoded.encode()).hexdigest()


def stamp(value):
    """Return integer Unix nanoseconds without a binary floating-point round trip."""
    raw = str(value)
    match = ISO.fullmatch(raw)
    try:
        if match:
            zone = match[3].upper().replace("Z", "+00:00")
            dt = datetime.fromisoformat(match[1] + zone)
            seconds = dt - EPOCH
            digits = (match[2] or "").rstrip("0")
            if len(digits) > 9:
                raise ValueError
            ns = (seconds.days * 86400 + seconds.seconds) * NS + int(digits.ljust(9, "0"))
        else:
            if not re.fullmatch(r"-?\d{1,12}(?:\.\d{1,9})?(?:[eE][+-]?\d{1,2})?", raw):
                raise ValueError
            number = Decimal(raw) * NS
            ns = int(number)
            if ns != number:
                raise ValueError
        utc(ns)  # Reject dates outside the supported civil calendar.
        return ns
    except (ValueError, OverflowError, InvalidOperation):
        raise ValueError("expected zoned ISO-8601 time or Unix seconds (up to nanoseconds)") from None


def utc(ns):
    seconds, fraction = divmod(ns, NS)
    dt = (EPOCH + timedelta(seconds=seconds)).replace(tzinfo=None).isoformat(timespec="seconds")
    return dt + ("." + f"{fraction:09}".rstrip("0") if fraction else "") + "Z"


def ip(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError("expected an IPv4 or IPv6 address")
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        raise ValueError("expected an IPv4 or IPv6 address") from None


def tuple_fields(doc, mapping):
    result = {}
    for role, key in mapping.items():
        val = field(doc, key)
        if val is None or val == "":
            continue
        try:
            if role.endswith(".ip"):
                result[role] = ip(val)
            elif role.endswith(".port"):
                if not re.fullmatch(r"[0-9]{1,5}", str(val)) or int(val) > 65535:
                    raise ValueError("expected port 0..65535")
                result[role] = int(val)
            elif isinstance(val, str) and val.strip():
                result[role] = val.strip().lower()
            else:
                raise ValueError("expected protocol name")
        except ValueError as exc:
            raise ValueError(f"{key}: {exc}") from None
    return result


def unwrap(obj, ref):
    if not isinstance(obj, dict):
        raise ValueError("expected a JSON object")
    if "_source" not in obj:
        return obj, ref
    if not isinstance(obj["_source"], dict):
        raise ValueError("_source must be an object")
    if all(isinstance(obj.get(k), str) and obj[k] for k in ("_index", "_id")):
        ref = {**ref, "_index": obj["_index"], "_id": obj["_id"]}
    return obj["_source"], ref


def identity(ref):
    if "_index" in ref:
        return [ref["_index"], ref["_id"]]
    return ref


def reject_constant(token):
    raise ValueError(f"invalid JSON constant {token}")


def json_doc(path):
    raw = Path(path).read_text("utf-8-sig")
    start = len(raw) - len(raw.lstrip())
    return json.loads(raw, parse_constant=reject_constant), {
        "file": Path(path).name,
        "line": raw.count("\n", 0, start) + 1,
    }


def alert_record(obj, ref, minutes):
    doc, ref = unwrap(obj, ref)
    rule, alert = doc.get("rule"), doc.get("alert")
    if not isinstance(rule, dict) or not isinstance(rule.get("id"), str) or not rule["id"].strip():
        raise ValueError("alert document requires rule.id")
    if not isinstance(alert, dict) or not isinstance(alert.get("sample"), dict):
        raise ValueError("alert.sample must be an object")
    count = alert.get("count")
    if type(count) is not int or count < 1:
        raise ValueError("alert.count must be a positive integer")
    try:
        detector_ns = stamp(doc.get("@timestamp"))
    except ValueError as exc:
        raise ValueError(f"detector @timestamp: {exc}") from None
    sample = alert["sample"]
    raw = sample.get("@timestamp")
    fallback = None
    try:
        anchor = stamp(raw)
        anchor_field = "alert.sample.@timestamp"
    except ValueError:
        fallback = "Sample timestamp is missing." if raw is None else "Sample timestamp is invalid."
        raw, anchor, anchor_field = doc["@timestamp"], detector_ns, "@timestamp"
    case_id = "case-" + digest(identity(ref) if "_index" in ref else doc)[:24]
    fields = pick(sample, SAMPLE)
    fields.update(tuple_fields(sample, {role: role for role in ROLES}))
    meta = {
        "rule": pick(rule, ("id", "title", "level", "mitre"), ("mitre",)),
        "count": count,
        "representative_sample": count > 1,
        "detector_timestamp": doc["@timestamp"],
        **pick(alert, ("fingerprint",)),
        "sample": fields,
    }
    if "@timestamp" in sample and isinstance(sample["@timestamp"], (str, int, float)):
        meta["sample_timestamp"] = sample["@timestamp"]
    window = {
        "minutes_each_side": minutes,
        "anchor_field": anchor_field,
        "anchor_utc": utc(anchor),
        "fallback_reason": fallback,
        "from_utc": utc(anchor - minutes * 60 * NS),
        "to_utc": utc(anchor + minutes * 60 * NS),
    }
    evidence = {
        "evidence_id": "siem-" + case_id[5:],
        "source": "alert",
        "event_type": "siem.sample",
        "timestamp_utc": utc(anchor),
        "timestamp_original": str(raw),
        "ref": ref,
        "fields": meta,
    }
    return case_id, window, evidence


def status(origin):
    return {
        "origin": origin,
        "state": "ok",
        "records": 0,
        "selected": 0,
        "invalid": 0,
        "excluded": Counter(),
        "exclusion_examples": {},
        "warnings": [],
        "truncated": False,
    }


def warning(source, message, state="partial"):
    source["state"] = state
    if len(source["warnings"]) < 30:
        source["warnings"].append(message)


def exclude(source, reason, ref):
    source["excluded"][reason] += 1
    examples = source["exclusion_examples"].setdefault(reason, [])
    if len(examples) < 3:
        examples.append(ref)


def json_lines(path, source):
    with Path(path).open("rb") as stream:
        for line, raw in enumerate(stream, 1):
            if not raw.strip():
                continue
            source["records"] += 1
            ref = {"file": Path(path).name, "line": line}
            try:
                obj = json.loads(
                    raw.decode("utf-8-sig"), parse_float=Decimal, parse_constant=reject_constant
                )
                yield unwrap(obj, ref)
            except (ValueError, UnicodeError) as exc:
                source["invalid"] += 1
                warning(source, f"{ref['file']} line {line}: {exc}")
