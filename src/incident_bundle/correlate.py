"""Role-aware flow matches and separately attributed DNS context."""

from collections import defaultdict
from pathlib import Path

from .data import (
    EVE,
    EXTRA,
    NS,
    ROLES,
    ZEEK,
    digest,
    exclude,
    identity,
    ip,
    pick,
    stamp,
    tuple_fields,
    utc,
    warning,
)


def event(doc, ref, source):
    mapping = EVE if source == "suricata" else ZEEK
    native_time = "timestamp" if source == "suricata" else "ts"
    time_key = next(
        (key for key in ("@timestamp", native_time) if doc.get(key) is not None),
        None,
    )
    if time_key is None:
        raise ValueError("missing event timestamp")
    raw = doc[time_key]
    ns = stamp(str(raw).replace("%3a", ":"))
    roles = tuple_fields(doc, mapping)
    if not any(key in roles for key in ("source.ip", "destination.ip")):
        raise ValueError("missing both network endpoints")
    fields = pick(doc, (*mapping.values(), *EXTRA[source]), ("answers",))
    kind = {"zeek_dns": "zeek.dns", "zeek_conn": "zeek.conn"}.get(source)
    if source == "suricata":
        if not isinstance(doc.get("event_type"), str) or not doc["event_type"]:
            raise ValueError("missing EVE event_type")
        kind = doc["event_type"]
    elif doc.get("log_source_file") and Path(str(doc["log_source_file"]).replace("\\", "/")).name != (
        "conn.log" if source == "zeek_conn" else "dns.log"
    ):
        raise ValueError("log_source_file disagrees with input stream")
    elif source == "zeek_dns" and not isinstance(fields.get("query"), str):
        raise ValueError("missing DNS query")
    evidence_id = source + "-" + digest([source, identity(ref)])[:20]
    return ns, {
        "source": source,
        "evidence_id": evidence_id,
        "event_type": kind,
        "fields": fields,
        "timestamp_original": str(doc[native_time]) if doc.get(native_time) is not None else str(raw),
        "timestamp_original_field": native_time if doc.get(native_time) is not None else time_key,
        "timestamp_field": time_key,
        "timestamp_utc": utc(ns),
        "ref": ref,
        "endpoints": roles,
    }


def flow_link(record, alert):
    roles = record["endpoints"]
    sample = alert["fields"]["sample"]
    mapping = EVE if record["source"] == "suricata" else ZEEK
    matched, missing = [], []
    ips = [role for role in ROLES[:2] if role in sample]
    if not ips:
        return None, "no alert IP for comparison"
    for role in ROLES:
        if role not in sample:
            missing.append(f"alert.sample.{role}")
        if role not in roles:
            missing.append(f"{record['source']}.{mapping[role]}")
        if role in ips and role not in roles:
            return None, f"missing required {mapping[role]}"
        if role in sample and role in roles:
            if roles[role] != sample[role]:
                return None, f"{role} mismatch"
            matched.append(f"alert.sample.{role} = {mapping[role]}")
    return {
        "to": alert["evidence_id"],
        "kind": "role_match" if len(ips) == 2 else "candidate",
        "matched": matched,
        "missing": missing,
        "basis": "Inside inclusive alert window with matching available tuple fields.",
    }, None


def dns_links(record, ns, pivots, radius):
    fields = record["fields"]
    answers = set()
    for value in fields.get("answers", []):
        try:
            answers.add(ip(value))
        except ValueError:
            pass  # CNAME and other non-address answers cannot substantiate an IP pivot.
    for time, conn in pivots.get(record["endpoints"].get("source.ip"), ()):
        if abs(ns - time) > radius:
            continue
        zeek = conn["source"] == "zeek_conn"
        matched = ["zeek_dns.id.orig_h = " + ("zeek_conn.id.orig_h" if zeek else "suricata.src_ip")]
        kind, basis = (
            "dns_client_time",
            "Client and time only. Check whether this lookup served the flow.",
        )
        shared_uid = zeek and fields.get("uid") and fields["uid"] == conn["fields"].get("uid")
        if shared_uid and all(
            conn["endpoints"].get(key, value) == value for key, value in record["endpoints"].items()
        ):
            matched.append("zeek_dns.uid = zeek_conn.uid")
            kind, basis = "dns_uid", "Shared Zeek UID identifies the lookup on this connection."
        elif shared_uid:
            basis = "Client and time agree. The repeated UID conflicts with the observed flow tuple."
        elif ns <= time and conn["endpoints"].get("destination.ip") in answers:
            matched.append(
                "zeek_dns.answers contains " + ("zeek_conn.id.resp_h" if zeek else "suricata.dest_ip")
            )
            kind, basis = "dns_answer", "Lookup preceded or coincided with a flow to a returned address."
        yield {
            "to": conn["evidence_id"],
            "kind": kind,
            "matched": matched,
            "missing": [],
            "delta_ns": time - ns,
            "basis": basis,
        }


def network_evidence(alert, window, sources, rows):
    lower, upper = stamp(window["from_utc"]), stamp(window["to_utc"])
    radius = window["minutes_each_side"] * 60 * NS
    evidence, pivots = [], defaultdict(list)
    seen = set()
    for name in ("zeek_conn", "suricata", "zeek_dns"):
        state = sources[name]
        # DNS's responder is usually a resolver. Search by observed client independently.
        clients = sorted(pivots)
        for doc, ref in rows(name, clients):
            try:
                ns, record = event(doc, ref, name)
            except (ValueError, OverflowError) as exc:
                state["invalid"] += 1
                warning(state, f"{ref}: {exc}")
                continue
            if not lower <= ns <= upper:
                exclude(state, "outside alert window", ref)
                continue
            if name == "zeek_dns":
                links = list(dns_links(record, ns, pivots, radius))
                if not links:
                    exclude(state, "no selected connection with same client within time window", ref)
                    continue
            else:
                link, reason = flow_link(record, alert)
                if reason:
                    exclude(state, reason, ref)
                    continue
                links = [link]
            if record["evidence_id"] in seen:
                exclude(state, "duplicate source identity", ref)
                continue
            seen.add(record["evidence_id"])
            record["links"] = sorted(links, key=lambda link: link["to"])
            state["selected"] += 1
            evidence.append(record)
            if name == "zeek_conn" or (name == "suricata" and record["event_type"] == "flow"):
                client = record["endpoints"].get("source.ip")
                if client:
                    pivots[client].append((ns, record))
        if state["state"] == "ok" and not state["records"]:
            warning(
                state,
                "No records returned." if state["origin"] == "opensearch" else "Input is empty.",
                "empty",
            )
    return evidence
