"""Read one SIEM document and bounded NSM result sets over verified HTTP(S)."""

import base64
import http.client
import json
import os
import re
import ssl
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

from .data import EVE, ZEEK, stamp, unwrap, warning


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def request(url, path, service, timeout, ca=None, body=None):
    parts = urlsplit(url)
    if (
        parts.scheme not in ("http", "https")
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
    ):
        raise ValueError(
            f"{service} endpoint requires an HTTP(S) URL without credentials, query or fragment"
        )
    if ca and parts.scheme != "https":
        raise ValueError(f"{service} custom CA requires HTTPS")
    username, password = (os.getenv(f"{service}_{suffix}") for suffix in ("USERNAME", "PASSWORD"))
    if bool(username) != bool(password):
        raise ValueError(f"set both {service}_USERNAME and {service}_PASSWORD")
    headers = {"Accept": "application/json"}
    if username:
        token = base64.b64encode(f"{username}:{password}".encode()).decode()
        headers["Authorization"] = f"Basic {token}"
    if body is not None:
        headers["Content-Type"] = "application/json"
    try:
        handlers = [NoRedirect()]
        if parts.scheme == "https":
            handlers.append(HTTPSHandler(context=ssl.create_default_context(cafile=ca)))
        opener = build_opener(*handlers)
        req = Request(
            url.rstrip("/") + path,
            headers=headers,
            data=json.dumps(body).encode() if body is not None else None,
        )
        with opener.open(req, timeout=timeout) as response:
            result = json.load(response)
    except HTTPError as exc:
        exc.close()
        raise ValueError(f"{service} {path}: HTTP {exc.code}") from None
    except (OSError, URLError, http.client.HTTPException, ValueError) as exc:
        reason = getattr(exc, "reason", exc)
        raise ValueError(f"{service} {path}: {type(reason).__name__}: {reason}") from None
    if not isinstance(result, dict):
        raise ValueError(f"{service} {path}: expected JSON object")
    return result


def fetch_alert(args):
    if not re.fullmatch(r"alerts-[a-z0-9._-]+", args.alert_index):
        raise ValueError("--alert-index must name one concrete alerts-* index")
    if not args.alert_id or args.alert_id in (".", ".."):
        raise ValueError("--alert-id requires one document ID")
    path = f"/{args.alert_index}/_doc/{quote(args.alert_id, safe='')}"
    hit = request(args.siem_url, path, "SIEM", args.timeout, args.siem_ca)
    if hit.get("_index") != args.alert_index or hit.get("_id") != args.alert_id or "_source" not in hit:
        raise ValueError("SIEM returned an incomplete or different alert hit")
    return hit


def query(name, sample, clients, window, limit):
    # Lab mappings use millisecond dates. Widen transport bounds, then apply the exact local window.
    bounds = {
        "gte": stamp(window["from_utc"]) // 1_000_000,
        "lte": -(-stamp(window["to_utc"]) // 1_000_000),
        "format": "epoch_millis",
    }
    filters = [{"range": {"@timestamp": bounds}}]
    if name != "suricata":
        filename = "dns.log" if name == "zeek_dns" else "conn.log"
        filters.append(
            {
                "bool": {
                    "should": [
                        {"term": {"log_source_file": filename}},
                        {"wildcard": {"log_source_file": "*/" + filename}},
                    ],
                    "minimum_should_match": 1,
                }
            }
        )
    if name == "zeek_dns":
        if not clients:
            return None
        filters.append({"terms": {"id.orig_h": clients}})
    else:
        mapping = EVE if name == "suricata" else ZEEK
        terms = [
            {"term": {mapping[key]: sample[key]}}
            for key in ("source.ip", "destination.ip")
            if key in sample
        ]
        if not terms:
            return None
        filters.extend(terms)
    return {
        "size": limit,
        "track_total_hits": True,
        "sort": [{"@timestamp": "asc"}, {"_index": "asc"}, {"_doc": "asc"}],
        "query": {"bool": {"filter": filters}},
    }


def search_rows(args, name, sample, window, clients, state):
    body = query(name, sample, clients, window, args.limit)
    if body is None:
        warning(
            state,
            "No validated client pivot." if name == "zeek_dns" else "Alert has no validated IP.",
            "skipped",
        )
        return
    path = "/" + ("suricata-*" if name == "suricata" else "zeek-*") + "/_search"
    try:
        reply = request(args.nsm_url, path, "NSM", args.timeout, body=body)
        if reply.get("_shards", {}).get("total") == 0:
            raise ValueError("no matching index shards")
        if reply.get("timed_out") or reply.get("_shards", {}).get("failed", 0):
            warning(state, "OpenSearch timed out or reported failed shards. Coverage is partial.")
        result = reply["hits"]
        hits, total = result["hits"], result["total"]
        if isinstance(total, int):
            total = {"value": total, "relation": "eq"}
        if (
            not isinstance(hits, list)
            or not isinstance(total, dict)
            or type(total.get("value")) is not int
            or total.get("relation") not in ("eq", "gte")
        ):
            raise ValueError("malformed hits or total")
        state.update(query_total=total, limit=args.limit)
        if (
            total["value"] > min(len(hits), args.limit)
            or total["relation"] == "gte"
            or len(hits) > args.limit
        ):
            state["truncated"] = True
            warning(state, f"Search truncated or incomplete at limit {args.limit}.")
        for hit in hits[: args.limit]:
            state["records"] += 1
            try:
                doc, ref = unwrap(hit, {})
                if "_index" not in ref:
                    raise ValueError("hit lacks _source, _index or _id")
                yield doc, ref
            except ValueError as exc:
                state["invalid"] += 1
                warning(state, f"Hit {state['records']}: {exc}")
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        warning(state, f"NSM {name} unavailable: {exc}", "unavailable")
