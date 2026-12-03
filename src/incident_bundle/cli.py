"""Command-line entry points for demo, build and verify."""

import argparse
import math
import os
import sys
from pathlib import Path

from .bundle import VERSION, publish, verify
from .correlate import network_evidence
from .data import alert_record, json_doc, json_lines, status, warning
from .enrichment import enrich
from .search import fetch_alert, search_rows

FIXTURES = Path(__file__).parent / "fixtures"
INPUTS = {
    "zeek_conn": "conn.log",
    "zeek_dns": "dns.log",
    "suricata": "eve.json",
    "ioc_report": "iocs.json",
}


def parser():
    root = argparse.ArgumentParser(
        prog="incident-bundle", description="Collect evidence for one SIEM alert."
    )
    sub = root.add_subparsers(dest="command", required=True)
    demo = sub.add_parser("demo", help="build the installed offline training case")
    demo.add_argument("--out", required=True, type=Path)
    build = sub.add_parser("build", help="build from files or read one alert from OpenSearch")
    where = build.add_mutually_exclusive_group(required=True)
    where.add_argument("--alert", type=Path, help="SIEM document or hit")
    where.add_argument("--alert-index", help="concrete SIEM index for a live read")
    build.add_argument("--alert-id")
    for name, filename in INPUTS.items():
        build.add_argument("--" + name.replace("_", "-"), type=Path, help=f"optional {filename}")
    build.add_argument("--out", required=True, type=Path)
    build.add_argument(
        "--window-minutes", type=int, default=5, metavar="N", help="inclusive radius (default 5)"
    )
    build.add_argument(
        "--limit", type=int, default=500, help="max hits per live NSM stream (default 500)"
    )
    build.add_argument("--timeout", type=float, default=10, help="HTTP timeout in seconds (default 10)")
    build.add_argument("--siem-url", default="https://127.0.0.1:9200")
    build.add_argument("--nsm-url", default="http://127.0.0.1:9210")
    build.add_argument("--siem-ca", default=os.getenv("SIEM_CA"), help="trusted SIEM CA in PEM format")
    check = sub.add_parser("verify", help="check the integrity of a bundle")
    check.add_argument("folder", type=Path)
    return root


def build_case(args):
    if os.path.lexists(args.out):
        raise ValueError(f"output already exists: {args.out}")
    live = args.alert_index is not None
    if live != bool(args.alert_id):
        raise ValueError("--alert-index and --alert-id must be used together")
    if live and any((args.zeek_conn, args.zeek_dns, args.suricata)):
        raise ValueError("choose file mode for local NSM inputs, or omit them to search NSM")
    if not 1 <= args.limit <= 10000 or not math.isfinite(args.timeout) or args.timeout <= 0:
        raise ValueError("--limit must be 1..10000 and --timeout must be positive and finite")
    if not 0 <= args.window_minutes <= 525600:
        raise ValueError("--window-minutes must be 0..525600")
    try:
        obj, ref = (fetch_alert(args), {}) if live else json_doc(args.alert)
        cid, window, alert = alert_record(obj, ref, args.window_minutes)
    except (ValueError, OSError, OverflowError) as exc:
        raise ValueError(f"invalid or unavailable alert: {exc}") from None
    states = {
        "alert": {**status("opensearch" if live else args.alert.name), "records": 1, "selected": 1}
    }
    for name in INPUTS:
        path = getattr(args, name)
        remote = live and name != "ioc_report"
        states[name] = status("opensearch" if remote else path.name if path else None)
        if not path and not remote:
            warning(states[name], f"No --{name.replace('_', '-')} supplied.", "missing")

    def rows(name, clients):
        state = states[name]
        if live:
            yield from search_rows(args, name, alert["fields"]["sample"], window, clients, state)
        elif getattr(args, name):
            try:
                yield from json_lines(getattr(args, name), state)
            except OSError as exc:
                warning(state, f"Cannot read {state['origin']}: {exc.strerror}", "unavailable")

    evidence = [alert, *network_evidence(alert, window, states, rows)]
    indicators, withheld = enrich(evidence, args.ioc_report, states["ioc_report"])
    case = {
        "schema_version": VERSION,
        "case_id": cid,
        "alert": {**alert["fields"], "ref": alert["ref"], "evidence_id": alert["evidence_id"]},
        "window": window,
        "sources": states,
        "indicators": indicators,
        "withheld_reports": withheld,
        "correlations": sorted(
            ({"from": r["evidence_id"], **link} for r in evidence for link in r.get("links", [])),
            key=lambda link: (link["from"], link["to"]),
        ),
    }
    publish(args.out, case, evidence)
    return cid


def main(argv=None):
    cli = parser()
    args = cli.parse_args(argv)
    try:
        if args.command == "verify":
            verify(args.folder)
            print(f"Verified 4 files in {args.folder}")
        else:
            if args.command == "demo":
                folder = FIXTURES / "main"
                options = ["build", "--out", str(args.out), "--alert", str(folder / "alert.json")]
                for name, filename in INPUTS.items():
                    options.extend(["--" + name.replace("_", "-"), str(folder / filename)])
                args = cli.parse_args(options)
            cid = build_case(args)
            print(f"Built {cid} in {args.out}")
    except (OSError, ValueError, OverflowError) as exc:
        print(f"incident-bundle: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
