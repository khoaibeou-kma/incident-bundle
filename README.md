# Incident Bundle CLI

When a SIEM alert fires, analysts need to know what network flows, DNS lookups, IDS signatures, and threat-intel verdicts fall within its time window. `incident-bundle` correlates SIEM alerts with Zeek, Suricata, and IOC enrichment records into one deterministic, verifiable five-file evidence package. See [examples/demo/summary.md](examples/demo/summary.md) for a sample report.

```mermaid
flowchart LR
    SIEM["SIEM Alert (OpenSearch / alert.json)"] --> Build["incident-bundle build / demo"]
    Zeek["Zeek JSONL (conn.log, dns.log)"] --> Build
    EVE["Suricata EVE (eve.json)"] --> Build
    IOC["IOC Report (iocs.json)"] --> Build
    Build --> Bundle["Case, evidence, timeline, summary and manifest"]
    Bundle --> Verify["incident-bundle verify"]
```

## Installation

Use Python 3.11 or newer. The installed CLI uses only the standard library. Run the installation commands from the directory containing pyproject.toml.

**Windows PowerShell**

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
$env:Path = (Resolve-Path .\.venv\Scripts).Path + ';' + $env:Path
```

**Linux or WSL**

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
```

## Quickstart (Demo & Fixture Builds)

Run the installed demo in any directory. Choose a new output path for each build.

```text
incident-bundle demo --out demo-output
incident-bundle verify demo-output
```

From the repository root, use the same file-mode commands in PowerShell or a Linux shell.

```text
incident-bundle build --alert src/incident_bundle/fixtures/main/alert.json --zeek-conn src/incident_bundle/fixtures/main/conn.log --zeek-dns src/incident_bundle/fixtures/main/dns.log --suricata src/incident_bundle/fixtures/main/eve.json --ioc-report src/incident_bundle/fixtures/main/iocs.json --out main-output
incident-bundle verify main-output
incident-bundle build --alert src/incident_bundle/fixtures/ssh/alert.json --zeek-conn src/incident_bundle/fixtures/ssh/conn.log --out ssh-output
incident-bundle verify ssh-output
```

In the main case, a DNS answer for `example.com` precedes the TLS connection by 30.125 seconds. The connection and EVE alert agree on both endpoints, ports and TCP. One other connection falls outside the window and another reaches a different destination. The domain verdict is simulated. Follow the evidence IDs into the JSONL ledger and check the original line numbers.

The SSH case represents 11 failed logins. Its sample supplies only a source IP and port. The Zeek flow is a candidate and the case records the missing destination and IOC report.

## Live Lab Mode & Input Exports

Use a read-only SIEM account with `SIEM_USERNAME` and `SIEM_PASSWORD` in the process environment. Set `NSM_USERNAME` and `NSM_PASSWORD` independently if the NSM cluster requires authentication. The CLI verifies TLS with the system trust store or a PEM supplied via `--siem-ca` or `SIEM_CA`.

The default endpoints are `https://127.0.0.1:9200` for SIEM and `http://127.0.0.1:9210` for NSM. Substitute the alert's concrete index, document ID and trusted CA path below. Searches default to 500 hits per stream and a 10-second timeout. Increase the five-minute radius with `--window-minutes 15` for a longer detector lookback. Review totals, truncation and shard warnings in case.json.

```text
incident-bundle build --alert-index alerts-2026.11.01 --alert-id doc-ID --siem-ca /path/to/ca.crt --timeout 10 --limit 500 --window-minutes 5 --out live-output
```

For a stopped lab or pending CA setup, build from saved UTF-8 exports.

- **Alert:** Full OpenSearch hit (`_index`, `_id`, `_source`) or raw `_source` JSON containing an `alert.sample` object.
- **Network logs:** JSON Lines (NDJSON) exports for Zeek `conn.log`, Zeek `dns.log`, and Suricata `eve.json` (no TSV headers).
- **IOCs:** JSON array exported with `ioc-enricher --demo --json iocs.json` (or live `ioc-enricher`).

## Reading a case

| File | Analyst use |
| --- | --- |
| summary.md | Review observations, uncertain links, coverage and follow-up questions. |
| timeline.csv | Sort timed observations in UTC. Each row retains the original timestamp and an evidence ID. |
| evidence.jsonl | Resolve evidence IDs to a file and physical line or to an OpenSearch index and document ID. |
| case.json | Inspect the anchor, window, per-source counts, rejection reasons and typed IOC links. |
| manifest.json | Verify the byte length and SHA-256 of the four payloads. |

The bundle copies allowlisted fields. The IOC export's verdict, mode and provider statuses stay attached to their source row. Withheld values stay unassigned. Review the source records before acting on a reputation verdict.

## Documentation

- [docs/integration.md](docs/integration.md)
- [docs/integration-contract.md](docs/integration-contract.md)
- [docs/live-validation.md](docs/live-validation.md)
