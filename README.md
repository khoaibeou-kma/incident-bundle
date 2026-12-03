# incident-bundle

When a SIEM alert fires, analysts need to know what network flows, DNS lookups, IDS signatures, and threat-intel verdicts fall within its time window. `incident-bundle` correlates SIEM alerts with Zeek, Suricata, and IOC enrichment records into one deterministic, verifiable five-file evidence package. See [examples/demo/summary.md](examples/demo/summary.md) for a sample report.

```mermaid
flowchart LR
    SIEM["SIEM Alert (OpenSearch / alert.json)"] --> Build["incident-bundle build / demo"]
    Zeek["Zeek JSONL (conn.log, dns.log)"] --> Build
    EVE["Suricata EVE (eve.json)"] --> Build
    IOC["IOC Report (iocs.json)"] --> Build
    Build --> Bundle["5-File Bundle + summary.md"]
    Bundle --> Verify["incident-bundle verify"]
```

## Installation

Requires Python 3.11+ with zero runtime dependencies. Install from the repository root inside a virtual environment:

- **Linux / macOS:** `python3 -m venv .venv && . .venv/bin/activate && pip install .`
- **Windows PowerShell:** `python -m venv .venv; .\.venv\Scripts\Activate.ps1; pip install .`

## Quickstart (Demo & Fixture Builds)

Run the offline demo on packaged synthetic fixtures and verify bundle integrity:

```text
incident-bundle demo --out demo-output
incident-bundle verify demo-output
```

Run single-line file builds and verify both the main outbound-TLS and SSH fixtures:

```text
incident-bundle build --alert src/incident_bundle/fixtures/main/alert.json --conn src/incident_bundle/fixtures/main/conn.log --dns src/incident_bundle/fixtures/main/dns.log --eve src/incident_bundle/fixtures/main/eve.json --iocs src/incident_bundle/fixtures/main/iocs.json --out main-output
incident-bundle verify main-output
incident-bundle build --alert src/incident_bundle/fixtures/ssh/alert.json --conn src/incident_bundle/fixtures/ssh/conn.log --out ssh-output
incident-bundle verify ssh-output
```

## Live Lab Mode & Input Exports

Live queries default to `--siem-url https://127.0.0.1:9200` and `--nsm-url http://127.0.0.1:9210`, `--timeout 10`, `--limit 500` per stream, and `--window-minutes 5` (or `--window-minutes 15` for a longer lookback). Export dedicated read-only accounts via `SIEM_USERNAME`, `SIEM_PASSWORD`, `NSM_USERNAME`, and `NSM_PASSWORD` rather than privileged credentials, replacing `doc-ID` with the target hit ID:

```text
incident-bundle build --alert-index alerts-2026.11.01 --alert-id doc-ID --siem-ca /path/to/ca.crt --timeout 10 --limit 500 --window-minutes 5 --out live-output
```

When the lab is unavailable, export local files and run file mode instead:

- **Alert:** Full OpenSearch hit (`_index`, `_id`, `_source`) or raw `_source` JSON containing an `alert.sample` object.
- **Network logs:** JSON Lines (NDJSON) exports for Zeek `conn.log`, Zeek `dns.log`, and Suricata `eve.json` (no TSV headers).
- **IOCs:** JSON array exported with `ioc-enricher --demo --json iocs.json` (or live `ioc-enricher`).

## Bundle Guarantees

- **Five files:** Each build writes `summary.md` alongside machine-readable evidence, timeline/IOC outputs, and a verification manifest checked by `verify`.
- **Source refs:** Every row carries origin provenance (SIEM index and document ID, or log stream, line number, and UID/flow ID) for auditability.
- **Row outcomes:** Input records are tagged by correlation outcome (matched, outside window, mismatched tuple/destination, or skipped) so exclusions stay transparent.
- **Redaction:** Credentials, tokens, and authorization headers are redacted before files are written to disk.
- **Demo mode:** `demo` runs completely offline against synthetic RFC 5737 test-net and `example.com` fixtures.

## Documentation

- [docs/integration.md](docs/integration.md)
- [docs/integration-contract.md](docs/integration-contract.md)
- [docs/live-validation.md](docs/live-validation.md)
