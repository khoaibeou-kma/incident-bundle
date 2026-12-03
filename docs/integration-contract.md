# Integration contract · schema 1.0

Codex owns the CLI, case schema, tests, integration notes and generated sample bundle. The fixture and README contributor works on `agy/fixtures-docs`. Use synthetic records only. Report any parser discrepancy with the input, exact command and observed result.

## Commands

- `incident-bundle demo --out demo-output` uses the installed `incident_bundle/fixtures/main` files.
- `incident-bundle build --alert alert.json --zeek-conn conn.log --zeek-dns dns.log --suricata eve.json --ioc-report iocs.json --out case-output`. Every supplemental file is optional. A SIEM document or one hit with `_source` is required.
- `incident-bundle build --alert-index INDEX --alert-id ID --siem-url URL --nsm-url URL --siem-ca CA.pem --out live-output` uses a read by ID followed by separate bounded NSM searches. Environment variables are `SIEM_USERNAME`, `SIEM_PASSWORD`, `NSM_USERNAME`, `NSM_PASSWORD`, and `SIEM_CA`. Default endpoints are HTTPS on 127.0.0.1:9200 and HTTP on 127.0.0.1:9210. Optionally attach a local IOC export.
- `--window-minutes N` sets the inclusive radius on either side of the sample, default 5. `--limit N` sets the live limit per NSM stream, default 500. `--timeout N` sets transport timeout in seconds, default 10.
- `incident-bundle verify case-output` checks the size and SHA-256 of all four payloads. Exit 0 means success. Fatal input, output or integrity errors return nonzero. Supplemental gaps are reported inside a valid bundle.

## Packaged fixtures

Place `alert.json`, `conn.log`, `dns.log`, `eve.json`, `iocs.json` in `src/incident_bundle/fixtures/main/`. Provide exactly one selected Zeek connection, one earlier DNS lookup (same client, different UID, answer contains flow destination), one EVE alert on the same directional tuple, and two excluded Zeek connections (same tuple outside the window, different destination inside it). Include an upstream-shaped demo IOC row for the observed domain. Use distinct sample and detector times. For `fixtures/ssh/`, supply `alert.json` and `conn.log` with the SSH fixture's source 203.0.113.66, port 50000, sample time 2026-10-31T10:00:00Z, count 11 and no destination or IOC report.

## Case format and decisions

The SIEM source has top-level `@timestamp`, `rule` and `alert`. The rule uses `id`, `title`, `level` and `mitre`. The alert contains `count`, `group_key`, `fingerprint` and `sample`. Network endpoints and event time belong inside that sample. A hit wraps this document in `_source`.

Supply one JSON object per physical line in all three network streams. A raw Zeek row uses a numeric `ts`. In each IOC array row, `virustotal` and `abuseipdb` are siblings of `mode` and `verdict`. Each provider has `status`, `message` and a `data` object.

| File | Contents |
| --- | --- |
| case.json | schema_version, case_id, alert, window, sources, correlations, indicators, withheld_reports. Per-source counts are records, invalid, selected and excluded by reason. Each exclusion reason retains up to three locators. |
| evidence.jsonl | One allowlisted record per line with evidence_id, source, event_type, fields and ref. References identify a file by source flag, basename and physical line, an IOC by array pointer as well, or an OpenSearch document by _index and _id. Timed observations include timestamp_original and timestamp_utc. |
| timeline.csv | timestamp_utc, timestamp_original, source, event_type, matched_fields and evidence_id. An untimed enrichment export appears in the evidence ledger only. |
| summary.md | Analyst observations with evidence IDs, correlation basis, gaps, IOC context and investigation questions. |
| manifest.json | schema_version and files keyed by each payload name, with size and sha256. |

UTC times support nanoseconds. The representative sample is the preferred anchor. A missing or invalid sample time falls back to detector time with a reason. Two IPs must match in their roles. Shared ports and transport must agree. With one IP the outcome is a candidate. DNS links identify the selected connection and distinguish a shared Zeek UID, a prior returned address, or client/time context alone. An IOC entry can have no_result or refer to one or more upstream verdict rows with mode, provider statuses and evidence IDs. A null upstream IOC stays withheld and has no observation links.

## Acceptance

Fresh install on Windows and Linux. Run the installed offline demo, file build and verify. Repeating identical input must produce identical bytes. Verify must fail after a file changes or disappears. Malformed optional rows retain their line numbers. Fatal alerts and existing destinations must leave no partial output. Tests must cover raw and indexed formats, fractional UTC boundaries, direction, DNS, IOC handling, incomplete OpenSearch replies, authentication and transport failures. Commit only synthetic inputs and the selected demo in `examples/demo/`. Include tested commands, changed paths and remaining issues in the fixture contributor's handoff.

## Recorded AGY handoff

AGY committed eight files in its separate worktree at `efef620` on `agy/fixtures-docs`.

- `README.md`
- `src/incident_bundle/fixtures/main/` — alert.json, conn.log, dns.log, eve.json and iocs.json
- `src/incident_bundle/fixtures/ssh/` — alert.json and conn.log

AGY's local validation helper checked the current branch, created a fresh Windows virtual environment, ran `pip install --no-index --find-links <wheelhouse> .`, then ran `demo`, a five-input file build and a two-input SSH build. It ran `verify` on each case, checked the retained counts and the SSH candidate, and committed the eight paths after the checks passed.

An early fixture draft reproduced `alert.sample must be an object`. AGY corrected the SIEM envelope, Zeek JSON Lines format and provider shapes before its commit. During integration Codex corrected the README's file flags, matched the fixture fingerprints to the detector algorithm and generated the selected sample bundle. The reviewed fixture handoff has no open defects.
