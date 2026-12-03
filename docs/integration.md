# Input contracts and provenance

The following interfaces were checked against local Git checkouts at the three requested revisions. The bundle reads local exports or the documented OpenSearch read endpoints. The runtime has no upstream Python package dependencies.

## SIEM alert

Pinned revision `2ba814412c8f0b156276e244af61f40ed8a18706`. In a Dashboards hit from `alerts-*`, retain the concrete index and document ID or save the full hit as UTF-8 JSON. A raw alert document also works. The detector writes rule metadata and an alert object with a count, fingerprint and sample. It removes internal hit fields from that sample. The webhook contains a formatted notification and cannot supply the sample. [Detector](https://github.com/khoaibeou-kma/homelab-siem/blob/2ba814412c8f0b156276e244af61f40ed8a18706/detector/engine.py) · [Notification format](https://github.com/khoaibeou-kma/homelab-siem/blob/2ba814412c8f0b156276e244af61f40ed8a18706/detector/notify.py)

The alert template defines the daily index family. The published OpenSearch endpoint uses TLS. Configure a trusted CA and a hostname covered by the server certificate. Grant a dedicated reader access to the relevant alert indices. [Index setup](https://github.com/khoaibeou-kma/homelab-siem/blob/2ba814412c8f0b156276e244af61f40ed8a18706/scripts/setup_indices.py) · [Compose configuration](https://github.com/khoaibeou-kma/homelab-siem/blob/2ba814412c8f0b156276e244af61f40ed8a18706/docker-compose.yml)

The SSH example wraps the first synthetic failed login from the positive 11-event sequence. The source is 203.0.113.66:50000. The event has no destination IP. The negative fixture is a shorter series. The case retains the representative count and source port. Reconstruct other attempts from the original logs and widen the window for rules with longer lookbacks. [SSH fixture directory](https://github.com/khoaibeou-kma/homelab-siem/tree/2ba814412c8f0b156276e244af61f40ed8a18706/tests/fixtures/0b6c544d-1ff7-4784-b60f-6412241f08c4)

## Network telemetry

Pinned revision `5e1d5e9887b82f98b3a06a9b4e2fdacbaa3253d4`. Export newline-delimited UTF-8 objects from Zeek JSON logs and Suricata EVE, or provide one OpenSearch hit per line under the corresponding file flag. File mode accepts dotted Zeek keys and nested objects. Raw Zeek `ts` is fractional Unix time. Vector preserves a normalized timestamp in both `@timestamp` and `ts` and records `log_source_file`. The two indexed Zeek streams are selected by basename or path suffix. [Vector configuration](https://github.com/khoaibeou-kma/nsm-lab/blob/5e1d5e9887b82f98b3a06a9b4e2fdacbaa3253d4/pipeline/vector/vector.toml)

| Observation | Endpoint and event fields used |
| --- | --- |
| Zeek connection | id.orig_h, id.resp_h, id.orig_p, id.resp_p, proto, uid |
| Zeek DNS | id.orig_h, id.resp_h, uid, query, answers, qtype_name, rcode_name |
| Suricata EVE | src_ip, dest_ip, src_port, dest_port, proto, flow_id, event_type, alert.signature_id, alert.signature |

The client is the Zeek originator. DNS responder addresses refer to resolvers. The DNS pivot uses a selected Zeek connection or Suricata flow with the same client, the alert window, and a pairwise time separation within the chosen radius. A matching Zeek UID records the DNS transaction on that connection. A different UID and a returned IP can document a lookup followed by a separate flow. Client and time alone produce a weaker contextual link. [Zeek template](https://github.com/khoaibeou-kma/nsm-lab/blob/5e1d5e9887b82f98b3a06a9b4e2fdacbaa3253d4/pipeline/templates/zeek.json) · [Suricata template](https://github.com/khoaibeou-kma/nsm-lab/blob/5e1d5e9887b82f98b3a06a9b4e2fdacbaa3253d4/pipeline/templates/suricata.json) · [Passive validation](https://github.com/khoaibeou-kma/nsm-lab/blob/5e1d5e9887b82f98b3a06a9b4e2fdacbaa3253d4/docs/PASSIVE_VALIDATION.md)

Live searches filter first by role and a millisecond range wide enough for the index mapping. The local comparison then applies exact inclusive nanosecond boundaries and shared ports/protocol. Each stream has its own cap and total-hit count. A cap applies before local filtering, so relevant records can remain beyond the cap. A shard failure or timeout also marks coverage partial. The final sort uses the physical document order to break time ties within a concrete index. Refreshing or rebuilding a live index can change a capped subset. Freeze exports for byte-for-byte reproduction.

## Enrichment

Pinned revision `2c19c5693f2b54a7f7fe1728f72a365b5bb4be84`. In an installed upstream environment, run `ioc-enricher --demo --json iocs.json` to export simulated provider data. Pass that file to the bundle's `--ioc-report`. A previously authorized live export follows the same schema. Each row has a typed IOC, mode and upstream verdict, and nested VirusTotal and AbuseIPDB objects. The bundle records provider statuses and available numeric scores. It does not perform lookups. [Output schema](https://github.com/khoaibeou-kma/ioc-enricher/blob/2c19c5693f2b54a7f7fe1728f72a365b5bb4be84/ioc_enricher/output.py) · [Demo data](https://github.com/khoaibeou-kma/ioc-enricher/blob/2c19c5693f2b54a7f7fe1728f72a365b5bb4be84/ioc_enricher/demo_data.py) · [Export and verdict documentation](https://github.com/khoaibeou-kma/ioc-enricher/blob/2c19c5693f2b54a7f7fe1728f72a365b5bb4be84/README.md)

Addresses use canonical IP spelling. Domains compare case-insensitively with an optional trailing dot. MD5, SHA1 and SHA256 use the declared type, expected length and lowercase digest. Export rows can refer to addresses, DNS questions and IP answers, or hashes present in the SIEM sample. Multiple reports about one observation retain separate array pointers and modes. A null IOC stays withheld regardless of neighboring rows or the original batch line. A missing report, UNKNOWN verdict and provider failure are represented independently. Free-form provider messages, raw payloads and credentials are outside the evidence allowlist.

## Identity, coverage and integrity

Raw alerts use a digest of canonical JSON content. Indexed alerts use their index/document-ID pair. File record locators combine the source flag, basename and physical line. Keep the original inputs to resolve these locators. Source counts include malformed nonblank rows. Lists of warnings and rejection examples are bounded at 30 messages per source and three locators per rejection reason. Counts cover the whole processed input. An untimed IOC export contributes evidence without an invented event time.

Verification recomputes all four payload sizes and digests against the local manifest. This detects corruption relative to that manifest. Authenticating the bundle against external changes requires a separately trusted manifest or signature.
