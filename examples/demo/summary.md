# Triage report · case-d5f294e9842e365d7a2ec8fa

## Observations

- The detector recorded **Synthetic outbound TLS observation** at 2026-11-01T14:23:05Z (siem-d5f294e9842e365d7a2ec8fa). Rule count **1**.
- Window **2026-11-01T14:17:10Z through 2026-11-01T14:27:10Z**, centered on alert.sample.@timestamp at 2026-11-01T14:22:10Z.
- Sample endpoints 192.0.2.15:54321 → 198.51.100.42:443 (tcp).

## Network links to verify

- **zeek\_conn** at 2026-11-01T14:22:10.25Z (zeek_conn-083406639b51b54e00fe). 192.0.2.15:54321 → 198.51.100.42:443 (tcp). uid=CH7m5w2sT9yK4jP6dF
  - **role\_match** → siem-d5f294e9842e365d7a2ec8fa. Inside inclusive alert window with matching available tuple fields. Matched alert.sample.source.ip = id.orig\_h, alert.sample.destination.ip = id.resp\_h, alert.sample.source.port = id.orig\_p, alert.sample.destination.port = id.resp\_p, alert.sample.network.transport = proto.
- **suricata** at 2026-11-01T14:22:10.5Z (suricata-fcf5b9c4f9f2ee93d438). 192.0.2.15:54321 → 198.51.100.42:443 (tcp). flow\_id=1092837465, alert.signature\_id=9000001, alert.signature=SYNTHETIC Outbound TLS Observation
  - **role\_match** → siem-d5f294e9842e365d7a2ec8fa. Inside inclusive alert window with matching available tuple fields. Matched alert.sample.source.ip = src\_ip, alert.sample.destination.ip = dest\_ip, alert.sample.source.port = src\_port, alert.sample.destination.port = dest\_port, alert.sample.network.transport = proto.
- **zeek\_dns** at 2026-11-01T14:21:40.125Z (zeek_dns-32287035097f2be9d9db). 192.0.2.15:53124 → 192.0.2.2:53 (udp). uid=CD5r9t4yB1pN6cX8vL, query=example.com, answers=198.51.100.42
  - **dns\_answer** → zeek_conn-083406639b51b54e00fe. Lookup preceded or coincided with a flow to a returned address. Matched zeek\_dns.id.orig\_h = zeek\_conn.id.orig\_h, zeek\_dns.answers contains zeek\_conn.id.resp\_h.

## IOC context

- IPv4 **192.0.2.15** has no imported result. Observed in siem-d5f294e9842e365d7a2ec8fa, suricata-fcf5b9c4f9f2ee93d438, zeek_conn-083406639b51b54e00fe, zeek_dns-32287035097f2be9d9db.
- IPv4 **192.0.2.2** has no imported result. Observed in zeek_dns-32287035097f2be9d9db.
- IPv4 **198.51.100.42** has no imported result. Observed in siem-d5f294e9842e365d7a2ec8fa, suricata-fcf5b9c4f9f2ee93d438, zeek_conn-083406639b51b54e00fe, zeek_dns-32287035097f2be9d9db.
- domain **example.com** · **SUSPICIOUS** (demo, ioc-enricher, ioc-291d06b9c6fc852b3db4). virustotal=ok, abuseipdb=not\_applicable. Observed in zeek_dns-32287035097f2be9d9db.
- The exporter withheld the IOC (ioc-b57660180a89567765de). It remains unassigned.

## Source coverage and gaps

| Source | State | Read | Retained | Invalid |
| --- | --- | ---: | ---: | ---: |
| alert | ok | 1 | 1 | 0 |
| zeek_conn | ok | 3 | 1 | 0 |
| zeek_dns | ok | 1 | 1 | 0 |
| suricata | ok | 1 | 1 | 0 |
| ioc_report | ok | 2 | 2 | 0 |

- zeek\_conn excluded 1 for destination.ip mismatch (conn.log line 3).
- zeek\_conn excluded 1 for outside alert window (conn.log line 1).

## Investigation questions

- Can resolver or endpoint telemetry tie the lookup to the process that opened the flow?
- Which host or application record independently confirms the activity at the sample time?

Use evidence IDs to locate the source lines or indexed documents in evidence.jsonl.
