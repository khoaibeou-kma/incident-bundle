# Local OpenSearch read · 2026-12-03

The installed CLI completed a live build on Windows using the existing local SIEM and NSM containers. Only the two previously stopped OpenSearch services were started. Both were returned to their previous stopped state after verification.

| Check | Observed result |
| --- | --- |
| SIEM | HTTPS on 127.0.0.1:9200. The runtime trusted the lab CA and verified the server hostname. An authenticated alert search located a concrete index and ID. The CLI fetched that document by ID. |
| Access | The available lab SIEM account was admin. The validation used only read requests. Separate NSM requests used the local lab's unauthenticated HTTP endpoint on 127.0.0.1:9210 (OpenSearch 2.19.7). |
| Anchor | The selected SIEM sample supplied a timestamp and a source IP. The destination IP was absent. |
| Network results | The Zeek connection and Suricata searches both completed with exact totals of zero in the default window. The DNS search was skipped because there was no selected client connection. |
| IOC | No report supplied for the live read. |
| Integrity | The local live case was published and all four payloads passed `incident-bundle verify`. |

Positive network correlation is demonstrated in the synthetic sample. Indexed positive hits, partial replies, result caps and transport failures are exercised by local HTTP mocks. The live bundle and credentials are kept outside Git.
