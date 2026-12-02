# Acceptance matrix
| Capability | Current evidence | Institutional acceptance |
|---|---|---|
| Synthetic snapshot | Offline demo and unit tests | Verify report is labeled demo |
| Wazuh query | Mocked API | Test real TLS, restricted index access, alert count and timestamp |
| Zabbix active problems | Mocked API | Test token scope, trigger IDs and known problem |
| GLPI ticket metadata | Mocked API | Verify REST V1 enabled, entity scope and session termination |
| TLS rejection | Unit tests for endpoint validation | Test untrusted CA and hostname mismatch |
| Partial failure | Implemented status handling | Simulate endpoint failure and inspect exit status |
| Automatic tickets/recovery | Not implemented | Agree ITSM, routing, idempotency, approvals; validate duplicate and recovery flows |
| Asset correlation | Not implemented | Map IDs using approved CMDB, verify collisions |
| SSO/RBAC | Not implemented | Use institutional identity and test least privilege |
| SOAR/TheHive/Grafana | Not implemented | Agree policy and connector versions; start with human approval |
| HA/backup/retention | Not implemented | Institution-approved architecture and restore tests |

Before production: pagination/checkpointing, reliable durable event storage, retries/backoff, telemetry, persistent deduplication, audit trail, integration tests, load tests, security review and approval. No live results or performance claims are asserted.
