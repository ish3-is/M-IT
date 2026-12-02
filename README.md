# MR-SOC & NOC Dept. | King Khalid University Development Strategy

**v2.0.0-preview — Institutional Integration Edition**

Reference implementation for an institution-owned SOC/NOC/ITSM environment. This is a newly implemented pilot, not the recovered original software or a production-certified release. Existing infrastructure, domain, identity provider, monitoring policy and ticket workflows remain under institutional ownership.

## Provenance
Original DualShield authors: Meshal Aljathmi and Remas Alqahtani, as credited in the original README. Source references: [DualShield](https://github.com/ish3-is/MR-SOC---DualShield), [Tickets](https://github.com/ish3-is/Tickets). The supplied archives contain documentation and a lab AD script, not the original integration implementation. No lab script, screenshots, credentials, internal IPs or domain configurations have been copied. New implementation requires owner approval and an explicit license before redistribution; no new license is presumed.

## What works in this preview
- Python 3.11+ standard-library CLI; no external Python packages.
- Offline synthetic demo HTML snapshot, with source status and escaped data.
- HTTPS Wazuh Indexer alert search (last 24 hours, up to 100 hits).
- Zabbix 7.0 JSON-RPC active problem snapshot (up to 100; asset field is trigger ID, not a resolved host).
- GLPI legacy REST V1 read-only ticket metadata (first 100 visible tickets; no descriptions retained in report).
- Per-source failure status, TLS verification, timeouts, no redirects, event identity deduplication within snapshot.

No live integration has been verified. No background polling, cross-source incident correlation, automatic tickets, recovery synchronization, SSO, web RBAC, TheHive/Grafana API integration or firewall actions are implemented. The local HTML is a report, not a hosted multiuser dashboard. Never publish live reports to GitHub Pages.

## Run
```sh
python -m unittest discover -s tests -v
python -m dualshield --output output/demo.html
```
Open `output/demo.html` locally. The demo needs no servers. Use a fresh output filename for every run.

For a pilot, inject only approved environment variables listed in `.env.example` via institutional secret management. This file is documentation and is not loaded automatically. Endpoints must use HTTPS; optional CA files allow a trusted internal PKI. Run:
```sh
python -m dualshield --live --output output/pilot.html
```
A missing endpoint disables that connector. A failure yields nonzero exit status and a partial report; no connector writes tickets or changes configuration. Use read-only service accounts and restrict outbound network access. GLPI session creation/termination is necessary for legacy API access; no ticket mutation occurs.

## Architecture
```mermaid
flowchart LR
 W[Existing Wazuh Indexer] --> I[Read-only integration CLI]
 Z[Existing Zabbix] --> I
 G[Existing GLPI] --> I
 I --> R[Local protected HTML snapshot]
 P[Institution policies and secrets] -.-> I
```

## Handover
- [Institutional boundary and deployment](docs/DEPLOYMENT.md)
- [Acceptance and roadmap](docs/ACCEPTANCE.md)
- [Security](SECURITY.md)
- [Arabic overview](docs/AR.md)

API references: [Wazuh Indexer](https://documentation.wazuh.com/current/user-manual/indexer-api/use-case.html), [Zabbix 7.0](https://www.zabbix.com/documentation/7.0/en/manual/api), [GLPI V1](https://help.glpi-project.org/documentation/modules/configuration/general/api/api).
