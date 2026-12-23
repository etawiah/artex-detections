# Changelog

All notable changes to the ARTEX detection pack are documented in this file.

## [v1.2.0] - 2026-12-23

Incorporates community-submitted detection engineering feedback received on `2026-12-23` (recorded verbatim in [`docs/community-feedback.md`](docs/community-feedback.md)).

### Added
- **Community feedback archive:** Added [`docs/community-feedback.md`](docs/community-feedback.md) preserving verbatim user-submitted comments (`2026-12-23`) and mapping each suggestion to its `v1.2.0` rules, pipelines, and documentation.
- **Rate-based multi-path `401 -> 200` API probe-then-success detections:**
  - Sigma base rules [`sigma/behavior/artex_api_http_401.yml`](sigma/behavior/artex_api_http_401.yml) and [`sigma/behavior/artex_api_http_200.yml`](sigma/behavior/artex_api_http_200.yml) plus correlations [`sigma/correlation/artex_api_401_multi_path_burst.yml`](sigma/correlation/artex_api_401_multi_path_burst.yml) and [`sigma/correlation/artex_api_401_then_200.yml`](sigma/correlation/artex_api_401_then_200.yml) (`>= 5` distinct API URI stems returning `401` within `5m` followed by `200` on the same `(c-ip, cs-host)`).
  - SIEM-less Suricata EVE correlator finding `api_auth_probe_success` (`score=50`, `severity="high"`, `5` distinct API stems in `300s`) in [`tools/eve_correlate.py`](tools/eve_correlate.py) with positive and negative fixtures in [`tests/test_eve_correlate.py`](tests/test_eve_correlate.py).
- **pySigma webserver access-log normalization pipelines:** Added [`sigma/pipelines/apache_access.yml`](sigma/pipelines/apache_access.yml), [`sigma/pipelines/nginx_access.yml`](sigma/pipelines/nginx_access.yml), [`sigma/pipelines/aws_alb.yml`](sigma/pipelines/aws_alb.yml), field-mapping documentation in [`docs/sigma-field-mapping.md`](docs/sigma-field-mapping.md), and automated `SplunkBackend` pipeline conversion checks in [`tests/test_behavior.py`](tests/test_behavior.py).

### Changed
- **Date-stamped historical BLOODALCHEMY DNS signature (`SID 4206014` `rev:2`):** Added `metadata: former_category MALWARE, created_at 2026_12_13, updated_at 2026_12_23, advisory_date 2026_11, decay_note check_whois_and_sinkhole;` in [`suricata/artex.rules`](suricata/artex.rules) and documented Nov–Dec 2026 advisory dates (`PSA261205` / CrowdStrike) plus passive-DNS/WHOIS sinkhole checks in [`README.md`](README.md).
- **Signal durability tiers & shared-NAT guidance:** Documented indicator half-life tiers (branded `User-Agent` fastest decay -> missing-path/numbered-probe sequence moderate -> rate/sequence behaviors structural) and shared-egress / CGNAT / reverse-proxy collision triage in [`README.md`](README.md) and [`docs/behavioral-detection.md`](docs/behavioral-detection.md).

## [v1.1.0] - 2026-12-15

Commit: `c748c59a116fb47e6c4c00a23f7dbbfc47e08e47`

### Added
- **Suricata behavioral ruleset (`suricata/artex-behavior.rules`):** 13 alert-only signatures (`SIDs 4206020–4206032`) covering offensive-tool User-Agents, `.js.map` harvesting, `404`/`401` floods, `GET`/SYN floods, SSH/RDP/WinRM credential bursts, east-west fan-out, `webhook.site` DNS/TLS/HTTP staging, and server `curl`/`Wget` egress.
- **SIEM-less Suricata EVE correlator (`tools/eve_correlate.py`):** Entity-scored behavioral correlation over `eve.json` (`enum_burst`, `distributed_enum`, `error_flood`, `multi_tool`, `remote_service_spray`, baseline-filtered `fanout`, `webhook_egress`, `server_curl`, and 24-hour `probe_to_pivot` chains).
- **Endpoint, cloud identity, and web Sigma chains:** 16 Sigma behavior base rules (`sigma/behavior/`) and 13 correlation rules (`sigma/correlation/`), plus [`docs/behavioral-detection.md`](docs/behavioral-detection.md), [`docs/pfsense.md`](docs/pfsense.md), [`tests/replay_behavior.py`](tests/replay_behavior.py), [`tests/test_eve_correlate.py`](tests/test_eve_correlate.py), and [`tests/test_behavior.py`](tests/test_behavior.py).

## [v1.0.0] - 2026-12-14

Commit: `30c4a6aa0c8d01f537c60bc44923521f10c160a5`

### Added
- **Initial marker detection pack:** 5 Suricata signatures (`suricata/artex.rules`, `SIDs 4206010–4206014`) for ARTEX-branded User-Agents, `norma/` context, `/zzz-nonexistent-xyz123` baseline probe, `pentest-probe-i<N>` headers, and historical VAPOR PANDA / BLOODALCHEMY DNS domains.
- **Baseline web Sigma rules & offline PCAP test harness:** `sigma/artex-http-user-agent.yml`, `sigma/artex-http-baseline-path.yml`, `tests/replay.py`, and MIT `LICENSE`.
