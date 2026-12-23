# Community-Submitted Feedback

Community feedback received on `2026-12-23` regarding indicator half-life, shared-NAT attribution, web access-log schema normalization, historical DNS indicator decay, and rate-based multi-path API probing. Both user-submitted comments are preserved verbatim below (attributed as community-submitted feedback without personal identifiers) alongside the `v1.2.0` changes addressing each point.

## Verbatim User-Submitted Comments (2026-12-23)

### Comment 1 (`2026-12-23`, community-submitted feedback)

> "The missing-path and numbered-probe signals interest me more than the branded user agents, because a sequence is harder to change accidentally than a single header — though shared egress or NAT can make separate clients look like one probing source. For the Sigma side, have you normalised the field differences across Apache, Nginx and ALB logs (URI path, status and user-agent naming), or are you assuming one access-log schema? I'd also date-stamp the historical DNS indicators in triage, since a re-registered or sinkholed domain can quietly turn a good lead into noise."

### Comment 2 (`2026-12-23`, community-submitted feedback)

> "The user-agent rules will age fastest, since that string is one config line for the operator. For the Sigma side I'd add a rate-based rule: one source getting 401s on several distinct API paths within a few minutes, then a 200 on one of them. It's noisier, but it keys on how the agent probes rather than what it calls itself."

## Traceability to `v1.2.0` Changes

| Community Feedback Theme | `v1.2.0` Resolution & Artifacts |
| --- | --- |
| **Indicator half-life & branded User-Agent decay** | Documented a three-tier signal durability hierarchy in [`README.md`](../README.md) and [`docs/behavioral-detection.md`](behavioral-detection.md): branded `User-Agent` strings (`SIDs 4206010–4206011`, `sigma/artex-http-user-agent.yml`) decay fastest (one config line), missing-path and numbered-probe sequences (`SIDs 4206012–4206013`) decay slower, and rate/sequence behaviors (`401 -> 200` multi-path API probing, rotating-source enumeration, post-entry fan-out) are structural. |
| **Shared egress, CGNAT, and reverse-proxy collisions** | Added shared-NAT / reverse-proxy attribution guidance in [`README.md`](../README.md), [`docs/behavioral-detection.md`](behavioral-detection.md), and [`sigma/correlation/artex_api_401_then_200.yml`](../sigma/correlation/artex_api_401_then_200.yml) to corroborate single-IP bursts with TLS session/JA4 fingerprints, auth/session cookies, or trusted `X-Forwarded-For` headers before attributing traffic to one client. |
| **Sigma field normalization across Apache, Nginx, and AWS ALB** | Added pySigma processing pipelines [`sigma/pipelines/apache_access.yml`](../sigma/pipelines/apache_access.yml), [`sigma/pipelines/nginx_access.yml`](../sigma/pipelines/nginx_access.yml), and [`sigma/pipelines/aws_alb.yml`](../sigma/pipelines/aws_alb.yml), documented schema mappings and query-string stripping in [`docs/sigma-field-mapping.md`](sigma-field-mapping.md), and verified `SplunkBackend` conversion across all three pipelines in [`tests/test_behavior.py`](../tests/test_behavior.py). |
| **Date-stamped historical BLOODALCHEMY DNS indicators & sinkhole triage** | Bumped `SID 4206014` in [`suricata/artex.rules`](../suricata/artex.rules) to `rev:2` with `metadata: former_category MALWARE, created_at 2026_12_13, updated_at 2026_12_23, advisory_date 2026_11, decay_note check_whois_and_sinkhole;` and added Nov–Dec 2026 advisory dates (`PSA261205` / CrowdStrike) plus passive-DNS/WHOIS sinkhole verification steps in [`README.md`](../README.md). |
| **Rate-based multi-path `401 -> 200` API probe-then-success rule** | Added Sigma base and correlation rules [`sigma/behavior/artex_api_http_401.yml`](../sigma/behavior/artex_api_http_401.yml), [`sigma/behavior/artex_api_http_200.yml`](../sigma/behavior/artex_api_http_200.yml), [`sigma/correlation/artex_api_401_multi_path_burst.yml`](../sigma/correlation/artex_api_401_multi_path_burst.yml), and [`sigma/correlation/artex_api_401_then_200.yml`](../sigma/correlation/artex_api_401_then_200.yml) (`>= 5` distinct API URI stems returning `401` within `5m` followed by `200`), plus matching SIEM-less Suricata EVE correlation (`api_auth_probe_success`, `score=50`) in [`tools/eve_correlate.py`](../tools/eve_correlate.py) and unit tests in [`tests/test_eve_correlate.py`](../tests/test_eve_correlate.py). |
