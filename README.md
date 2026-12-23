# ARTEX detection pack

Community-maintained, alert-only detections for ARTEX-associated probing, historical campaign DNS indicators, and the post-entry behaviors Microsoft documents. The pack includes five marker signatures and two baseline Sigma rules for HTTP access logs, thirteen Suricata behavior signatures, a SIEM-less Suricata EVE correlator, 18 Sigma behavior rules with 15 correlations, three pySigma webserver field-mapping pipelines (Apache, Nginx, AWS ALB), and reproducible offline tests.

See [CHANGELOG.md](CHANGELOG.md) for version history and [docs/community-feedback.md](docs/community-feedback.md) for the verbatim community feedback incorporated in `v1.2.0`.

| Signal | Durability tier (half-life) | Where to look | How to interpret it |
| --- | --- | --- | --- |
| ARTEX-branded or `norma` user agent (`SIDs 4206010–4206011`, `artex-http-user-agent.yml`) | **Fastest decay** (one operator config line) | Suricata HTTP or TLS-terminated web logs | Probe lead (`4206010`) or low-confidence context (`4206011`). Client headers are trivial to override; verify target, response status, and authorization. |
| Historical BLOODALCHEMY DNS indicators (`SID 4206014 rev:2`, Nov–Dec 2026 advisories) | **Fast decay** (campaign infrastructure ages into sinkholes or re-registration) | Suricata DNS at the client-to-resolver leg | Dated campaign lead from CrowdStrike VAPOR PANDA / BLOODALCHEMY reporting (`2026-11`) and FBI `PSA261205` (`2026-12`). Check passive DNS, current WHOIS registration dates, and sinkhole ownership before escalating. |
| Distinctive missing path (`/zzz-nonexistent-xyz123`, `SID 4206012`) or numbered probe (`pentest-probe-i<N>`, `SID 4206013`) | **Moderate durability** (harness probe mechanics; stronger together as a sequence) | Suricata HTTP; missing path also in `artex-http-baseline-path.yml` | Sequence is harder to alter accidentally than a single branded string, though shared egress/NAT can mingle clients. Corroborate with session markers and subsequent requests. |
| Multi-path API `401 -> 200` probe-then-success, rotating-source enumeration, tool switching, post-entry fan-out | **Structural durability** (keys on how the agent probes and pivots rather than what it calls itself) | `tools/eve_correlate.py`, `suricata/artex-behavior.rules`, `sigma/behavior/` + `sigma/correlation/` | Higher-durability behavioral leads (`api_auth_probe_success`, `distributed_enum`, `multi_tool`, `fanout`). Noisier on shared NATs or expired SPA tokens; review stacked entity score and session context. |

## Behavioral layer

Marker rules catch what ARTEX calls itself. The behavioral layer catches what it does, and it is built so a Suricata sensor with no SIEM still gets stateful multi-request correlation: multi-path API `401 -> 200` probing, machine-speed enumeration from rotating sources, credential spraying against SSH, RDP and WinRM, east-west fan-out, `webhook.site` exfiltration staging, and `curl`/`Wget` delivery from servers. See [docs/behavioral-detection.md](docs/behavioral-detection.md) for the stage map, durability tiers, and entity scoring, and [docs/pfsense.md](docs/pfsense.md) for where to run it.

- `suricata/artex-behavior.rules` — thirteen network behavior signatures (`SIDs 4206020–4206032`).
- `tools/eve_correlate.py` — reads Suricata `eve.json` and detects multi-path API `401 -> 200` probe-then-success (`api_auth_probe_success`), distinct-host fan-out with a baseline, many-IPs-one-target enumeration, tool switching, and probe-to-pivot chains, rolling findings into a risk score per entity.
- `sigma/behavior/` and `sigma/correlation/` — 18 base rules and 15 correlations covering multi-path API probing, web enumeration, web shells, secret sweeps, lateral movement, and cloud role abuse.
- `sigma/pipelines/` — pySigma field-mapping pipelines for Apache (`apache_access.yml`), Nginx (`nginx_access.yml`), and AWS ALB (`aws_alb.yml`); see [docs/sigma-field-mapping.md](docs/sigma-field-mapping.md).

## Deployment

- **Suricata.** Review local SIDs (`4206010–4206014`, `4206020–4206032`) for collisions. Set `HOME_NET` for protected services and DNS clients at each observation point, and narrow `HTTP_SERVERS` to real servers for `SID 4206026`. Use a verified passive sensor or alert-only mode; some integrations block on alerts even when a signature says `alert`. Validate the complete candidate ruleset with `suricata -T` and keep a verified rollback before applying changes.
- **Sigma & access-log normalization.** Webserver rules use W3C field names (`cs-uri-stem`, `sc-status`, `c-useragent`, `c-ip`, `cs-host`) and require query strings stripped from `cs-uri-stem`. Apply [`sigma/pipelines/apache_access.yml`](sigma/pipelines/apache_access.yml), [`sigma/pipelines/nginx_access.yml`](sigma/pipelines/nginx_access.yml), or [`sigma/pipelines/aws_alb.yml`](sigma/pipelines/aws_alb.yml) during conversion (details in [docs/sigma-field-mapping.md](docs/sigma-field-mapping.md)). HTTPS hides headers and paths from a passive network sensor, so run HTTP/API rules on logs or traffic behind the service that terminates TLS.
- **Shared NAT, CGNAT, and reverse proxies.** Corporate egress NAT, carrier-grade NAT, VPN exits, and unforwarded reverse proxies collapse separate clients onto a single `src_ip` / `c-ip`, which can make unrelated users look like one probing source. Before attributing a multi-path `401 -> 200` burst or enumeration spike to one actor, corroborate using TLS session resumption / JA4 fingerprints, auth/session cookies, or trusted proxy `X-Forwarded-For` headers.

## Triage

Start with the exact timestamp, target service, response status sequence, and whether testing was authorized. Review successful (`200`) requests that follow `401`/`403`/`404` probing alongside nearby endpoint and identity events:

- **Shared-egress check:** Confirm that requests in a `src_ip` burst share consistent client session markers (trusted `X-Forwarded-For`, TLS fingerprint, User-Agent family, or token/cookie lineage) rather than reflecting multiple users behind one NAT or expired single-page-app tabs refreshing tokens.
- **Historical DNS decay check (`SID 4206014 rev:2`):** The BLOODALCHEMY domains (`nginxmysql.com`, `sqlserver-sqlite.com`, `www.ddduuuppp.com`) derive from CrowdStrike VAPOR PANDA reporting (`2026-11`) and FBI `PSA261205` (`2026-12`). Always check passive DNS history, current WHOIS registration/update dates, and known sinkhole/parking infrastructure before escalating an aged domain match, as expired or sinkholed domains turn historical indicators into benign noise.
- **Post-entry escalation:** New privileged accounts or role grants, shell or downloader child processes from a web/database server, secret-file reads, or `webhook.site` egress after successful requests merit immediate investigation even when branded markers are absent. For a suspicious container, verify image digests from trusted inventory without fetching or executing it.

## Offline tests

Use Suricata with EVE output enabled, Python 3, Scapy, PyYAML, `pysigma`, and `pysigma-backend-splunk`. The tests generate synthetic PCAP/EVE/Sigma fixtures locally and send no network traffic.

```sh
python3 tests/replay.py --config /etc/suricata/suricata.yaml
python3 tests/replay_behavior.py --config /etc/suricata/suricata.yaml
python3 tests/test_eve_correlate.py
python3 tests/test_behavior.py   # Sigma rules + Apache/Nginx/AWS ALB pipelines via SplunkBackend
```

## Sources

- [FBI ARTEX indicators and investigation guidance (`PSA261205`, Dec 2026)](https://www.ic3.gov/PSA/2026/PSA261205)
- [Microsoft threat research (Nov 25, 2026)](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)
- [Google Threat Intelligence research](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks)
- [CrowdStrike reporting on historical BLOODALCHEMY infrastructure (Nov 2026)](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/)
- [Ostorlab research on a backdoored ARTEX container image](https://blog.ostorlab.co/artex-backdoored-docker-image-root-shell.html)
- [Suricata offline test options](https://docs.suricata.io/en/latest/manpages/suricata.html) and [Sigma log-source guidance](https://sigmahq.io/docs/basics/log-sources.html)

Original rules, documentation and test code are available under the [MIT License](LICENSE).
