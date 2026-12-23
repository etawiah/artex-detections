# ARTEX behavioral detection

The original marker pack matches ARTEX-specific strings: branded user agents, a baseline probe path, and historical DNS domains. Operators can change a branded `User-Agent` in one configuration line, and campaign domains decay as registrations expire or move to sinkholes. This behavioral layer targets what an agentic intrusion framework must do to accomplish its objective: endpoint and API authentication probing, machine-speed volume, tool switching, credential reuse, and privilege escalation.

Treat these detections as agentic-intrusion patterns rather than exclusive ARTEX fingerprints. Most behaviors overlap with other automated offensive frameworks; a behavioral hit means "behaves like an autonomous probing/post-exploitation loop", and stacking multiple stages or pairing behavior with a probe marker raises confidence.

## Signal durability (indicator half-life)

Not all leads age at the same rate. Triage and maintenance should weight signals by how expensive they are for an operator to evade:

1. **Fastest decay — Branded headers & static campaign domains (`SIDs 4206010, 4206011, 4206014`, `artex-http-user-agent.yml`):** A `User-Agent` string (`artex-*`, `norma/*`) is a single config line, and historical BLOODALCHEMY domains (`2026-11` CrowdStrike / `2026-12` `PSA261205`) lose fidelity once sinkholed or re-registered. Useful for catching uncustomized runs and retro-hunting, with rapid decay thereafter.
2. **Moderate durability — Harness probe sequences (`SIDs 4206012, 4206013`, `artex-http-baseline-path.yml`):** Built-in baseline checks (`/zzz-nonexistent-xyz123`) and numbered probe tracking headers (`pentest-probe-i<N>`) live deeper in harness workflow logic. Observing a baseline check followed by numbered probes is harder to alter accidentally than a single brand string.
3. **Structural durability — Rate, sequence, and post-entry behaviors (`artex_api_401_then_200`, `eve_correlate.py`, `SIDs 4206020–4206032`):** Probing five or more distinct API paths (`401`) before landing an authenticated hit (`200`), enumerating across rotating source IPs, switching offensive tools against one target, spawning web-server child shells, sweeping secrets, and fanning out across internal hosts reflect how autonomous agents search and pivot regardless of what they call themselves.

## What to watch, by stage

| Stage | Documented behavior (Microsoft, Nov 2026 & community feedback, Dec 2026) | How it shows up | Coverage |
| --- | --- | --- | --- |
| Recon | Port and service scans, DNS enumeration, HTTP probing, harvesting JavaScript bundles, source maps and API docs, REST, WebSocket and SSE endpoint enumeration | 403/404 bursts across many paths, requests for `.map` files and API docs, offensive-tool user agents including headless Chromium | `artex_enum_burst`, `artex_distributed_enum`, `artex_request_flood`, `artex_target_multi_tool`, Suricata 4206020, 4206021, 4206025, 4206029-4206031 |
| API auth probing | Iterative probing of protected REST/GraphQL/OAuth endpoints until a valid token, bypass, or misconfigured route returns success | One source accumulating `401` responses across `>= 5` distinct API URI stems within 5 minutes, followed by `200` on an API path on the same target | Sigma `artex_api_http_401`, `artex_api_http_200`, `artex_api_401_multi_path_burst`, `artex_api_401_then_200`; `eve_correlate.py` `api_auth_probe_success` |
| Speed | Machine-speed bursts, automatic retry of technique variants, two or three chains in parallel, restart through new paths after containment | Request rates and error rates no person produces, several tool types against one target at once, the same target reappearing from new sources after a block | Same rules, grouped by target; `eve_correlate.py` `distributed_enum`, `error_flood`, `multi_tool` |
| Rotation | Source IPs, user agents, VPN, proxy and Tor rotate when blocked | Per-IP thresholds never fire; many sources against one target does | `artex_distributed_enum` groups by site, not client |
| Initial access | SQL injection, template injection, XXE, file upload, auth bypass, IDOR, known CVEs | Mostly in application and WAF logs. Payload signatures are application specific; multi-path `401 -> 200` catches behavioral auth probing transitions | `artex_api_401_then_200` / `api_auth_probe_success` for auth transitions; WAF telemetry for exploit payloads |
| Credential attack | Spraying, brute force, account-recovery abuse; one campaign had 151,000 failed sign-ins, peaking at 2,900 a minute | Many users failing from one source, or a high failure rate against one tenant | Suricata 4206028 and 4206032 (SSH, RDP, WinRM, any source), 4206031; Sigma `artex_signin_spray_azure`, `artex_logon_spray_windows` |
| Execution | Web server processes spawn shells; several short-lived web shells with incrementing names; database logging redirected to write script files | Shell children of web processes, bursts of distinct commands, clusters of new script files, database processes writing scripts | `artex_web_shell_*`, `artex_web_shell_burst`, `artex_webshell_cluster`, `artex_db_process_writes_script`, `artex_web_downloader_linux` |
| Credential access | Reads `.env`, config files, private keys, `/etc/shadow`; Kerberoasting and DCSync scripts; cloud secret stores | Several secret-file touches on one host in minutes | `artex_secret_sweep` |
| Lateral movement | Captured credentials reused over SSH and WinRM, RDP appears in detections, commands through cloud admin interfaces | An account reaching several hosts it has not used before, then recon or secret access there | Suricata 4206027; `eve_correlate.py` `fanout` (distinct new hosts, with baseline); Sigma `artex_logon_fanout`, `artex_fanout_then_secret_sweep` |
| Cloud identity | Credentials added to applications, roles assigned, an application assigning itself Global Administrator, service principal sign-ins across apps | Credential change plus role assignment by one identity in an hour; one IP failing secrets for several apps | `artex_cred_add_then_role`, `artex_role_assignment_by_app`, `artex_spn_multi_app_spray` |
| Exfil and C2 | Script delivery and output return through curl to rotating webhook.site URLs; database extraction; mass cloud-storage reads | Servers resolving or calling webhook.site | Suricata 4206022-4206024, 4206026; Sigma `artex_webhook_site_*` |

Kerberoasting and DCSync are mature detections elsewhere. Enable the Sigma community rules for those, and tag alerts so they join the chain below.

## The chain

Individual events are noisy by design, since ARTEX fires many attempts and most fail. Score by target (host, site, identity) over a window and escalate when stages stack:

1. **Probe.** ARTEX marker, offensive-tool agent, enumeration burst, or multi-path API `401 -> 200` transition against a site. Review when paired with another stage or high score.
2. **Foothold.** A web process spawns a shell, writes script files, or a database process writes a script. High priority alone.
3. **Credential and movement.** Secret sweep, then an account reaching new hosts, then recon or secret access there.
4. **Privilege.** Credential added and role assigned by one identity.

Microsoft reports privileged access in under three hours in several intrusions and about five minutes from a GitHub secret to Key Vault data in one case. Alert on stage 2 immediately and join probe-to-pivot within 24 hours (`eve_correlate.py` `probe_to_pivot`).

Risk scores used by `eve_correlate.py` (network/EVE signals) and suggested SIEM equivalents (host/identity signals); a total of 100 or more per entity merits review:

| Signal | Source | Score |
| --- | --- | --- |
| ARTEX marker (`SIDs 4206010–4206013`, `marker`) | `eve_correlate.py` | 20 |
| Offensive-tool agent alone (`tool_agent`) | `eve_correlate.py` | 10 |
| Enumeration burst, distributed enumeration, error flood, or server `curl`/`Wget` (`enum_burst`, `distributed_enum`, `error_flood`, `server_curl`) | `eve_correlate.py` | 30 |
| Multi-tool switching, remote-service spray, east-west fan-out, or `webhook.site` egress (`multi_tool`, `remote_service_spray`, `fanout`, `webhook_egress`) | `eve_correlate.py` | 40 |
| Multi-path API `401 -> 200` probe-then-success (`api_auth_probe_success`) | `eve_correlate.py` / Sigma `artex_api_401_then_200` | 50 |
| Probe-to-pivot 24h chain (`probe_to_pivot`) | `eve_correlate.py` | 100 |
| Secret sweep (`artex_secret_sweep`) | SIEM / Sigma | 40 |
| Web process shell or downloader (`artex_web_shell_*`, `artex_web_downloader_linux`) | SIEM / Sigma | 50 |
| Web shell cluster or burst (`artex_webshell_cluster`, `artex_web_shell_burst`) | SIEM / Sigma | 60 |
| Database process writes script or credential added then role assigned (`artex_db_process_writes_script`, `artex_cred_add_then_role`) | SIEM / Sigma | 70 |
| Fan-out then secret access (`artex_fanout_then_secret_sweep`) | SIEM / Sigma | 80 |

## Shared NAT, CGNAT, and reverse-proxy collisions

Per-source sequence detections (such as numbered probes, `enum_burst`, or `artex_api_401_then_200` / `api_auth_probe_success`) group by `(src_ip, target)` or `(c-ip, cs-host)`. Two common environments collapse multiple users onto one IP address:

- **Shared client egress (corporate NAT, campus Wi-Fi, VPN exit nodes, mobile CGNAT):** Unrelated users visiting the same web application share one public `src_ip`. One user's expired browser session hitting `401` across several SPA endpoints can coincide with another user's normal `200` API call from the same NAT pool.
- **Unforwarded reverse proxies or load balancers:** If the web tier logs the proxy's internal IP instead of the client IP, every external visitor appears as a single source.

**How to disambiguate before escalating or blocking:**
1. Restore real client IPs at trusted proxy boundaries (`mod_remoteip`, `ngx_http_realip_module`, or ALB `client_ip` / trusted `X-Forwarded-For`).
2. Corroborate bursts using **TLS session IDs / JA4 client fingerprints**, **HTTP User-Agent consistency**, and **session cookie or bearer-token `sub`/`client_id` lineage** to confirm whether the `401` probes and subsequent `200` belong to the same client session or an ordinary SPA token-refresh cycle.

## Tuning for noise and speed

- **Group by target.** Rotating sources defeat per-IP counts; `api_auth_probe_success` and `distributed_enum` roll risk up onto the target service (`hostname` or `dest_ip`) so entity scores accumulate on the asset under attack.
- **Keep windows short.** One to five minutes for volume and API `401 -> 200` transitions, fifteen to thirty for host/identity chains. Long windows fill with ordinary admin work and SPA token expirations.
- **Normalize URI paths.** Always strip query parameters from `cs-uri-stem` before running `value_count` correlations (see [`docs/sigma-field-mapping.md`](sigma-field-mapping.md)); `eve_correlate.py` strips `?query` and `#fragment` automatically.
- **Baseline fan-out.** The Suricata fan-out rule counts connections. `eve_correlate.py --baseline` counts only host pairs not seen in baseline logs. Maintain an allowlist of jump hosts, patch, backup and monitoring accounts.
- **Do not auto-block on volume or `401 -> 200` rules.** Shared NATs, expired SPA sessions, and authorized scanners produce similar bursts. Alert, corroborate session markers, then contain.
- **Expect quiet after loud.** After containment ARTEX resumes through new paths, so keep the alert open and watch for the same target from new sources.

## Limits

- Thresholds combine Microsoft's published hunt parameters (10 commands in 5 minutes, 3 secret-file types in 10 minutes, 3 apps from one IP, credential plus role within an hour) with operational defaults (`5` distinct API `401` paths within `5` minutes before `200`). Replay against your own traffic and tune per application.
- Host and cloud Sigma rules require endpoint or identity telemetry in a SIEM. Webserver Sigma rules include pySigma pipelines for Apache, Nginx, and AWS ALB ([`sigma/pipelines/`](../sigma/pipelines/)).
- Suricata rules and `tools/eve_correlate.py` are replayed offline in tests. Sigma rules and pipelines are checked for parsing, `SplunkBackend` conversion, field-name rewriting, and base-rule matching; correlation window state machines must still be validated in your target SIEM.
- Microsoft's post lists no LLM provider endpoints, hashes or IPs, so there is no network signature for model control traffic. Server egress to LLM APIs remains an environment-specific hunt hypothesis on hosts that should not initiate it.
