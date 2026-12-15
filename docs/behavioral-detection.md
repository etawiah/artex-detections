# ARTEX behavioral detection

The original pack matches ARTEX-specific markers: user agents, a baseline probe path, and historical DNS. Those are easy to change and say nothing about what happens after entry. This layer detects the behaviors Microsoft documents, which an operator cannot remove without defeating the tool's purpose: speed, volume, tool switching, credential reuse and privilege escalation.

Treat the behaviors as agentic-intrusion patterns, not ARTEX fingerprints. Most are shared with other offensive frameworks, so a hit means "behaves like ARTEX", and a hit together with an ARTEX marker raises confidence.

## What to watch, by stage

| Stage | Documented behavior (Microsoft, Nov 2026) | How it shows up | Coverage |
| --- | --- | --- | --- |
| Recon | Port and service scans, DNS enumeration, HTTP probing, harvesting JavaScript bundles, source maps and API docs, REST, WebSocket and SSE endpoint enumeration | 403/404 bursts across many paths, requests for `.map` files and API docs, offensive-tool user agents including headless Chromium | `artex_enum_burst`, `artex_distributed_enum`, `artex_request_flood`, `artex_target_multi_tool`, Suricata 4206020, 4206021, 4206025, 4206029-4206031 |
| Speed | Machine-speed bursts, automatic retry of technique variants, two or three chains in parallel, restart through new paths after containment | Request rates and error rates no person produces, several tool types against one target at once, the same target reappearing from new sources after a block | Same rules, grouped by target; `eve_correlate.py` `distributed_enum`, `error_flood`, `multi_tool` |
| Rotation | Source IPs, user agents, VPN, proxy and Tor rotate when blocked | Per-IP thresholds never fire; many sources against one target does | `artex_distributed_enum` groups by site, not client |
| Initial access | SQL injection, template injection, XXE, file upload, auth bypass, IDOR, known CVEs | Mostly in application and WAF logs. Not covered here because the signatures are application specific | Out of scope; use your WAF telemetry |
| Credential attack | Spraying, brute force, account-recovery abuse; one campaign had 151,000 failed sign-ins, peaking at 2,900 a minute | Many users failing from one source, or a high failure rate against one tenant | Suricata 4206028 and 4206032 (SSH, RDP, WinRM, any source), 4206031; Sigma `artex_signin_spray_azure`, `artex_logon_spray_windows` |
| Execution | Web server processes spawn shells; several short-lived web shells with incrementing names; database logging redirected to write script files | Shell children of web processes, bursts of distinct commands, clusters of new script files, database processes writing scripts | `artex_web_shell_*`, `artex_web_shell_burst`, `artex_webshell_cluster`, `artex_db_process_writes_script`, `artex_web_downloader_linux` |
| Credential access | Reads `.env`, config files, private keys, `/etc/shadow`; Kerberoasting and DCSync scripts; cloud secret stores | Several secret-file touches on one host in minutes | `artex_secret_sweep` |
| Lateral movement | Captured credentials reused over SSH and WinRM, RDP appears in detections, commands through cloud admin interfaces | An account reaching several hosts it has not used before, then recon or secret access there | Suricata 4206027; `eve_correlate.py` `fanout` (distinct new hosts, with baseline); Sigma `artex_logon_fanout`, `artex_fanout_then_secret_sweep` |
| Cloud identity | Credentials added to applications, roles assigned, an application assigning itself Global Administrator, service principal sign-ins across apps | Credential change plus role assignment by one identity in an hour; one IP failing secrets for several apps | `artex_cred_add_then_role`, `artex_role_assignment_by_app`, `artex_spn_multi_app_spray` |
| Exfil and C2 | Script delivery and output return through curl to rotating webhook.site URLs; database extraction; mass cloud-storage reads | Servers resolving or calling webhook.site | Suricata 4206022-4206024, 4206026; Sigma `artex_webhook_site_*` |

Kerberoasting and DCSync are mature detections elsewhere. Enable the Sigma community rules for those, and tag alerts so they join the chain below.

## The chain

Individual events are noisy by design, since ARTEX fires many attempts and most fail. Score by target (host, site, identity) over a window and escalate when stages stack:

1. **Probe.** ARTEX marker, offensive-tool agent, or enumeration burst against a site. Low priority alone.
2. **Foothold.** A web process spawns a shell, writes script files, or a database process writes a script. High priority alone.
3. **Credential and movement.** Secret sweep, then an account reaching new hosts, then recon or secret access there.
4. **Privilege.** Credential added and role assigned by one identity.

Microsoft reports privileged access in under three hours in several intrusions and about five minutes from a GitHub secret to Key Vault data in one case. Alert on stage 2 immediately and join probe-to-pivot within 24 hours (`eve_correlate.py` `probe_to_pivot`).

Risk scores used by `eve_correlate.py`; a total of 100 or more per entity merits review:

| Signal | Score |
| --- | --- |
| ARTEX marker (SIDs 4206010-4206013) | 20 |
| Distributed enumeration, request flood, multi-tool | 30 |
| Offensive-tool agent alone | 10 |
| Web shell cluster or burst | 60 |
| Web process shell or downloader | 50 |
| Database process writes script | 70 |
| Secret sweep | 40 |
| Fan-out to new hosts | 40 |
| Fan-out then secret access | 80 |
| Credential added then role assigned | 70 |
| webhook.site from a server | 40 |

## Tuning for noise and speed

- **Group by target.** Rotating sources defeat per-IP counts. Use `cs-host`, `Computer` and the identity instead.
- **Keep windows short.** One to five minutes for volume, fifteen to thirty for chains. Long windows fill with ordinary admin work.
- **Baseline fan-out.** The Suricata fan-out rule counts connections. `eve_correlate.py --baseline` counts only host pairs not seen in the baseline logs. Maintain an allowlist of jump hosts, patch, backup and monitoring accounts.
- **Do not auto-block on volume rules.** Shared NATs and scanners you run produce the same pattern. Alert, then confirm.
- **Expect quiet after loud.** After containment ARTEX resumes through new paths, so keep the alert open and watch for the same target from new sources.

## Limits

- The thresholds are starting values from Microsoft's published hunt parameters where it gives them (10 commands in 5 minutes, 3 secret-file types in 10 minutes, 3 apps from one IP, credential plus role within an hour) and judgment elsewhere. Replay against your own logs.
- The Sigma rules need endpoint or identity logs, which a network sensor does not see. They are inert until you ship those logs somewhere. Field names follow Sigma conventions. Map `Computer`, `InitiatedBy`, `InitiatedByApp`, `cs-host` and the Azure fields to your pipeline, and add the custom log source `serviceprincipalsigninlogs`.
- Suricata rules and the EVE correlator are replayed in tests (Suricata 8.0.8). Sigma rules are checked for parsing, conversion and base-rule logic only; their correlation thresholds are not executed.
- Microsoft's post lists no LLM endpoints, hashes or IPs, so there is no network indicator for the model traffic. Server egress to LLM provider APIs is a reasonable hunt on hosts that should not make it, but it is a hypothesis and not a documented behavior.
