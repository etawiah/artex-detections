# ARTEX detection pack

Community-maintained, alert-only detections for ARTEX-associated probing, a historical campaign indicator, and the behaviors Microsoft documents after entry. The pack includes five marker signatures and two Sigma rules for HTTP access logs, thirteen Suricata behavior signatures, an EVE correlator, 16 Sigma behavior rules with 13 correlations, and reproducible offline tests.

| Signal | Where to look | How to interpret it |
| --- | --- | --- |
| ARTEX-branded user agent | Suricata HTTP or web logs | Probe lead. Check the target, response, and whether testing was authorized. Client headers can be set arbitrarily. |
| Distinctive missing path or numbered probe user agent | Suricata HTTP; the missing path also has a Sigma rule | Corroborate with other requests from the same client and activity that followed. |
| Versioned `norma` user agent | Suricata HTTP | Low-confidence context. Investigate alongside another signal. |
| Historical BLOODALCHEMY DNS indicators | Suricata DNS at the client-to-resolver observation point | Campaign lead. Confirm which endpoint made the query and check subsequent connections and endpoint activity. |

## Behavioral layer

Marker rules catch what ARTEX calls itself. The behavioral layer catches what it does, and it is built for a Suricata sensor with no SIEM: machine-speed enumeration from rotating sources, credential spraying against SSH, RDP and WinRM, east-west fan-out, webhook.site exfiltration staging, and curl delivery from servers. See [docs/behavioral-detection.md](docs/behavioral-detection.md) for the stage map and scoring, and [docs/pfsense.md](docs/pfsense.md) for where to run it.

- `suricata/artex-behavior.rules` thirteen network behavior signatures (SIDs 4206020-4206032).
- `tools/eve_correlate.py` reads Suricata `eve.json` and finds distinct-host fan-out with a baseline, many-IPs-one-target enumeration, tool switching, and probe-to-pivot chains, with a risk score per entity.
- `sigma/behavior/` and `sigma/correlation/` the endpoint and identity side (web shells, secret sweeps, cloud role abuse). They need host and identity logs in a SIEM.

## Deployment

- **Suricata.** Review the five local SIDs for collisions. Set `HOME_NET` for the protected services and DNS clients at each observation point. Use a verified passive sensor or alert-only mode. Some integrations can block on alerts even when a signature says `alert`. Validate the complete candidate ruleset and compare it with the running ruleset before applying a change. Verify alert delivery and volume after applying. Keep a rollback that restores the previous effective ruleset.
- **Sigma.** Map `c-useragent` and `cs-uri-stem` to the fields in your reverse proxy or web logs before converting the rules to queries for your platform. The URI rule expects the path without the query string. Verify regular-expression support and run positive and negative samples against the converted queries. HTTPS usually hides headers and paths from a network sensor. Use the logs from the service that terminates TLS. Encrypted DNS similarly needs resolver or endpoint visibility.
- **Tuning.** The Suricata rules limit repeat alerts per signature and source to one in five minutes. A proxy or shared resolver can combine clients under one address. Confirm the originating device from trusted logs before acting.

## Triage

Start with the exact time, destination, response status, and whether the activity was authorized. Review successful requests and nearby endpoint and identity events. New privileged accounts or grants, unusual child processes from a web server, or unexpected egress after successful requests merit higher-priority review. Assess these behaviors even when tool attribution is unclear. Treat historical IPs from advisories as dated hunting leads. For a suspicious container, verify the digest and runtime state against published research from trusted inventory without fetching or running it.

## Offline tests

Use Suricata with EVE alert output enabled, Python 3, Scapy and PyYAML. The test generates packets and invokes Suricata offline. It sends no network traffic.

```sh
python3 tests/replay.py --config /etc/suricata/suricata.yaml
python3 tests/replay_behavior.py --config /etc/suricata/suricata.yaml
python3 tests/test_eve_correlate.py
python3 tests/test_behavior.py   # Sigma; needs pysigma and pysigma-backend-splunk
```

The test expects exactly one alert for each signature and zero for the lookalikes. It also checks the Sigma regular expressions against the corresponding synthetic web events. SIEM backend conversion still needs to be verified in the environment where the rules will run.

## Sources

- [FBI ARTEX indicators and investigation guidance](https://www.ic3.gov/PSA/2026/PSA261205)
- [Microsoft threat research](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)
- [Google Threat Intelligence research](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks)
- [CrowdStrike reporting on historical BLOODALCHEMY infrastructure](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/)
- [Ostorlab research on a backdoored ARTEX container image](https://blog.ostorlab.co/artex-backdoored-docker-image-root-shell.html)
- [Suricata offline test options](https://docs.suricata.io/en/latest/manpages/suricata.html) and [Sigma log-source guidance](https://sigmahq.io/docs/basics/log-sources.html)

Original rules, documentation and test code are available under the [MIT License](LICENSE).
