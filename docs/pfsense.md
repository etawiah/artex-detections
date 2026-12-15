# Running the pack on pfSense Suricata

Tested against Suricata 7.0.3 and 8.0.8 offline (rules load without warnings, 13 behavior and 5 marker signatures fire on synthetic traffic, lookalikes stay silent). Your engine is 8.0.7 under pfSense-pkg-suricata 7.0.10. Menu labels differ between package versions, so treat the names below as pointers.

## Where Suricata sits decides what it can see

- **WAN interface.** Sees inbound probing: marker rules, enumeration, floods, SYN sweeps, SSH/RDP/WinRM connection rates. Outbound traffic from inside shows the WAN address, so egress rules (webhook.site, curl) cannot name the internal host. Add the WAN address to HOME_NET for this interface, since inbound packets are addressed to it before NAT.
- **LAN or VLAN interfaces.** Needed for egress (webhook.site, curl from servers) and for east-west fan-out between VLANs. Run the pack here too.
- **Same-subnet traffic never reaches pfSense.** Lateral movement inside one VLAN is invisible to this sensor. Put servers on their own VLAN so server-to-server traffic crosses the firewall, or add a SPAN/mirror port.
- **HTTPS hides paths and user agents.** HTTP-based rules (user agents, 404 floods, source maps, curl) need cleartext: a plain-HTTP service, or the segment behind a reverse proxy that terminates TLS. DNS, TLS SNI and connection-rate rules work regardless.

## Install

1. Services > Suricata > the interface > Rules. Add `artex.rules` and `artex-behavior.rules` as custom rules (the package's custom rules file takes pasted rule lines), or load them from a rules directory you maintain.
2. Set HOME_NET for the interface (Pass List / Home Net). For 4206026 (curl or wget from a server), define the HTTP servers variable in the interface's server variables so workstations do not trigger it.
3. Keep **Block Offenders off** for these rules. The volume rules fire on shared NATs, scanners you run and load tests. Alert, review, then block by hand.
4. Enable EVE JSON output for the interface with HTTP, DNS, TLS and flow event types if your package offers them. The correlator needs them.
5. Validate on the firewall before restarting the interface, using the generated suricata.yaml for that interface: `suricata -T -c <that yaml> -S <rules file>`.

## Correlate

Copy the interface's `eve.json` (under `/var/log/suricata/`) to any machine with Python 3 and run:

```sh
python3 tools/eve_correlate.py eve.json --home-net 192.168.1.0/24 10.0.0.0/8
python3 tools/eve_correlate.py today.json --baseline last-month.json   # fan-out counts only new host pairs
python3 tools/eve_correlate.py eve.json --servers 192.168.10.0/24      # limit curl/wget finding to servers
```

For a WAN sensor, set `--home-net` to include the WAN address. Findings group by the target, so rotating source IPs still add up, and an entity reaching 100 or more is worth your time. The correlator is read-only.

## Tests

```sh
python3 tests/replay.py --config /etc/suricata/suricata.yaml
python3 tests/replay_behavior.py --config /etc/suricata/suricata.yaml
python3 tests/test_eve_correlate.py
python3 tests/test_behavior.py      # Sigma; needs pysigma and pysigma-backend-splunk
```
