#!/usr/bin/env python3
"""Correlate Suricata EVE JSON into ARTEX behavior findings. No SIEM required.

Reads eve.json files (http, dns, tls, flow and alert events), groups by target and time window,
and reports findings with a risk score per entity. Findings group by the service being hit, so
rotating source IPs still add up. Read-only: it never touches the network or Suricata.

Example:
  tools/eve_correlate.py /var/log/suricata/suricata_igb0/eve.json --home-net 192.168.0.0/16
  tools/eve_correlate.py today.json --baseline last30days.json --json
"""
import argparse
import ipaddress
import json
import re
import sys
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone

REMOTE_PORTS = {22, 3389, 5985, 5986}
ERROR_CODES = {403, 404}
TOOL_UA = {
    "sqlmap": r"sqlmap", "nikto": r"nikto", "nuclei": r"nuclei", "gobuster": r"gobuster", "ffuf": r"ffuf",
    "feroxbuster": r"feroxbuster", "wfuzz": r"wfuzz", "dirbuster": r"dirbuster", "hydra": r"\(hydra\)",
    "nmap-nse": r"nmap scripting engine", "masscan": r"masscan", "headless-chromium": r"headlesschrome",
}
TOOL_RE = {name: re.compile(pattern, re.I) for name, pattern in TOOL_UA.items()}
MARKER_UA = re.compile(r"(?:^|[^a-z0-9])(?:artex(?:-[a-z0-9_-]+)?|norma/[0-9][0-9.]*|pentest-probe-i[0-9]+)(?:/|[ ;)]|$)", re.I)
MARKER_SIDS = {4206010, 4206011, 4206012, 4206013}
WEBHOOK = re.compile(r"(?:^|\.)webhook\.site\.?(?::[0-9]+)?$", re.I)
CURL_UA = re.compile(r"^(?:curl|wget)/", re.I)
API_PREFIXES = ("/api/", "/v1/", "/v2/", "/v3/", "/graphql", "/rest/", "/oauth/", "/auth/")
# Risk scores for the entity roll-up. An entity at 100 or more is worth a person's time.
SCORES = {
    "marker": 20, "tool_agent": 10, "enum_burst": 30, "distributed_enum": 30, "error_flood": 30,
    "multi_tool": 40, "api_auth_probe_success": 50, "remote_service_spray": 40, "fanout": 40,
    "webhook_egress": 40, "server_curl": 30,
}
CHAIN_SCORE = 100


def parse_time(text):
    text = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", text)
    value = datetime.fromisoformat(text)
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.timestamp()


def load(paths):
    for path in paths:
        with open(path, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                try:
                    event = json.loads(line)
                    event["_ts"] = parse_time(event["timestamp"])
                except (ValueError, KeyError):
                    continue
                yield event


class Nets:
    def __init__(self, cidrs):
        self.nets = [ipaddress.ip_network(c, strict=False) for c in cidrs]

    def __contains__(self, ip):
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(address in net for net in self.nets)


def sliding(items, window, minimum, cooldown=None):
    """items: iterable of (ts, key, value). Yield (key, first_ts, last_ts, distinct_values) the first time a
    key holds at least `minimum` distinct values within `window` seconds, then stay quiet for `cooldown`."""
    cooldown = window if cooldown is None else cooldown
    buckets = defaultdict(deque)
    counts = defaultdict(Counter)
    quiet_until = {}
    for ts, key, value in sorted(items, key=lambda item: item[0]):
        queue, seen = buckets[key], counts[key]
        queue.append((ts, value))
        seen[value] += 1
        while queue and queue[0][0] < ts - window:
            _, old = queue.popleft()
            seen[old] -= 1
            if not seen[old]:
                del seen[old]
        if len(seen) >= minimum and ts >= quiet_until.get(key, 0):
            quiet_until[key] = ts + cooldown
            yield key, queue[0][0], ts, set(seen)


def target_of(event):
    http = event.get("http", {})
    return http.get("hostname") or event.get("dest_ip")


def api_stem(url):
    stem = (url or "").split("?", 1)[0].split("#", 1)[0]
    lowered = stem.lower()
    return lowered if lowered.startswith(API_PREFIXES) else None


def analyze(events, home, baseline_pairs=frozenset(), servers=None, thresholds=None):
    t = {"enum_paths": 50, "enum_window": 60, "dist_sources": 15, "dist_window": 300, "flood": 300, "flood_window": 60,
         "tools": 3, "tool_window": 1800, "api_401_paths": 5, "api_401_window": 300,
         "fanout_hosts": 4, "fanout_window": 1800, "spray_src": 20, "spray_dst": 200,
         "spray_sources": 10, "spray_window": 60, "chain_hours": 24}
    t.update(thresholds or {})
    findings = []

    def add(kind, ts, entity, detail, severity="medium", end=None, entity_type="host"):
        findings.append({"kind": kind, "time": ts, "end": end or ts, "entity": entity, "entity_type": entity_type,
                         "severity": severity, "detail": detail, "score": SCORES.get(kind, 0)})

    errors, tool_hits, api_auth_events, remote, fan_pairs = [], [], [], [], []
    markers = {}
    for event in events:
        kind, ts = event.get("event_type"), event["_ts"]
        src, dst = event.get("src_ip"), event.get("dest_ip")
        if kind == "http":
            http = event.get("http", {})
            agent, status, url = http.get("http_user_agent", "") or "", http.get("status"), http.get("url", "") or ""
            target = target_of(event)
            if status in ERROR_CODES:
                errors.append((ts, src, target, url))
            if src and target and status in (401, 200):
                stem = api_stem(url)
                if stem is not None:
                    api_auth_events.append((ts, 0 if status == 401 else 1, src, target, stem))
            for name, pattern in TOOL_RE.items():
                if pattern.search(agent):
                    tool_hits.append((ts, target, name, src))
                    add("tool_agent", ts, src, f"{name} agent against {target}", "low", entity_type="source")
            if MARKER_UA.search(agent) or url.split("?", 1)[0] == "/zzz-nonexistent-xyz123":
                if dst not in markers:
                    add("marker", ts, dst, f"ARTEX marker from {src} ({agent or url})", "medium")
                markers.setdefault(dst, ts)
            if src in home and WEBHOOK.search(http.get("hostname", "") or ""):
                add("webhook_egress", ts, src, "HTTP request to webhook.site", "high")
            if src in home and dst not in home and CURL_UA.search(agent) and (servers is None or src in servers):
                add("server_curl", ts, src, f"{agent} from a server to {target}", "medium")
        elif kind == "dns":
            record = event.get("dns", {})
            names = [q.get("rrname", "") for q in record.get("queries", [])] or [record.get("rrname", "")]
            if src in home and record.get("type") in ("query", "request", None):
                for name in names:
                    if WEBHOOK.search(name or ""):
                        add("webhook_egress", ts, src, f"DNS query for {name}", "high")
        elif kind == "tls":
            if src in home and WEBHOOK.search(event.get("tls", {}).get("sni", "") or ""):
                add("webhook_egress", ts, src, "TLS connection to webhook.site", "high")
        elif kind == "alert":
            if event.get("alert", {}).get("signature_id") in MARKER_SIDS:
                if dst not in markers:
                    add("marker", ts, dst, f"Suricata marker alert {event['alert']['signature_id']} from {src}", "medium")
                markers.setdefault(dst, ts)
        if kind in ("flow", "netflow") and event.get("proto", "").upper() == "TCP":
            port = event.get("dest_port")
            start = parse_time(event["flow"]["start"]) if event.get("flow", {}).get("start") else ts
            if port in REMOTE_PORTS:
                if src in home and dst in home:
                    fan_pairs.append((start, src, dst))
                elif src not in home and dst in home:
                    remote.append((start, src, dst))

    # Enumeration from one client, many paths
    for src, first, last, paths in sliding(((ts, s, u) for ts, s, _, u in errors), t["enum_window"], t["enum_paths"]):
        add("enum_burst", last, src, f"{len(paths)} distinct paths returned 403/404 in {int(last - first)}s", "medium", first, "source")
    # Many sources, one target (rotation)
    for target, first, last, sources in sliding(((ts, tgt, s) for ts, s, tgt, _ in errors), t["dist_window"], t["dist_sources"]):
        add("distributed_enum", last, target, f"{len(sources)} source IPs enumerating one site in {int(last - first)}s", "medium", first)
    # Error flood against one site, regardless of source
    flood = defaultdict(list)
    for ts, _, tgt, url in errors:
        flood[tgt].append(ts)
    for target, stamps in flood.items():
        stamps.sort()
        left, quiet = 0, 0
        for right, ts in enumerate(stamps):
            while stamps[left] < ts - t["flood_window"]:
                left += 1
            if right - left + 1 >= t["flood"] and ts >= quiet:
                add("error_flood", ts, target, f"{right - left + 1} 403/404 responses in {t['flood_window']}s", "medium", stamps[left])
                quiet = ts + t["flood_window"]
    # Several offensive tools against one site
    for target, first, last, tools in sliding(((ts, tgt, n) for ts, tgt, n, _ in tool_hits), t["tool_window"], t["tools"]):
        add("multi_tool", last, target, f"tools {sorted(tools)} in {int(last - first)}s (parallel chains or tool switching)", "high", first)
    # Multi-path API 401 probing from one source followed by a 200 on the same target
    api_queues = defaultdict(deque)
    api_counts = defaultdict(Counter)
    api_quiet = {}
    api_win = t["api_401_window"]
    for ts, order, src, target, stem in sorted(api_auth_events):
        key = (src, target)
        queue, seen = api_queues[key], api_counts[key]
        while queue and queue[0][0] < ts - api_win:
            _, old = queue.popleft()
            seen[old] -= 1
            if not seen[old]:
                del seen[old]
        if order == 0:
            queue.append((ts, stem))
            seen[stem] += 1
        elif len(seen) >= t["api_401_paths"] and ts >= api_quiet.get(key, 0):
            api_quiet[key] = ts + api_win
            add("api_auth_probe_success", ts, target,
                f"source {src} received 401 across {len(seen)} distinct API paths then 200 on {stem} in {int(ts - queue[0][0])}s",
                "high", queue[0][0])
    # Remote-service connections from outside: one source, or many sources at one host
    for src, first, last, dsts in sliding(((ts, s, (d, i)) for i, (ts, s, d) in enumerate(remote)), t["spray_window"], t["spray_src"]):
        add("remote_service_spray", last, src, f"{len(dsts)} connections to remote-service ports in {int(last - first)}s", "high", first, "source")
    by_dst = defaultdict(list)
    for ts, s, d in remote:
        by_dst[d].append((ts, s))
    for dst, rows in by_dst.items():
        rows.sort()
        left, quiet = 0, 0
        for right, (ts, _) in enumerate(rows):
            while rows[left][0] < ts - t["spray_window"]:
                left += 1
            window = rows[left:right + 1]
            if len(window) >= t["spray_dst"] and len({s for _, s in window}) >= t["spray_sources"] and ts >= quiet:
                add("remote_service_spray", ts, dst, f"{len(window)} connections from {len({s for _, s in window})} sources", "high", window[0][0])
                quiet = ts + t["spray_window"]
    # East-west fan-out to hosts this source has not touched before
    fresh = [(ts, s, d) for ts, s, d in fan_pairs if (s, d) not in baseline_pairs]
    for src, first, last, dsts in sliding(((ts, s, d) for ts, s, d in fresh), t["fanout_window"], t["fanout_hosts"]):
        add("fanout", last, src, f"{len(dsts)} new hosts over remote-service ports in {int(last - first)}s: {sorted(dsts)[:6]}", "high", first)

    # Chain: a probed host later behaves like a pivot (egress, curl, or fan-out)
    pivots = [f for f in findings if f["kind"] in ("webhook_egress", "server_curl", "fanout")]
    chains = []
    for host, probe_ts in markers.items():
        for f in pivots:
            if f["entity"] == host and 0 <= f["time"] - probe_ts <= t["chain_hours"] * 3600:
                chains.append({"kind": "probe_to_pivot", "time": f["time"], "end": f["time"], "entity": host, "entity_type": "host",
                               "severity": "critical", "score": CHAIN_SCORE,
                               "detail": f"ARTEX marker at {fmt(probe_ts)}, then {f['kind']} {round((f['time'] - probe_ts) / 3600, 1)}h later"})
                break
    findings.extend(chains)
    findings.sort(key=lambda f: f["time"])
    totals = Counter()
    for f in findings:
        totals[f["entity"]] += f["score"]
    return findings, totals


def fmt(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


def pairs_from(paths, home):
    found = set()
    for event in load(paths):
        if event.get("event_type") in ("flow", "netflow") and event.get("dest_port") in REMOTE_PORTS:
            if event.get("src_ip") in home and event.get("dest_ip") in home:
                found.add((event["src_ip"], event["dest_ip"]))
    return found


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("eve", nargs="+", help="eve.json files to analyze")
    parser.add_argument("--home-net", nargs="+", default=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"])
    parser.add_argument("--baseline", nargs="*", default=[], help="older eve.json files; host pairs seen there are not new")
    parser.add_argument("--servers", nargs="*", help="server CIDRs; limits the curl/wget egress finding to them")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--min-score", type=int, default=0, help="only print entities at or above this total")
    args = parser.parse_args(argv)
    home = Nets(args.home_net)
    servers = Nets(args.servers) if args.servers else None
    baseline = pairs_from(args.baseline, home) if args.baseline else frozenset()
    findings, totals = analyze(load(args.eve), home, baseline, servers)
    if args.json:
        json.dump({"findings": findings, "entity_scores": totals}, sys.stdout, indent=1)
        return 0
    for f in findings:
        if totals[f["entity"]] >= args.min_score:
            print(f"{fmt(f['time'])} {f['severity']:<8} {f['kind']:<22} {f['entity']:<22} {f['detail']}")
    print("\nEntity totals (100 or more merits review):")
    for entity, score in totals.most_common(15):
        if score >= args.min_score:
            print(f"  {score:>4}  {entity}{'   <-- review' if score >= CHAIN_SCORE else ''}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
