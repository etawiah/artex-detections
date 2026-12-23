"""Synthetic EVE events through tools/eve_correlate.py: positives fire, near-misses stay quiet."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import eve_correlate as ec  # noqa: E402

HOME = ec.Nets(["192.0.2.0/24"])
T0 = 1_800_000_000.0


def iso(ts):
    from datetime import datetime, timezone
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000000+0000")


def ev(kind, ts, src, dst, **extra):
    return {"timestamp": iso(ts), "_ts": ts, "event_type": kind, "src_ip": src, "dest_ip": dst, **extra}


def http(ts, src, dst, url="/", status=200, agent="Mozilla/5.0", host="app.example"):
    return ev("http", ts, src, dst, http={"hostname": host, "url": url, "status": status, "http_user_agent": agent})


def flow(ts, src, dst, port=22):
    return ev("flow", ts, src, dst, proto="TCP", dest_port=port, flow={"start": iso(ts)})


def kinds(events, **kwargs):
    findings, totals = ec.analyze(events, HOME, **kwargs)
    return {(f["kind"], f["entity"]) for f in findings}, totals


def main():
    events = []
    # enumeration: 60 paths in 30s from one client fires; 30 paths does not
    events += [http(T0 + i * 0.5, "198.51.100.1", "192.0.2.10", f"/p{i}", 404) for i in range(60)]
    events += [http(T0 + i, "198.51.100.2", "192.0.2.11", f"/q{i}", 404, host="other.example") for i in range(30)]
    # rotation: 20 sources, one path each, same site
    events += [http(T0 + 100 + i, f"198.51.100.{50 + i}", "192.0.2.12", "/x", 403, host="rot.example") for i in range(20)]
    # three tools against one site from different IPs
    for i, agent in enumerate(("sqlmap/1.8", "Nuclei - Open-source", "ffuf/2.1")):
        events.append(http(T0 + 200 + i, f"198.51.100.{90 + i}", "192.0.2.13", "/", 200, agent, "tools.example"))
    # fan-out: 5 new hosts fires, a known pair is ignored via baseline
    events += [flow(T0 + 300 + i, "192.0.2.200", f"192.0.2.{20 + i}") for i in range(5)]
    events += [flow(T0 + 300 + i, "192.0.2.201", f"192.0.2.{20 + i}") for i in range(5)]
    # webhook.site via DNS v3, TLS SNI and HTTP host; lookalike stays quiet
    events.append(ev("dns", T0 + 400, "192.0.2.60", "192.0.2.1", dns={"type": "request", "queries": [{"rrname": "a.webhook.site"}]}))
    events.append(ev("dns", T0 + 401, "192.0.2.61", "192.0.2.1", dns={"type": "request", "queries": [{"rrname": "webhook.site.example.com"}]}))
    events.append(ev("tls", T0 + 402, "192.0.2.62", "203.0.113.5", tls={"sni": "hook.webhook.site"}))
    # probe then pivot: marker alert on 192.0.2.30, then that host calls out within hours
    events.append(ev("alert", T0 + 500, "198.51.100.77", "192.0.2.30", alert={"signature_id": 4206010}))
    events.append(ev("tls", T0 + 500 + 7200, "192.0.2.30", "203.0.113.5", tls={"sni": "x.webhook.site"}))
    # same pivot behavior on a host that was never probed: no chain
    events.append(ev("tls", T0 + 9000, "192.0.2.31", "203.0.113.5", tls={"sni": "x.webhook.site"}))
    # server curl egress
    events.append(http(T0 + 600, "192.0.2.65", "203.0.113.9", "/x", 200, "curl/8.5.0", "files.example.net"))
    events.append(http(T0 + 601, "192.0.2.66", "203.0.113.9", "/x", 200, "Mozilla/5.0", "files.example.net"))
    # multi-path API 401 -> 200 probe-then-success: 5 distinct API stems + 200 within 180s fires
    api_paths = ("/api/users?page=1", "/api/users?page=2", "/v1/tokens", "/v2/orders", "/graphql", "/auth/session")
    for i, path in enumerate(api_paths):
        events.append(http(T0 + 700 + i * 10, "198.51.100.120", "192.0.2.40", path, 401, host="api-pos.example"))
    events.append(http(T0 + 880, "198.51.100.120", "192.0.2.40", "/v1/tokens", 200, host="api-pos.example"))
    # negative 1: only 2 distinct API 401 stems (with query variants) + 200 stays quiet
    for i, path in enumerate(("/api/users?a=1", "/api/users?a=2", "/v1/tokens?x=1", "/v1/tokens?x=2", "/v1/tokens?x=3")):
        events.append(http(T0 + 700 + i * 10, "198.51.100.121", "192.0.2.41", path, 401, host="api-neg-few.example"))
    events.append(http(T0 + 800, "198.51.100.121", "192.0.2.41", "/v1/tokens", 200, host="api-neg-few.example"))
    # negative 2: 5 non-API 404s (and 5 non-API 401s) + 200 stays quiet
    for i in range(5):
        events.append(http(T0 + 700 + i * 5, "198.51.100.122", "192.0.2.42", f"/page-{i}", 404, host="api-neg-nonapi.example"))
        events.append(http(T0 + 730 + i * 5, "198.51.100.122", "192.0.2.42", f"/admin-{i}", 401, host="api-neg-nonapi.example"))
    events.append(http(T0 + 790, "198.51.100.122", "192.0.2.42", "/api/status", 200, host="api-neg-nonapi.example"))
    # negative 3: 5 distinct API 401 stems but 200 arrives outside 300s window (400s later) stays quiet
    for i, path in enumerate(("/api/a", "/v1/b", "/v2/c", "/v3/d", "/rest/e")):
        events.append(http(T0 + 700 + i * 5, "198.51.100.123", "192.0.2.43", path, 401, host="api-neg-expired.example"))
    events.append(http(T0 + 1150, "198.51.100.123", "192.0.2.43", "/api/a", 200, host="api-neg-expired.example"))

    baseline = frozenset({("192.0.2.201", f"192.0.2.{20 + i}") for i in range(5)})
    found, totals = kinds(events, baseline_pairs=baseline)

    must = {("enum_burst", "198.51.100.1"), ("distributed_enum", "rot.example"), ("multi_tool", "tools.example"),
            ("fanout", "192.0.2.200"), ("webhook_egress", "192.0.2.60"), ("webhook_egress", "192.0.2.62"),
            ("webhook_egress", "192.0.2.30"), ("probe_to_pivot", "192.0.2.30"), ("server_curl", "192.0.2.65"),
            ("marker", "192.0.2.30"), ("api_auth_probe_success", "api-pos.example")}
    must_not = {("enum_burst", "198.51.100.2"), ("fanout", "192.0.2.201"), ("webhook_egress", "192.0.2.61"),
                ("probe_to_pivot", "192.0.2.31"), ("server_curl", "192.0.2.66"),
                ("api_auth_probe_success", "api-neg-few.example"),
                ("api_auth_probe_success", "api-neg-nonapi.example"),
                ("api_auth_probe_success", "api-neg-expired.example")}
    problems = [f"missing {m}" for m in sorted(must - found)] + [f"unexpected {m}" for m in sorted(must_not & found)]
    if totals["192.0.2.30"] < ec.CHAIN_SCORE:
        problems.append("probed pivot host should reach the review score")
    if totals["api-pos.example"] != 50:
        problems.append(f"expected api-pos.example score 50, got {totals['api-pos.example']}")
    if problems:
        raise SystemExit("\n".join(problems))
    # without a baseline the second source also fans out
    found_nb, _ = kinds(events)
    if ("fanout", "192.0.2.201") not in found_nb:
        raise SystemExit("fan-out should fire without a baseline")
    print(f"EVE correlator: {len(must)} findings fired, {len(must_not)} near-misses quiet, baseline honored.")


if __name__ == "__main__":
    main()
