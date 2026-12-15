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

    baseline = frozenset({("192.0.2.201", f"192.0.2.{20 + i}") for i in range(5)})
    found, totals = kinds(events, baseline_pairs=baseline)

    must = {("enum_burst", "198.51.100.1"), ("distributed_enum", "rot.example"), ("multi_tool", "tools.example"),
            ("fanout", "192.0.2.200"), ("webhook_egress", "192.0.2.60"), ("webhook_egress", "192.0.2.62"),
            ("webhook_egress", "192.0.2.30"), ("probe_to_pivot", "192.0.2.30"), ("server_curl", "192.0.2.65"),
            ("marker", "192.0.2.30")}
    must_not = {("enum_burst", "198.51.100.2"), ("fanout", "192.0.2.201"), ("webhook_egress", "192.0.2.61"),
                ("probe_to_pivot", "192.0.2.31"), ("server_curl", "192.0.2.66")}
    problems = [f"missing {m}" for m in sorted(must - found)] + [f"unexpected {m}" for m in sorted(must_not & found)]
    if totals["192.0.2.30"] < ec.CHAIN_SCORE:
        problems.append("probed pivot host should reach the review score")
    if problems:
        raise SystemExit("\n".join(problems))
    # without a baseline the second source also fans out
    found_nb, _ = kinds(events)
    if ("fanout", "192.0.2.201") not in found_nb:
        raise SystemExit("fan-out should fire without a baseline")
    print(f"EVE correlator: {len(must)} findings fired, {len(must_not)} near-misses quiet, baseline honored.")


if __name__ == "__main__":
    main()
