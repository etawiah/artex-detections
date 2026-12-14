"""Generate benign fixtures and check the rules without sending traffic."""
import argparse
from collections import Counter
from pathlib import Path
import json
import re
import subprocess
import tempfile

from scapy.all import DNS, DNSQR, Ether, IP, Raw, TCP, UDP, wrpcap
import yaml


ROOT = Path(__file__).resolve().parents[1]
SERVER = "192.0.2.10"
CLIENT_MAC = "02:00:00:00:00:01"
SERVER_MAC = "02:00:00:00:00:02"
HTTP_CASES = [
    ("ArtEx/1.0", "/", 4206010),
    ("norma/0.4", "/", 4206011),
    ("ExampleBrowser/1.0", "/zzz-nonexistent-xyz123?test=1", 4206012),
    ("pentest-probe-i123", "/", 4206013),
    ("martex/1.0 abnormalnorma/0.4", "/zzz-nonexistent-xyz123-extra", None),
    ("pentest-probe-i123suffix", "/index.html", None),
]
DNS_CASES = [
    ("www.ddduuuppp.com", 4206014),
    ("www.ddduuuppp.com.example", None),
]


def make_http(index, agent, path):
    client = f"198.51.100.{index}"
    port = 50000 + index
    outbound = Ether(src=CLIENT_MAC, dst=SERVER_MAC) / IP(src=client, dst=SERVER)
    inbound = Ether(src=SERVER_MAC, dst=CLIENT_MAC) / IP(src=SERVER, dst=client)
    request = f"GET {path} HTTP/1.1\r\nHost: test.example\r\nUser-Agent: {agent}\r\n\r\n"
    return [
        outbound / TCP(sport=port, dport=80, seq=100, flags="S"),
        inbound / TCP(sport=80, dport=port, seq=200, ack=101, flags="SA"),
        outbound / TCP(sport=port, dport=80, seq=101, ack=201, flags="A"),
        outbound / TCP(sport=port, dport=80, seq=101, ack=201, flags="PA") / Raw(request.encode()),
    ]


def write_fixture(path):
    packets = []
    expected = Counter()
    for index, (agent, uri, sid) in enumerate(HTTP_CASES, start=1):
        packets.extend(make_http(index, agent, uri))
        if sid is not None:
            expected[sid, f"198.51.100.{index}"] += 1

    for index, (domain, sid) in enumerate(DNS_CASES, start=20):
        client = f"192.0.2.{index}"
        query = DNS(id=index, rd=1, qd=DNSQR(qname=domain))
        packets.append(
            Ether(src=CLIENT_MAC, dst=SERVER_MAC) / IP(src=client, dst=SERVER)
            / UDP(sport=53000 + index, dport=53) / query
        )
        if sid is not None:
            expected[sid, client] += 1

    wrpcap(str(path), packets)
    return expected


def check_sigma():
    sigma_cases = {
        "artex-http-user-agent.yml": (0, 4206010, "c-useragent|re|i", re.IGNORECASE),
        "artex-http-baseline-path.yml": (1, 4206012, "cs-uri-stem|re", 0),
    }
    for name, (field, sid, key, flags) in sigma_cases.items():
        rule = yaml.safe_load((ROOT / "sigma" / name).read_text())
        expression = re.compile(rule["detection"]["selection"][key], flags)
        for event in HTTP_CASES:
            value = event[field].split("?", 1)[0] if field == 1 else event[field]
            if bool(expression.search(value)) != (event[2] == sid):
                raise SystemExit(f"{name}: unexpected match result for {value!r}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--suricata", default="suricata")
    args = parser.parse_args()
    check_sigma()

    with tempfile.TemporaryDirectory(prefix="artex-test-") as temporary:
        work = Path(temporary)
        capture = work / "synthetic.pcap"
        expected = write_fixture(capture)
        subprocess.run(
            [
                args.suricata, "-c", str(args.config.resolve()),
                "-S", str(ROOT / "suricata" / "artex.rules"), "-r", str(capture),
                "-l", str(work), "--set", "vars.address-groups.HOME_NET=[192.0.2.0/24]",
                "--set", "unix-command.enabled=no", "--runmode", "single",
            ],
            check=True,
        )
        with (work / "eve.json").open() as log:
            events = map(json.loads, log)
            observed = Counter(
                (event["alert"]["signature_id"], event["src_ip"])
                for event in events if event.get("event_type") == "alert"
            )
    if expected != observed:
        raise SystemExit(f"Unexpected Suricata matches. Expected {expected}; observed {observed}")
    print("Suricata: five expected alerts and zero lookalike alerts. Sigma: fixture checks passed.")


if __name__ == "__main__":
    main()
