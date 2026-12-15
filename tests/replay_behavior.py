"""Replay synthetic traffic through Suricata to check the behavior rules. Sends no network traffic.
Each case expects exactly the listed SID for the listed source, and the negative cases expect none."""
import argparse
import json
import struct
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

from scapy.all import DNS, DNSQR, Ether, IP, Raw, TCP, UDP, wrpcap

ROOT = Path(__file__).resolve().parents[1]
CMAC, SMAC = "02:00:00:00:00:01", "02:00:00:00:00:02"
clock = [1_800_000_000.0]
packets = []
expected = Counter()


def emit(pkt, step=0.001):
    clock[0] += step
    pkt.time = clock[0]
    packets.append(pkt)


def l3(src, dst, forward):
    a, b = (src, dst) if forward else (dst, src)
    macs = (CMAC, SMAC) if forward else (SMAC, CMAC)
    return Ether(src=macs[0], dst=macs[1]) / IP(src=a, dst=b)


class Conn:
    """One TCP connection with correct sequence numbers."""
    def __init__(self, client, server, sport, dport):
        self.c, self.s, self.sp, self.dp = client, server, sport, dport
        self.cseq, self.sseq = 1000, 5000
        emit(l3(client, server, True) / TCP(sport=sport, dport=dport, seq=self.cseq, flags="S"))
        emit(l3(client, server, False) / TCP(sport=dport, dport=sport, seq=self.sseq, ack=self.cseq + 1, flags="SA"))
        self.cseq += 1
        self.sseq += 1
        emit(l3(client, server, True) / TCP(sport=sport, dport=dport, seq=self.cseq, ack=self.sseq, flags="A"))

    def send(self, data, step=0.002):
        emit(l3(self.c, self.s, True) / TCP(sport=self.sp, dport=self.dp, seq=self.cseq, ack=self.sseq, flags="PA") / Raw(data), step)
        self.cseq += len(data)
        emit(l3(self.c, self.s, False) / TCP(sport=self.dp, dport=self.sp, seq=self.sseq, ack=self.cseq + 1, flags="A"))

    def reply(self, data, step=0.002):
        emit(l3(self.c, self.s, False) / TCP(sport=self.dp, dport=self.sp, seq=self.sseq, ack=self.cseq, flags="PA") / Raw(data), step)
        self.sseq += len(data)
        emit(l3(self.c, self.s, True) / TCP(sport=self.sp, dport=self.dp, seq=self.cseq, ack=self.sseq, flags="A"))


def get(path, agent="Mozilla/5.0 Chrome/120", host="app.example"):
    return f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {agent}\r\n\r\n".encode()


def resp(code):
    return f"HTTP/1.1 {code} X\r\nContent-Length: 0\r\n\r\n".encode()


def syns(src, dst, port, count, base_sport=40000):
    for i in range(count):
        emit(l3(src, dst, True) / TCP(sport=base_sport + i, dport=port, seq=1, flags="S"), 0.0005)


def client_hello(sni):
    name = sni.encode()
    server_name = struct.pack("!BH", 0, len(name)) + name
    sni_list = struct.pack("!H", len(server_name)) + server_name
    extension = struct.pack("!HH", 0, len(sni_list)) + sni_list
    body = b"\x03\x03" + b"\x11" * 32 + b"\x00" + struct.pack("!H", 2) + b"\x13\x01" + b"\x01\x00" + struct.pack("!H", len(extension)) + extension
    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def expect(sid, src, count=1):
    expected[(sid, src)] += count


SERVER, OUTSIDE = "192.0.2.10", "198.51.100.50"


def build():
    # 4206025 tool UA, plus a normal browser that must not alert
    c = Conn("198.51.100.1", SERVER, 50001, 80); c.send(get("/", "sqlmap/1.8")); c.reply(resp(200)); expect(4206025, "198.51.100.1")
    c = Conn("198.51.100.2", SERVER, 50002, 80); c.send(get("/", "Mozilla/5.0 Chrome/120 Safari/537.36")); c.reply(resp(200))
    # 4206030 source maps: five requests alert, three do not
    c = Conn("198.51.100.3", SERVER, 50003, 80)
    for i in range(6):
        c.send(get(f"/static/app{i}.js.map")); c.reply(resp(200))
    expect(4206030, "198.51.100.3")
    c = Conn("198.51.100.4", SERVER, 50004, 80)
    for i in range(3):
        c.send(get(f"/static/app{i}.js.map")); c.reply(resp(200))
    # 4206020 request flood against one service from rotating sources, counted by destination
    for k in range(6):
        src = f"198.51.100.{60 + k}"
        c = Conn(src, SERVER, 51000 + k, 80)
        for i in range(110):
            c.send(get(f"/p{k}-{i}"), 0.0005); c.reply(resp(200), 0.0005)
    expect(4206020, None)
    # 4206029 404 flood served by one service, 4206031 401 burst
    c = Conn("198.51.100.20", SERVER, 52001, 80)
    for i in range(320):
        c.send(get(f"/nope{i}"), 0.0005); c.reply(resp(404), 0.0005)
    expect(4206029, SERVER)
    c = Conn("198.51.100.21", SERVER, 52002, 80)
    for i in range(110):
        c.send(get("/login"), 0.0005); c.reply(resp(401), 0.0005)
    expect(4206031, SERVER)
    # 4206021 SYN sweep and 4206032 / 4206028 remote-service connection rates
    syns("198.51.100.30", SERVER, 8080, 320)
    expect(4206021, "198.51.100.30")
    syns("198.51.100.31", SERVER, 22, 25)
    expect(4206032, "198.51.100.31")
    for k in range(15):
        syns(f"198.51.100.{100 + k}", "192.0.2.11", 3389, 15, 41000 + k * 30)
    expect(4206028, None)
    # a handful of SSH connections must not alert
    syns("198.51.100.32", SERVER, 22, 5)
    # 4206027 east-west fan-out
    for dst in range(20, 35):
        syns("192.0.2.200", f"192.0.2.{dst}", 22, 1, 42000 + dst)
    expect(4206027, "192.0.2.200")
    syns("192.0.2.201", "192.0.2.20", 22, 3, 43000)
    # 4206022 / 4206023 / 4206024 webhook.site, and lookalikes that must not alert
    for qn, sid in (("a1.webhook.site", 4206022), ("notwebhook.site.example", None)):
        emit(l3("192.0.2.60", SERVER, True) / UDP(sport=53100, dport=53) / DNS(id=7, rd=1, qd=DNSQR(qname=qn)))
        if sid:
            expect(sid, "192.0.2.60")
    c = Conn("192.0.2.61", OUTSIDE, 53200, 443); c.send(client_hello("hook.webhook.site")); expect(4206023, "192.0.2.61")
    c = Conn("192.0.2.62", OUTSIDE, 53201, 443); c.send(client_hello("example.org"))
    c = Conn("192.0.2.63", OUTSIDE, 53202, 80); c.send(get("/abc", "Mozilla/5.0", "webhook.site")); expect(4206024, "192.0.2.63")
    c = Conn("192.0.2.64", OUTSIDE, 53203, 80); c.send(get("/abc", "Mozilla/5.0", "webhook.site.example.com"))
    # 4206026 server curl egress; wget too; a browser UA must not alert
    c = Conn("192.0.2.65", OUTSIDE, 53300, 80); c.send(get("/x", "curl/8.5.0", "files.example.net")); expect(4206026, "192.0.2.65")
    c = Conn("192.0.2.66", OUTSIDE, 53301, 80); c.send(get("/x", "Mozilla/5.0 Chrome/120", "files.example.net"))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--suricata", default="suricata")
    parser.add_argument("--keep-eve", type=Path, help="copy the generated eve.json here for correlator tests")
    args = parser.parse_args()
    build()
    with tempfile.TemporaryDirectory(prefix="artex-behavior-") as tmp:
        work = Path(tmp)
        wrpcap(str(work / "t.pcap"), packets)
        subprocess.run([args.suricata, "-c", str(args.config.resolve()), "-S", str(ROOT / "suricata" / "artex-behavior.rules"),
                        "-r", str(work / "t.pcap"), "-l", str(work), "--set", "vars.address-groups.HOME_NET=[192.0.2.0/24]",
                        "--set", "unix-command.enabled=no", "--runmode", "single"], check=True, capture_output=True)
        if args.keep_eve:
            args.keep_eve.write_bytes((work / "eve.json").read_bytes())
        observed = Counter()
        for line in (work / "eve.json").open():
            event = json.loads(line)
            if event.get("event_type") == "alert":
                observed[event["alert"]["signature_id"]] += 1
                observed[(event["alert"]["signature_id"], event["src_ip"])] += 1
    want_sids = {sid for sid, _ in expected}
    problems = []
    for sid in sorted(want_sids):
        if observed[sid] < 1:
            problems.append(f"missing alert for SID {sid}")
    unexpected = {k for k in observed if isinstance(k, int) and k not in want_sids}
    if unexpected:
        problems.append(f"unexpected SIDs: {sorted(unexpected)}")
    for (sid, src), _ in expected.items():
        if src and sid not in (4206029, 4206031) and observed[(sid, src)] < 1:
            problems.append(f"SID {sid} did not alert for {src}")
    for sid in (4206025, 4206030, 4206027, 4206032, 4206023, 4206024, 4206026):
        extra = [k for k in observed if isinstance(k, tuple) and k[0] == sid and (sid, k[1]) not in expected]
        if extra:
            problems.append(f"SID {sid} alerted for unexpected sources {extra}")
    if problems:
        raise SystemExit("\n".join(problems) + f"\nobserved={dict(observed)}")
    print(f"Suricata behavior: {len(want_sids)} signatures fired on positive traffic; negatives stayed silent.")


if __name__ == "__main__":
    main()
