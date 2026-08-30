#!/usr/bin/env python3
"""Generate a small capture that exercises every policy-derived rule.

There is no packet library here on purpose: the lab should reproduce from a
clean checkout with nothing but Python, and a TCP SYN is forty bytes of struct.
Each flow below is labelled with the signature it is meant to trigger, so the
capture doubles as the test fixture for the rule set.

    python3 tools/gen_demo_pcap.py pcap/demo.pcap
    make replay PCAP=pcap/demo.pcap
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

# (src, dst, dport, why)
FLOWS = [
    ("10.20.10.55", "10.20.40.10", 554, "permitted: camera -> VMS media path (no alert expected)"),
    ("10.20.10.55", "10.20.30.14", 445, "9000001 camera originated to a non-VMS destination"),
    ("10.20.10.55", "8.8.8.8", 443, "9000002 camera attempted internet egress"),
    ("203.0.113.9", "10.20.10.55", 80, "9000003 non-VMS host originated toward the camera segment"),
    ("10.20.20.31", "10.20.40.20", 445, "9000010 residential host lateral to a trusted segment"),
    ("10.20.50.12", "10.20.40.10", 80, "9000020 BAS controller talked to a non-supervisory host"),
    ("203.0.113.9", "10.20.50.12", 502, "9000021 inbound to an OT control port from outside"),
    ("10.20.20.31", "10.20.50.12", 3389, "9000022 remote administration into OT from an unapproved source"),
    ("10.20.30.14", "198.51.100.7", 23, "9000130 cleartext protocol in use"),
]


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ipv4(addr: str) -> bytes:
    return bytes(int(o) for o in addr.split("."))


def tcp_syn(src: str, dst: str, sport: int, dport: int) -> bytes:
    # TCP header with SYN set; the pseudo-header checksum is computed properly so
    # Suricata's decoder does not discard the packet as malformed.
    tcp = struct.pack(
        "!HHIIBBHHH",
        sport, dport,
        0x1000, 0,        # seq, ack
        5 << 4,           # data offset 5 words, no flags in this byte
        0x02,             # SYN
        8192, 0, 0,       # window, checksum placeholder, urgent
    )
    pseudo = ipv4(src) + ipv4(dst) + struct.pack("!BBH", 0, 6, len(tcp))
    csum = checksum(pseudo + tcp)
    tcp = tcp[:16] + struct.pack("!H", csum) + tcp[18:]

    total_len = 20 + len(tcp)
    ip = struct.pack(
        "!BBHHHBBH", 0x45, 0, total_len, 1, 0x4000, 64, 6, 0
    ) + ipv4(src) + ipv4(dst)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]

    eth = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00"
    return eth + ip + tcp


def main(out: Path) -> int:
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("wb") as fh:
        # libpcap global header: microsecond resolution, Ethernet link type.
        fh.write(struct.pack("!IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        ts = 1735689600
        for i, (src, dst, dport, why) in enumerate(FLOWS):
            pkt = tcp_syn(src, dst, 40000 + i, dport)
            fh.write(struct.pack("!IIII", ts + i, 0, len(pkt), len(pkt)))
            fh.write(pkt)
            print(f"  {src:>15} -> {dst:<15}:{dport:<5}  {why}")
    print(f"\nwrote {out} ({len(FLOWS)} flows)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(Path(sys.argv[1] if len(sys.argv) > 1 else "pcap/demo.pcap")))
