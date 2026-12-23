#!/usr/bin/env python3
"""
Basic Network Sniffer
CodeAlpha Cyber Security Internship - Task 1

Captures network packets with Scapy and displays the source IP,
destination IP, protocol, ports (where available) and a short
payload preview for each packet.

Use only on your own computer / lab network, or a network you
have written permission to monitor.

Author: Abdul Rehman
"""

import argparse
import sys
from datetime import datetime

PROTOCOL_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP"}


def payload_preview(raw: bytes, limit: int = 48) -> str:
    """Return a short, readable preview of a packet payload."""
    if not raw:
        return "(no payload)"
    text = "".join(chr(b) if 32 <= b < 127 else "." for b in raw[:limit])
    suffix = "..." if len(raw) > limit else ""
    return f"{text}{suffix}  [{len(raw)} bytes]"


def format_packet(number, src, dst, protocol, src_port, dst_port, payload):
    ports = ""
    if src_port is not None and dst_port is not None:
        ports = f"  {src_port} -> {dst_port}"
    return (
        f"[{number}] {src} -> {dst}  {protocol}{ports}\n"
        f"    Payload: {payload_preview(payload)}"
    )


def run_demo():
    """Show the display format with clearly labelled sample packets.

    These are synthetic examples for learning the output format only.
    They are not captured network traffic.
    """
    print("DEMO MODE - synthetic sample packets (not captured traffic)\n")
    samples = [
        ("192.168.1.10", "192.168.1.1", "ICMP", None, None, b"ping request"),
        ("192.168.1.10", "142.250.72.14", "TCP", 52341, 443, b"\x16\x03\x01 encrypted TLS data"),
        ("192.168.1.10", "8.8.8.8", "UDP", 53120, 53, b"DNS query: example.com"),
    ]
    for i, sample in enumerate(samples, start=1):
        print(format_packet(i, *sample))


def run_sniffer(interface, count, packet_filter, log_file):
    try:
        from scapy.all import IP, TCP, UDP, ICMP, Raw, sniff
    except ImportError:
        print("Scapy is not installed. Install it with:")
        print("    pip install scapy")
        print("On Windows, also install Npcap: https://npcap.com/")
        return 1

    counter = {"n": 0}
    log = open(log_file, "a", encoding="utf-8") if log_file else None

    def handle(packet):
        if IP not in packet:
            return
        counter["n"] += 1
        ip = packet[IP]
        protocol = PROTOCOL_NAMES.get(ip.proto, str(ip.proto))
        src_port = dst_port = None
        if TCP in packet:
            src_port, dst_port = packet[TCP].sport, packet[TCP].dport
        elif UDP in packet:
            src_port, dst_port = packet[UDP].sport, packet[UDP].dport
        elif ICMP in packet:
            protocol = "ICMP"
        payload = bytes(packet[Raw].load) if Raw in packet else b""
        line = format_packet(counter["n"], ip.src, ip.dst, protocol,
                             src_port, dst_port, payload)
        print(line)
        if log:
            log.write(f"{datetime.now().isoformat()} {line}\n")
            log.flush()

    print("Capturing packets... press Ctrl+C to stop.")
    print("Only capture on your own / lab network.\n")
    try:
        sniff(iface=interface, filter=packet_filter, prn=handle,
              count=count, store=False)
    except PermissionError:
        print("Permission denied. Run as Administrator (Windows) or with sudo (Linux).")
        return 1
    except KeyboardInterrupt:
        pass
    finally:
        if log:
            log.close()
    print(f"\nDone. Captured {counter['n']} IP packets.")
    return 0


def main():
    parser = argparse.ArgumentParser(description="Basic Network Sniffer (CodeAlpha Task 1)")
    parser.add_argument("-i", "--interface", help="Network interface to capture on")
    parser.add_argument("-c", "--count", type=int, default=0,
                        help="Number of packets to capture (0 = until Ctrl+C)")
    parser.add_argument("-f", "--filter", default="ip",
                        help='BPF filter, e.g. "tcp port 443" (default: ip)')
    parser.add_argument("--log", help="Also save output to this log file")
    parser.add_argument("--demo", action="store_true",
                        help="Show synthetic sample output (no capture)")
    args = parser.parse_args()

    if args.demo:
        run_demo()
        return 0
    return run_sniffer(args.interface, args.count, args.filter, args.log)


if __name__ == "__main__":
    sys.exit(main())
