#!/usr/bin/env python3
"""
NetSentinel - Packet Analysis & Report Generator
Analyze captured CSV logs, generate detailed reports, visualize traffic.
"""

import json
import csv
import sys
import os
import argparse
from collections import defaultdict, Counter
from datetime import datetime


class Colors:
    RESET = '\033[0m'; BOLD = '\033[1m'
    RED = '\033[91m'; GREEN = '\033[92m'; YELLOW = '\033[93m'
    BLUE = '\033[94m'; MAGENTA = '\033[95m'; CYAN = '\033[96m'
    WHITE = '\033[97m'; GRAY = '\033[90m'


class PacketAnalyzer:
    def __init__(self, csv_file):
        self.packets = []
        self.load(csv_file)

    def load(self, path):
        with open(path) as f:
            reader = csv.DictReader(f)
            for row in reader:
                self.packets.append(row)
        print(f"{Colors.GREEN}[✓] Loaded {len(self.packets)} packets from {path}{Colors.RESET}")

    def analyze(self):
        proto_dist = Counter(p['proto'] for p in self.packets)
        src_ips    = Counter(p['src'] for p in self.packets)
        dst_ips    = Counter(p['dst'] for p in self.packets)
        dst_ports  = Counter(p.get('dst_port','') for p in self.packets if p.get('dst_port'))
        services   = Counter(p.get('service','') for p in self.packets if p.get('service'))
        total      = len(self.packets)
        total_b    = sum(int(p.get('size',0)) for p in self.packets)

        c = Colors
        print(f"\n{c.BOLD}{c.CYAN}{'═'*65}{c.RESET}")
        print(f"{c.BOLD}{c.CYAN}  🔬 DEEP PACKET ANALYSIS REPORT{c.RESET}")
        print(f"{c.CYAN}{'═'*65}{c.RESET}")
        print(f"  Total Packets : {c.WHITE}{total:,}{c.RESET}")
        print(f"  Total Data    : {c.WHITE}{total_b/1024:.2f} KB{c.RESET}")

        print(f"\n  {c.BOLD}── Protocol Distribution ──{c.RESET}")
        for proto, cnt in proto_dist.most_common():
            pct = cnt/total*100
            bar = '█' * int(pct/2)
            print(f"    {c.CYAN}{proto:<8}{c.RESET} {bar:<25} {c.WHITE}{cnt:>5} ({pct:.1f}%){c.RESET}")

        print(f"\n  {c.BOLD}── Top Source IPs ──{c.RESET}")
        for ip, cnt in src_ips.most_common(10):
            print(f"    {c.WHITE}{ip:<18}{c.RESET} {c.GRAY}{cnt} packets{c.RESET}")

        print(f"\n  {c.BOLD}── Top Destination IPs ──{c.RESET}")
        for ip, cnt in dst_ips.most_common(10):
            print(f"    {c.WHITE}{ip:<18}{c.RESET} {c.GRAY}{cnt} packets{c.RESET}")

        print(f"\n  {c.BOLD}── Top Services ──{c.RESET}")
        for svc, cnt in services.most_common(10):
            if svc:
                print(f"    {c.MAGENTA}{svc:<15}{c.RESET} {c.GRAY}{cnt} hits{c.RESET}")

        print(f"{c.CYAN}{'═'*65}{c.RESET}\n")


if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: python3 analyzer.py <capture.csv>")
    else:
        a = PacketAnalyzer(sys.argv[1])
        a.analyze()
