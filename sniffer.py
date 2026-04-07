#!/usr/bin/env python3
"""
NetSentinel - Advanced Network Packet Analyzer
Enterprise-grade network traffic analysis tool
Author: Network Security Engineer
"""

import socket
import struct
import time
import json
import threading
import argparse
import sys
import os
from datetime import datetime
from collections import defaultdict, deque
import ipaddress

# ─────────────────────────────────────────────
# ANSI Color Codes for terminal output
# ─────────────────────────────────────────────
class Colors:
    RESET   = '\033[0m'
    BOLD    = '\033[1m'
    RED     = '\033[91m'
    GREEN   = '\033[92m'
    YELLOW  = '\033[93m'
    BLUE    = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN    = '\033[96m'
    WHITE   = '\033[97m'
    GRAY    = '\033[90m'
    BG_RED  = '\033[41m'
    BG_DARK = '\033[40m'

# ─────────────────────────────────────────────
# Protocol Mappings
# ─────────────────────────────────────────────
PROTOCOLS = {
    1:  "ICMP",
    6:  "TCP",
    17: "UDP",
    41: "IPv6",
    47: "GRE",
    50: "ESP",
    51: "AH",
    58: "ICMPv6",
    89: "OSPF",
    132:"SCTP",
}

SERVICE_PORTS = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET",
    25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    80: "HTTP", 110: "POP3", 123: "NTP", 143: "IMAP",
    161: "SNMP", 194: "IRC", 443: "HTTPS", 465: "SMTPS",
    514: "SYSLOG", 587: "SMTP-TLS", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 3306: "MYSQL", 3389: "RDP", 5432: "POSTGRESQL",
    5900: "VNC", 6379: "REDIS", 8080: "HTTP-ALT", 8443: "HTTPS-ALT",
    27017: "MONGODB",
}

# ─────────────────────────────────────────────
# Packet Parser
# ─────────────────────────────────────────────
class PacketParser:
    @staticmethod
    def parse_ethernet(raw_data):
        dest_mac, src_mac, proto = struct.unpack('! 6s 6s H', raw_data[:14])
        return {
            'dest_mac': PacketParser.format_mac(dest_mac),
            'src_mac':  PacketParser.format_mac(src_mac),
            'proto':    socket.htons(proto),
            'data':     raw_data[14:]
        }

    @staticmethod
    def parse_ipv4(data):
        version_header = data[0]
        version = version_header >> 4
        header_len = (version_header & 0xF) * 4
        ttl, proto, src, target = struct.unpack('! 8x B B 2x 4s 4s', data[:20])
        return {
            'version':    version,
            'header_len': header_len,
            'ttl':        ttl,
            'proto':      proto,
            'proto_name': PROTOCOLS.get(proto, f"UNKNOWN({proto})"),
            'src':        socket.inet_ntoa(src),
            'dst':        socket.inet_ntoa(target),
            'data':       data[header_len:]
        }

    @staticmethod
    def parse_tcp(data):
        if len(data) < 20:
            return None
        src_port, dst_port, seq, ack, offset_flags = struct.unpack('! H H L L H', data[:14])
        offset = (offset_flags >> 12) * 4
        flags = {
            'URG': bool(offset_flags & 0x20),
            'ACK': bool(offset_flags & 0x10),
            'PSH': bool(offset_flags & 0x08),
            'RST': bool(offset_flags & 0x04),
            'SYN': bool(offset_flags & 0x02),
            'FIN': bool(offset_flags & 0x01),
        }
        active_flags = [f for f, v in flags.items() if v]
        payload = data[offset:]
        return {
            'src_port':    src_port,
            'dst_port':    dst_port,
            'seq':         seq,
            'ack':         ack,
            'flags':       flags,
            'flag_str':    ','.join(active_flags) if active_flags else 'NONE',
            'src_service': SERVICE_PORTS.get(src_port, ''),
            'dst_service': SERVICE_PORTS.get(dst_port, ''),
            'payload':     payload,
            'payload_len': len(payload),
        }

    @staticmethod
    def parse_udp(data):
        if len(data) < 8:
            return None
        src_port, dst_port, size = struct.unpack('! H H 2x H', data[:8])
        return {
            'src_port':    src_port,
            'dst_port':    dst_port,
            'size':        size,
            'src_service': SERVICE_PORTS.get(src_port, ''),
            'dst_service': SERVICE_PORTS.get(dst_port, ''),
            'payload':     data[8:],
            'payload_len': len(data[8:]),
        }

    @staticmethod
    def parse_icmp(data):
        if len(data) < 4:
            return None
        icmp_type, code, checksum = struct.unpack('! B B H', data[:4])
        type_names = {
            0: "Echo Reply", 3: "Dest Unreachable",
            5: "Redirect",   8: "Echo Request",
            11: "Time Exceeded", 12: "Parameter Problem",
        }
        return {
            'type':      icmp_type,
            'type_name': type_names.get(icmp_type, f"Type-{icmp_type}"),
            'code':      code,
            'checksum':  checksum,
            'data':      data[4:]
        }

    @staticmethod
    def parse_dns(data):
        if len(data) < 12:
            return None
        try:
            txid, flags, qdcount = struct.unpack('!HHH', data[:6])
            qr = (flags >> 15) & 1
            return {
                'txid':     txid,
                'type':     'Response' if qr else 'Query',
                'questions': qdcount,
            }
        except:
            return None

    @staticmethod
    def format_mac(raw):
        return ':'.join(f'{b:02x}' for b in raw)

    @staticmethod
    def safe_decode_payload(payload, max_len=64):
        try:
            text = payload[:max_len].decode('utf-8', errors='replace')
            return ''.join(c if c.isprintable() else '.' for c in text)
        except:
            return payload[:max_len].hex()


# ─────────────────────────────────────────────
# Statistics Tracker
# ─────────────────────────────────────────────
class StatsTracker:
    def __init__(self):
        self.lock = threading.Lock()
        self.total_packets = 0
        self.total_bytes   = 0
        self.protocol_counts = defaultdict(int)
        self.ip_connections  = defaultdict(int)
        self.port_hits       = defaultdict(int)
        self.packet_rate     = deque(maxlen=60)  # last 60 sec
        self.start_time      = time.time()
        self.alerts          = []

    def update(self, pkt_info):
        with self.lock:
            self.total_packets += 1
            self.total_bytes   += pkt_info.get('size', 0)
            proto = pkt_info.get('proto_name', 'UNKNOWN')
            self.protocol_counts[proto] += 1
            src = pkt_info.get('src', '')
            dst = pkt_info.get('dst', '')
            if src and dst:
                self.ip_connections[f"{src} → {dst}"] += 1
            port = pkt_info.get('dst_port', 0)
            if port:
                self.port_hits[port] += 1
            self.packet_rate.append(time.time())

    def get_pps(self):
        now = time.time()
        recent = [t for t in self.packet_rate if now - t < 5]
        return len(recent) / 5

    def get_summary(self):
        with self.lock:
            elapsed = time.time() - self.start_time
            top_ips   = sorted(self.ip_connections.items(), key=lambda x: x[1], reverse=True)[:5]
            top_ports = sorted(self.port_hits.items(), key=lambda x: x[1], reverse=True)[:5]
            return {
                'total_packets':   self.total_packets,
                'total_bytes':     self.total_bytes,
                'elapsed':         elapsed,
                'avg_pps':         self.total_packets / max(elapsed, 1),
                'live_pps':        self.get_pps(),
                'protocols':       dict(self.protocol_counts),
                'top_connections': top_ips,
                'top_ports':       [(SERVICE_PORTS.get(p, str(p)), c) for p, c in top_ports],
            }


# ─────────────────────────────────────────────
# Threat Detector (Heuristic)
# ─────────────────────────────────────────────
class ThreatDetector:
    def __init__(self):
        self.syn_counts   = defaultdict(int)
        self.icmp_counts  = defaultdict(int)
        self.port_scan    = defaultdict(set)
        self.alerts       = []

    def analyze(self, pkt_info):
        alerts = []
        src = pkt_info.get('src', '')
        proto = pkt_info.get('proto_name', '')

        # SYN Flood detection
        if proto == 'TCP':
            flags = pkt_info.get('flags', {})
            if flags.get('SYN') and not flags.get('ACK'):
                self.syn_counts[src] += 1
                if self.syn_counts[src] > 50:
                    alerts.append(f"⚠ POSSIBLE SYN FLOOD from {src} ({self.syn_counts[src]} SYNs)")

        # ICMP flood
        if proto == 'ICMP':
            self.icmp_counts[src] += 1
            if self.icmp_counts[src] > 30:
                alerts.append(f"⚠ ICMP FLOOD from {src} ({self.icmp_counts[src]} pkts)")

        # Port scan detection
        if proto in ('TCP', 'UDP'):
            dst_port = pkt_info.get('dst_port', 0)
            self.port_scan[src].add(dst_port)
            if len(self.port_scan[src]) > 20:
                alerts.append(f"⚠ PORT SCAN detected from {src} ({len(self.port_scan[src])} ports)")

        return alerts


# ─────────────────────────────────────────────
# Display Engine
# ─────────────────────────────────────────────
class DisplayEngine:
    BANNER = f"""
{Colors.CYAN}{Colors.BOLD}
 ███╗   ██╗███████╗████████╗    ███████╗███████╗███╗   ██╗████████╗██╗███╗   ██╗███████╗██╗     
 ████╗  ██║██╔════╝╚══██╔══╝    ██╔════╝██╔════╝████╗  ██║╚══██╔══╝██║████╗  ██║██╔════╝██║     
 ██╔██╗ ██║█████╗     ██║       ███████╗█████╗  ██╔██╗ ██║   ██║   ██║██╔██╗ ██║█████╗  ██║     
 ██║╚██╗██║██╔══╝     ██║       ╚════██║██╔══╝  ██║╚██╗██║   ██║   ██║██║╚██╗██║██╔══╝  ██║     
 ██║ ╚████║███████╗   ██║       ███████║███████╗██║ ╚████║   ██║   ██║██║ ╚████║███████╗███████╗
 ╚═╝  ╚═══╝╚══════╝   ╚═╝       ╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝
{Colors.RESET}
{Colors.GRAY}           Advanced Network Packet Analyzer | Enterprise Security Tool v2.0{Colors.RESET}
{Colors.GRAY}           ─────────────────────────────────────────────────────────────{Colors.RESET}
"""

    @staticmethod
    def print_banner():
        print(DisplayEngine.BANNER)

    @staticmethod
    def format_packet(pkt_info, pkt_num):
        c = Colors
        ts   = pkt_info.get('timestamp', '')
        proto= pkt_info.get('proto_name', 'UNK')
        src  = pkt_info.get('src', '?')
        dst  = pkt_info.get('dst', '?')
        size = pkt_info.get('size', 0)
        sp   = pkt_info.get('src_port', '')
        dp   = pkt_info.get('dst_port', '')
        flags= pkt_info.get('flag_str', '')
        svc  = pkt_info.get('dst_service', '')

        # Color by protocol
        proto_colors = {
            'TCP': c.GREEN, 'UDP': c.BLUE, 'ICMP': c.YELLOW,
            'DNS': c.MAGENTA, 'HTTPS': c.CYAN, 'HTTP': c.GREEN,
        }
        pc = proto_colors.get(proto, c.WHITE)

        src_str = f"{src}:{sp}" if sp else src
        dst_str = f"{dst}:{dp}" if dp else dst
        svc_str = f" [{svc}]" if svc else ""
        flag_str= f" {c.YELLOW}[{flags}]{c.RESET}" if flags else ""

        line = (
            f"{c.GRAY}#{pkt_num:05d}{c.RESET} "
            f"{c.GRAY}{ts}{c.RESET} "
            f"{pc}{proto:<6}{c.RESET} "
            f"{c.WHITE}{src_str:<22}{c.RESET} "
            f"{c.GRAY}→{c.RESET} "
            f"{c.WHITE}{dst_str:<22}{c.RESET}"
            f"{svc_str}"
            f"{flag_str}"
            f" {c.GRAY}{size}B{c.RESET}"
        )
        return line

    @staticmethod
    def print_stats(stats):
        s = stats.get_summary()
        c = Colors
        print(f"\n{c.BOLD}{c.CYAN}{'═'*70}{c.RESET}")
        print(f"{c.BOLD}{c.CYAN}  📊 LIVE STATISTICS{c.RESET}")
        print(f"{c.CYAN}{'═'*70}{c.RESET}")
        print(f"  {c.WHITE}Total Packets : {c.GREEN}{s['total_packets']:,}{c.RESET}")
        print(f"  {c.WHITE}Total Data    : {c.GREEN}{s['total_bytes']/1024:.2f} KB{c.RESET}")
        print(f"  {c.WHITE}Uptime        : {c.GREEN}{s['elapsed']:.1f}s{c.RESET}")
        print(f"  {c.WHITE}Avg Rate      : {c.GREEN}{s['avg_pps']:.1f} pkt/s{c.RESET}")
        print(f"  {c.WHITE}Live Rate     : {c.YELLOW}{s['live_pps']:.1f} pkt/s{c.RESET}")
        print(f"\n  {c.BOLD}Protocol Breakdown:{c.RESET}")
        for proto, cnt in sorted(s['protocols'].items(), key=lambda x: x[1], reverse=True):
            bar = '█' * min(cnt, 30)
            print(f"    {c.CYAN}{proto:<8}{c.RESET} {bar} {c.WHITE}{cnt}{c.RESET}")
        if s['top_connections']:
            print(f"\n  {c.BOLD}Top Connections:{c.RESET}")
            for conn, cnt in s['top_connections']:
                print(f"    {c.GRAY}{conn:<40}{c.RESET} {c.WHITE}{cnt} pkts{c.RESET}")
        if s['top_ports']:
            print(f"\n  {c.BOLD}Top Ports:{c.RESET}")
            for svc, cnt in s['top_ports']:
                print(f"    {c.MAGENTA}{svc:<15}{c.RESET} {c.WHITE}{cnt} hits{c.RESET}")
        print(f"{c.CYAN}{'═'*70}{c.RESET}\n")


# ─────────────────────────────────────────────
# Core Sniffer Engine
# ─────────────────────────────────────────────
class NetSentinel:
    def __init__(self, config):
        self.config     = config
        self.stats      = StatsTracker()
        self.detector   = ThreatDetector()
        self.display    = DisplayEngine()
        self.pkt_count  = 0
        self.running    = False
        self.log_file   = None
        self.packets    = []

        if config.get('output'):
            self.log_file = open(config['output'], 'w')
            self.log_file.write("timestamp,proto,src,src_port,dst,dst_port,size,flags,service\n")

    def start(self):
        DisplayEngine.print_banner()
        print(f"{Colors.GREEN}[✓] NetSentinel initializing...{Colors.RESET}")

        try:
            if sys.platform == 'win32':
                sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
                sock.bind((socket.gethostbyname(socket.gethostname()), 0))
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
                sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
            else:
                sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))

            print(f"{Colors.GREEN}[✓] Raw socket opened successfully{Colors.RESET}")
            print(f"{Colors.GREEN}[✓] Capturing on all interfaces{Colors.RESET}")
            print(f"{Colors.YELLOW}[!] Press Ctrl+C to stop and view final stats{Colors.RESET}")
            print(f"\n{Colors.GRAY}{'─'*90}{Colors.RESET}")
            hdr = f"{'#':<7} {'TIME':<12} {'PROTO':<7} {'SOURCE':<22} {'':2} {'DESTINATION':<22} {'SERVICE':<15} {'FLAGS'}"
            print(f"{Colors.BOLD}{Colors.WHITE}{hdr}{Colors.RESET}")
            print(f"{Colors.GRAY}{'─'*90}{Colors.RESET}")

        except PermissionError:
            print(f"\n{Colors.RED}[✗] Permission denied! Run as root/administrator:{Colors.RESET}")
            print(f"    {Colors.YELLOW}sudo python3 sniffer.py{Colors.RESET}\n")
            self._run_demo_mode()
            return

        self.running = True

        # Stats printer thread
        if self.config.get('stats_interval'):
            t = threading.Thread(target=self._stats_loop, daemon=True)
            t.start()

        try:
            self._capture_loop(sock)
        except KeyboardInterrupt:
            self.running = False
            print(f"\n\n{Colors.YELLOW}[!] Capture stopped by user{Colors.RESET}")
            DisplayEngine.print_stats(self.stats)
            if self.log_file:
                self.log_file.close()
                print(f"{Colors.GREEN}[✓] Log saved to: {self.config['output']}{Colors.RESET}")
            self._save_report()

    def _capture_loop(self, sock):
        filter_proto = self.config.get('filter_proto', '').upper()
        filter_ip    = self.config.get('filter_ip', '')
        max_pkts     = self.config.get('count', 0)

        while self.running:
            try:
                raw_data, _ = sock.recvfrom(65535)
                self.pkt_count += 1

                pkt_info = self._process_packet(raw_data)
                if pkt_info is None:
                    continue

                # Filters
                if filter_proto and pkt_info.get('proto_name', '') != filter_proto:
                    continue
                if filter_ip and filter_ip not in (pkt_info.get('src',''), pkt_info.get('dst','')):
                    continue

                self.stats.update(pkt_info)
                self.packets.append(pkt_info)

                # Threat detection
                alerts = self.detector.analyze(pkt_info)
                for alert in alerts:
                    print(f"\n{Colors.BG_RED}{Colors.WHITE}{alert}{Colors.RESET}\n")

                # Display
                line = DisplayEngine.format_packet(pkt_info, self.pkt_count)
                print(line)

                # Payload (verbose mode)
                if self.config.get('verbose') and pkt_info.get('payload'):
                    pl = PacketParser.safe_decode_payload(pkt_info['payload'], 80)
                    if pl.strip('.'):
                        print(f"  {Colors.GRAY}Payload: {pl}{Colors.RESET}")

                # Log to CSV
                if self.log_file:
                    self.log_file.write(
                        f"{pkt_info.get('timestamp','')},{pkt_info.get('proto_name','')},"
                        f"{pkt_info.get('src','')},{pkt_info.get('src_port','')},"
                        f"{pkt_info.get('dst','')},{pkt_info.get('dst_port','')},"
                        f"{pkt_info.get('size',0)},{pkt_info.get('flag_str','')},"
                        f"{pkt_info.get('dst_service','')}\n"
                    )

                if max_pkts and self.pkt_count >= max_pkts:
                    print(f"\n{Colors.GREEN}[✓] Packet limit reached ({max_pkts}){Colors.RESET}")
                    break

            except Exception as e:
                if self.running:
                    print(f"{Colors.RED}[!] Error: {e}{Colors.RESET}")

    def _process_packet(self, raw_data):
        try:
            now = datetime.now().strftime('%H:%M:%S.%f')[:-3]

            if sys.platform != 'win32':
                eth  = PacketParser.parse_ethernet(raw_data)
                data = eth['data']
                if eth['proto'] != 8:  # Only IPv4
                    return None
            else:
                data = raw_data

            ip = PacketParser.parse_ipv4(data)
            pkt_info = {
                'timestamp':  now,
                'src':        ip['src'],
                'dst':        ip['dst'],
                'proto':      ip['proto'],
                'proto_name': ip['proto_name'],
                'ttl':        ip['ttl'],
                'size':       len(raw_data),
                'payload':    b'',
                'flag_str':   '',
                'src_port':   '',
                'dst_port':   '',
                'dst_service':'',
            }

            transport = ip['data']

            if ip['proto'] == 6:  # TCP
                tcp = PacketParser.parse_tcp(transport)
                if tcp:
                    pkt_info.update({
                        'src_port':    tcp['src_port'],
                        'dst_port':    tcp['dst_port'],
                        'flag_str':    tcp['flag_str'],
                        'flags':       tcp['flags'],
                        'dst_service': tcp['dst_service'],
                        'payload':     tcp['payload'],
                    })
                    # DNS over TCP
                    if tcp['dst_port'] == 53 or tcp['src_port'] == 53:
                        pkt_info['proto_name'] = 'DNS'

            elif ip['proto'] == 17:  # UDP
                udp = PacketParser.parse_udp(transport)
                if udp:
                    pkt_info.update({
                        'src_port':    udp['src_port'],
                        'dst_port':    udp['dst_port'],
                        'dst_service': udp['dst_service'],
                        'payload':     udp['payload'],
                    })
                    if udp['dst_port'] == 53 or udp['src_port'] == 53:
                        pkt_info['proto_name'] = 'DNS'

            elif ip['proto'] == 1:  # ICMP
                icmp = PacketParser.parse_icmp(transport)
                if icmp:
                    pkt_info['flag_str'] = icmp['type_name']
                    pkt_info['payload']  = icmp['data']

            return pkt_info

        except Exception:
            return None

    def _stats_loop(self):
        interval = self.config.get('stats_interval', 30)
        while self.running:
            time.sleep(interval)
            if self.running:
                DisplayEngine.print_stats(self.stats)

    def _save_report(self):
        report = {
            'session': {
                'start_time': datetime.now().isoformat(),
                'total_packets': self.pkt_count,
            },
            'statistics': self.stats.get_summary(),
        }
        with open('netsentinel_report.json', 'w') as f:
            json.dump(report, f, indent=2)
        print(f"{Colors.GREEN}[✓] JSON report: netsentinel_report.json{Colors.RESET}")

    def _run_demo_mode(self):
        """Simulated demo when not root"""
        import random
        print(f"\n{Colors.YELLOW}[→] Running in DEMO MODE (simulated traffic){Colors.RESET}\n")
        print(f"{Colors.GRAY}{'─'*90}{Colors.RESET}")
        hdr = f"{'#':<7} {'TIME':<12} {'PROTO':<7} {'SOURCE':<22} {'':2} {'DESTINATION':<22} {'SERVICE'}"
        print(f"{Colors.BOLD}{Colors.WHITE}{hdr}{Colors.RESET}")
        print(f"{Colors.GRAY}{'─'*90}{Colors.RESET}")

        demo_traffic = [
            ('TCP', '192.168.1.10', 54321, '8.8.8.8', 443, 'HTTPS', 'SYN'),
            ('UDP', '192.168.1.10', 12345, '8.8.8.8', 53, 'DNS', ''),
            ('TCP', '10.0.0.5', 80, '192.168.1.20', 54890, 'HTTP', 'ACK,PSH'),
            ('ICMP', '192.168.1.1', '', '192.168.1.10', '', '', 'Echo Request'),
            ('TCP', '192.168.1.30', 22, '10.10.10.1', 49021, 'SSH', 'ACK'),
            ('UDP', '192.168.1.10', 5353, '224.0.0.251', 5353, 'MDNS', ''),
            ('TCP', '10.0.0.1', 3306, '192.168.1.50', 52100, 'MYSQL', 'SYN,ACK'),
            ('TCP', '172.16.0.5', 443, '192.168.1.10', 60123, 'HTTPS', 'ACK'),
        ]

        self.running = True
        count = 0
        try:
            while self.running:
                t = random.choice(demo_traffic)
                proto, src, sp, dst, dp, svc, flags = t
                now = datetime.now().strftime('%H:%M:%S.%f')[:-3]
                size = random.randint(64, 1500)
                count += 1

                fake_pkt = {
                    'timestamp': now, 'proto_name': proto,
                    'src': src, 'dst': dst, 'src_port': sp,
                    'dst_port': dp, 'dst_service': svc,
                    'flag_str': flags, 'size': size, 'flags': {},
                    'payload': b'',
                }
                self.stats.update(fake_pkt)
                line = DisplayEngine.format_packet(fake_pkt, count)
                print(line)
                time.sleep(random.uniform(0.1, 0.4))

        except KeyboardInterrupt:
            self.running = False
            print(f"\n\n{Colors.YELLOW}[!] Demo stopped{Colors.RESET}")
            DisplayEngine.print_stats(self.stats)


# ─────────────────────────────────────────────
# Entry Point
# ─────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description='NetSentinel - Advanced Network Packet Analyzer',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo python3 sniffer.py                     # Capture all traffic
  sudo python3 sniffer.py -f TCP              # Filter TCP only
  sudo python3 sniffer.py -f DNS -v           # DNS with payload
  sudo python3 sniffer.py -n 100 -o cap.csv  # Capture 100 pkts, save CSV
  sudo python3 sniffer.py -i 10              # Stats every 10 seconds
  python3 sniffer.py                          # Demo mode (no root)
        """
    )
    parser.add_argument('-f', '--filter-proto', metavar='PROTO',
                        help='Filter: TCP, UDP, ICMP, DNS')
    parser.add_argument('--filter-ip', metavar='IP',
                        help='Filter by IP address')
    parser.add_argument('-n', '--count', type=int, default=0,
                        help='Stop after N packets (0=unlimited)')
    parser.add_argument('-o', '--output', metavar='FILE',
                        help='Save packets to CSV file')
    parser.add_argument('-v', '--verbose', action='store_true',
                        help='Show payload content')
    parser.add_argument('-i', '--stats-interval', type=int, default=0,
                        help='Print stats every N seconds')
    args = parser.parse_args()

    config = {
        'filter_proto':   args.filter_proto or '',
        'filter_ip':      args.filter_ip or '',
        'count':          args.count,
        'output':         args.output,
        'verbose':        args.verbose,
        'stats_interval': args.stats_interval,
    }

    sniffer = NetSentinel(config)
    sniffer.start()


if __name__ == '__main__':
    main()
