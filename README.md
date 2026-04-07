# NetSentinel - Advanced Network Packet Analyzer
### Enterprise-Grade | Interview-Ready | Python Raw Sockets

```
 ███╗   ██╗███████╗████████╗    ███████╗███████╗███╗   ██╗████████╗██╗███╗   ██╗███████╗██╗     
 ████╗  ██║██╔════╝╚══██╔══╝    ██╔════╝██╔════╝████╗  ██║╚══██╔══╝██║████╗  ██║██╔════╝██║     
 ██╔██╗ ██║█████╗     ██║       ███████╗█████╗  ██╔██╗ ██║   ██║   ██║██╔██╗ ██║█████╗  ██║     
 ██║╚██╗██║██╔══╝     ██║       ╚════██║██╔══╝  ██║╚██╗██║   ██║   ██║██║╚██╗██║██╔══╝  ██║     
 ██║ ╚████║███████╗   ██║       ███████║███████╗██║ ╚████║   ██║   ██║██║ ╚████║███████╗███████╗
 ╚═╝  ╚═══╝╚══════╝   ╚═╝       ╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝
```

---

## 🚀 Features

| Feature | Description |
|---|---|
| **Raw Socket Capture** | Captures live packets using `AF_PACKET` (Linux) / `AF_INET` (Windows) |
| **Multi-Protocol Support** | TCP, UDP, ICMP, DNS, HTTP, HTTPS, SSH, MySQL, RDP, FTP, SMTP |
| **Packet Parsing** | Full Ethernet → IPv4 → Transport layer dissection |
| **Payload Inspection** | Printable payload preview with hex fallback |
| **Threat Detection** | SYN Flood, ICMP Flood, Port Scan detection |
| **Live Statistics** | PPS rate, bandwidth, protocol breakdown, top connections |
| **CSV Export** | Save captured sessions to CSV for offline analysis |
| **JSON Report** | Auto-generate session report on exit |
| **Demo Mode** | Runs simulated traffic without root access |
| **Live Dashboard** | Browser-based real-time visualization (`dashboard.html`) |

---

## 📁 Project Structure

```
network_sniffer/
├── sniffer.py        ← Main capture engine (raw sockets)
├── analyzer.py       ← Offline CSV log analyzer
├── dashboard.html    ← Live browser dashboard (no server needed)
├── requirements.txt  ← Python dependencies
└── README.md         ← This file
```

---

## ⚙️ Installation

```bash
# Clone / download project
cd network_sniffer

# Install dependencies (optional - sniffer.py uses stdlib only)
pip install -r requirements.txt
```

---

## 🎯 Usage

### Basic Capture (requires root)
```bash
sudo python3 sniffer.py
```

### Demo Mode (no root needed — for interviews!)
```bash
python3 sniffer.py
```

### Filter by Protocol
```bash
sudo python3 sniffer.py -f TCP
sudo python3 sniffer.py -f DNS
sudo python3 sniffer.py -f ICMP
```

### Filter by IP
```bash
sudo python3 sniffer.py --filter-ip 192.168.1.1
```

### Capture 200 packets and save to CSV
```bash
sudo python3 sniffer.py -n 200 -o capture.csv
```

### Verbose mode (show payloads)
```bash
sudo python3 sniffer.py -v
```

### Print stats every 15 seconds
```bash
sudo python3 sniffer.py -i 15
```

### Analyze a saved capture
```bash
python3 analyzer.py capture.csv
```

---

## 📊 Output Example

```
#00001 14:23:01.412 TCP    192.168.1.42:54821    → 8.8.8.8:443        [HTTPS] [SYN,ACK] 1460B
#00002 14:23:01.613 UDP    192.168.1.42:12345    → 8.8.8.8:53         [DNS]            128B
#00003 14:23:01.814 ICMP   192.168.1.1           → 192.168.1.42       Echo Request     64B
```

---

## 🔬 Architecture

```
Raw Socket (AF_PACKET / AF_INET)
        │
        ▼
  PacketParser
  ├── parse_ethernet()   → MAC src/dst, protocol
  ├── parse_ipv4()       → src/dst IP, TTL, protocol
  ├── parse_tcp()        → ports, flags, seq/ack, payload
  ├── parse_udp()        → ports, size, payload
  └── parse_icmp()       → type, code, checksum
        │
        ▼
  StatsTracker           → total pkts, bytes, PPS, top IPs
        │
        ▼
  ThreatDetector         → SYN Flood, ICMP Flood, Port Scan
        │
        ▼
  DisplayEngine          → Color-coded terminal output
        │
        ▼
  CSV / JSON Export
```

---

## 🛡 Threat Detection

| Threat | Trigger | Severity |
|---|---|---|
| **SYN Flood** | > 50 SYN packets from same IP | HIGH |
| **ICMP Flood** | > 30 ICMP from same IP | MEDIUM |
| **Port Scan** | > 20 unique ports from same IP | HIGH |
| **Insecure Protocol** | Telnet (23), FTP (21) detected | LOW |

---

## 🎤 Interview Talking Points

1. **Raw Sockets**: Uses `AF_PACKET` to capture at Layer 2 — no filtering by OS
2. **Protocol Stack**: Manually parses Ethernet → IP → TCP/UDP/ICMP headers using `struct.unpack`
3. **Threading**: Background stats thread with `threading.Lock()` for thread safety
4. **Heuristic Detection**: Stateful counters for flood/scan detection without ML
5. **Cross-Platform**: Handles Linux (`AF_PACKET`) and Windows (`SIO_RCVALL`) socket differences
6. **Big-O**: Packet processing is O(1) per packet; stats display is O(n log n) for sorting

---

## 📦 Requirements

- Python 3.7+
- Root / Administrator privileges (for raw sockets)
- Linux or Windows OS
- No external libraries required for `sniffer.py`

---

## ⚠️ Legal Notice

This tool is for **educational and authorized security testing** only.
Always obtain proper authorization before capturing network traffic.

---

*Built for Edmine Technology Interview | NetSentinel v2.0*
