# Python Network Packet Sniffer (Advanced)

A real-time network packet sniffer built in Python using raw sockets.
It captures live network traffic and performs deep packet inspection across multiple protocol layers.

---

# 🔥 Features

## 🧠 Network Layer
- IPv4 packet parsing
- Protocol detection (TCP / UDP / ICMP)

## 🚦 Transport Layer
### TCP Analysis
- Source / Destination ports
- Sequence & Acknowledgement numbers
- Data offset extraction
- Full TCP flag decoding:
  - SYN (Connection start)
  - ACK (Acknowledgement)
  - FIN (Connection close)
  - RST (Connection reset)
  - PSH (Push data immediately)
  - URG (Urgent data)
- HTTPS detection (port 443)
- Payload extraction and classification

### UDP Analysis
- Source / Destination ports
- Length & checksum
- Service detection:
  - DNS
  - DHCP
  - NTP
  - QUIC / HTTP3
- DNS packet parsing (domain extraction)

### ICMP Analysis
- Type and code parsing
- Echo Request / Reply detection (Ping monitoring)

---

## 🌐 Application Layer Features
- DNS query extraction (domain names like google.com)
- HTTP payload detection
- TLS/HTTPS encrypted traffic detection

---

## 📦 Payload Inspection
- Hex dump viewer
- ASCII decoding (if readable)
- Binary/encrypted detection handling
- Smart payload classification:
  - Control packets (SYN/ACK/FIN)
  - Application data
  - Encrypted traffic

---

## 🖥️ Live Packet Display
- Packet numbering
- Timestamp logging
- Clean structured output per packet

---

# 🏗️ Project Structure

```
Packet_Sniffer/
│
├── main.py
├── ipv4.py
├── tcp.py
├── udp.py
├── icmp.py
├── dns.py
├── README.md
├── .gitignore
```

---

# ⚙️ Requirements

- Python 3.x
- Windows OS (Admin required for raw sockets)
- Internet connection for live traffic

---

# 🚀 How to Run

## 1. Clone the repository
```bash
git clone https://github.com/your-username/python-network-packet-sniffer.git
cd python-network-packet-sniffer
```

## 2. Create virtual environment
```bash
python -m venv venv
```

## 3. Activate environment

Windows:
```bash
venv\Scripts\activate
```

## 4. Run as Administrator
Raw socket access requires admin privileges.

## 5. Start sniffer
```bash
python main.py
```

---

# 🧪 Testing Traffic

Generate network traffic:

## DNS traffic
```bash
nslookup google.com
```

## HTTP traffic
```bash
curl http://example.com
```

## ICMP traffic
```bash
ping google.com
```

---

# 🧠 What You Learn from This Project

- Raw socket programming
- Packet capturing at OS level
- Network protocol structure (IPv4, TCP, UDP, ICMP)
- DNS protocol parsing
- Bitwise operations (TCP flags)
- Payload decoding techniques
- Real-time data analysis

---

# ⚠️ Important Notes

- HTTPS payloads are encrypted (cannot be read directly)
- Some UDP traffic is binary or compressed
- Must run with Administrator privileges
- Works best on Windows (due to RCVALL usage)

---

# 🚀 Future Improvements

- Packet filtering system (by IP / port)
- Save packets to PCAP file
- Live GUI dashboard (Tkinter / PyQt)
- Wireshark-like protocol tree view
- IPv6 support
- ARP packet analysis
- Multi-threaded capture engine
- Export logs to JSON/CSV

---

# 🎯 Project Goal

This project demonstrates:
> Deep understanding of how network packets travel through layers and how raw data is converted into meaningful information.

---

# 👨‍💻 Author

Built for learning:
- Networking
- Cybersecurity fundamentals
- Packet analysis
- Low-level Python programming
