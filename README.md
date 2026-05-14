# Python Network Packet Sniffer

A modular Python-based network packet sniffer built using raw sockets.

This project captures live network traffic and analyzes multiple protocols including:

- IPv4
- TCP
- UDP
- ICMP
- DNS

The sniffer can:
- Capture live packets
- Decode IPv4 headers
- Parse TCP/UDP/ICMP packets
- Analyze TCP flags
- Extract payload data
- Display packet hex dumps
- Detect HTTP/HTTPS traffic
- Parse DNS queries and domain names

---

# Features

## IPv4 Parsing
- Version
- Header Length
- TTL
- Protocol
- Source IP
- Destination IP

## TCP Analysis
- Source/Destination Ports
- Sequence/Acknowledgement Numbers
- TCP Flags
- Window Size
- Payload Extraction
- HTTP/HTTPS Detection

## UDP Analysis
- UDP Header Parsing
- DNS Detection
- QUIC/HTTP3 Detection
- Payload Analysis

## ICMP Analysis
- Echo Requests
- Echo Replies
- Type/Code Parsing

## DNS Parser
- Transaction ID
- Requested Domain Extraction
- Query Type Parsing

## Payload Inspection
- Hex Dump Viewer
- ASCII Payload Preview
- Binary Payload Detection

---

# Project Structure

```text
Packet_Sniffer/
│
├── main.py
├── ipv4.py
├── tcp.py
├── udp.py
├── icmp.py
├── dns.py
├── README.md
└── .gitignore
```

---

# Requirements

- Python 3.x
- Windows (Administrator mode required)
- Raw socket support

---

# How to Run

## 1. Clone Repository

```bash
git clone <your-repo-link>
cd Packet_Sniffer
```

## 2. Create Virtual Environment

```bash
python -m venv venv
```

## 3. Activate Virtual Environment

### Windows

```bash
venv\Scripts\activate
```

---

## 4. Run the Sniffer

Run PowerShell or CMD as Administrator:

```bash
python main.py
```

---

# Testing

## Generate TCP Traffic

```bash
curl http://example.com
```

## Generate DNS Traffic

```bash
nslookup google.com
```

## Generate ICMP Traffic

```bash
ping google.com
```

---

# Important Notes

- HTTPS payloads are encrypted and may appear unreadable.
- Some UDP payloads are binary encoded.
- Administrator privileges are required for raw sockets on Windows.

---

# Future Improvements

- ARP Parsing
- Ethernet Frame Parsing
- IPv6 Support
- Packet Filtering
- PCAP File Export
- Multi-threaded Capture
- GUI Dashboard
- Wireshark-style Protocol Dissection

---

# Educational Purpose

This project was built to learn:
- Computer Networking
- Raw Socket Programming
- Packet Analysis
- Protocol Structures
- Binary Data Parsing
- Network Security Fundamentals