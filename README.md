# Python Intrusion Detection System (IDS)

A lightweight Python IDS built with Scapy for monitoring network traffic and flagging suspicious activity such as port scans, SYN floods, ICMP floods, and access to sensitive ports.

## Features
- Real-time interface monitoring on Windows (requires Administrator privileges and Npcap)
- Heuristic alerts for SYN floods, ICMP floods, port scans, and suspicious ports
- Console output with timestamps, source IP, and target information

## Requirements
- Python 3.14 (py -3.14 on Windows)
- Npcap
- Scapy

## Usage
powershell
py -3.14 -m pip install scapy
py -3.14 ids.py


## Sample Output
text
Network Intrusion Detection System Started
Using interface: MediaTek Wi-Fi 6 MT7921 Wireless LAN Card (192.168.1.95)
Monitoring: Port Scan | SYN Flood | ICMP Flood | Suspicious Ports
Press CTRL+C to stop...

 ALERT | SYN FLOOD | SRC: 192.168.1.95 | Sent 20 SYN packets -> Target: 192.168.1.254
 ALERT | SYN FLOOD | SRC: 192.168.1.95 | Sent 20 SYN packets -> Target: 192.168.1.254


## Limitations
- Simple threshold rules can trigger false positives on busy or local networks
- Intended strictly for learning, lab environments, and authorized networks
