import time
from collections import defaultdict
from scapy.all import sniff, IP, TCP, ICMP, conf

IFACE_IP = "192.168.1.95"
SUSPICIOUS_PORTS = {8080, 4444, 5555, 6667, 1337}

port_scan_tracker = defaultdict(set)
syn_counter = defaultdict(int)
icmp_counter = defaultdict(int)

def pick_iface(ip_target):
    for iface in conf.ifaces.values():
        if getattr(iface, "ip", None) == ip_target:
            return iface
    return conf.iface

def log_alert(alert_type, src, details):
    now = time.strftime("%H:%M:%S")
    print(f"[{now}] ALERT | {alert_type} | SRC: {src} | {details}")

def analyze(pkt):
    if not pkt.haslayer(IP):
        return
    src = pkt[IP].src
    dst = pkt[IP].dst

    if pkt.haslayer(TCP):
        dport = pkt[TCP].dport
        flags = pkt[TCP].flags

        if dport in SUSPICIOUS_PORTS:
            log_alert("SUSPICIOUS PORT", src, f"Connection to port {dport} -> Target: {dst}")

        if flags & 0x02:  # SYN флаг
            syn_counter[src] += 1
            if syn_counter[src] >= 20:
                log_alert("SYN FLOOD", src, f"Sent {syn_counter[src]} SYN packets -> Target: {dst}")
                syn_counter[src] = 0

            port_scan_tracker[src].add(dport)
            if len(port_scan_tracker[src]) >= 5:
                log_alert("PORT SCAN", src, f"Scanned {len(port_scan_tracker[src])} ports -> Target: {dst}")
                port_scan_tracker[src].clear()

    elif pkt.haslayer(ICMP):
        icmp_counter[src] += 1
        if icmp_counter[src] >= 10:
            log_alert("ICMP FLOOD", src, f"Sent {icmp_counter[src]} ICMP packets -> Target: {dst}")
            icmp_counter[src] = 0

if __name__ == "__main__":
    iface = pick_iface(IFACE_IP)
    print("Network Intrusion Detection System Started")
    print(f"Using interface: {iface.description} ({iface.ip})")
    print("Monitoring: Port Scan | SYN Flood | ICMP Flood | Suspicious Ports")
    print("Press CTRL+C to stop...\n")
    sniff(iface=iface, prn=analyze, store=False)