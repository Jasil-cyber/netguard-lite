# portscan_watch.py
import time
from collections import defaultdict
from scapy.all import sniff, IP, TCP
from config import INTERFACE
from logger import log_alert

# How many seconds count as "recent"
TIME_WINDOW = 10
# How many different ports from one IP in that window = suspicious
PORT_THRESHOLD = 15

# Tracks: { source_ip: [(port, timestamp), ...] }
activity = defaultdict(list)
# Prevents spamming the same alert repeatedly for the same IP
already_alerted = set()

def process_packet(packet):
    if packet.haslayer(IP) and packet.haslayer(TCP):
        src_ip = packet[IP].src
        dst_port = packet[TCP].dport
        now = time.time()

        # Record this (port, time) hit for this source IP
        activity[src_ip].append((dst_port, now))

        # Drop entries older than TIME_WINDOW seconds
        activity[src_ip] = [
            (port, t) for (port, t) in activity[src_ip]
            if now - t <= TIME_WINDOW
        ]

        # Count unique ports hit in the current window
        unique_ports = set(port for (port, t) in activity[src_ip])

        if len(unique_ports) > PORT_THRESHOLD and src_ip not in already_alerted:
            log_alert(
                "PORT_SCAN",
                f"{src_ip} hit {len(unique_ports)} different ports in {TIME_WINDOW}s — possible port scan"
            )
            already_alerted.add(src_ip)

def start_portscan_watch():
    print(f"[*] Starting port scan detection on {INTERFACE}...")
    sniff(iface=INTERFACE, filter="tcp", prn=process_packet, store=False)