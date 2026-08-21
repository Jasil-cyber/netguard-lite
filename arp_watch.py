# arp_watch.py
from scapy.all import sniff, ARP
from config import ROUTER_IP, ROUTER_MAC, INTERFACE
from logger import log_alert

def process_packet(packet):
    # We only care about ARP packets
    if packet.haslayer(ARP):
        arp = packet[ARP]
        
        # op=2 means "is-at" (an ARP reply, claiming "this IP is at this MAC")
        if arp.op == 2:
            src_ip = arp.psrc
            src_mac = arp.hwsrc
            
            # If someone claims to BE our router's IP...
            if src_ip == ROUTER_IP:
                # ...but the MAC doesn't match the real router MAC...
                if src_mac.lower() != ROUTER_MAC.lower():
                    # ...that's a spoofed ARP reply. Alert.
                    log_alert(
                        "ARP_SPOOF",
                        f"Someone claims to be router {ROUTER_IP} but MAC is {src_mac} (expected {ROUTER_MAC})"
                    )

def start_arp_watch():
    print(f"[*] Starting ARP spoof detection on {INTERFACE}...")
    sniff(iface=INTERFACE, filter="arp", prn=process_packet, store=False)