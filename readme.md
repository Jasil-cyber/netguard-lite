# netguard-lite

Lightweight, multi-threaded network intrusion detection tool built with Python + Scapy. Runs on Kali Linux, detects ARP spoofing and port scans on the local network in real time, and feeds alerts into a Splunk dashboard.

## Why this exists

Built as a hands-on cybersecurity project to learn packet-level detection logic — writing the detection code myself instead of just running an existing tool like Suricata — and to get comfortable with a real SIEM (Splunk) pipeline, since that combination maps directly to SOC analyst / cybersecurity intern work.

## Status: ✅ Complete (v1)

### Detection
- [x] `arp_watch.py` — detects ARP spoofing: flags any ARP reply claiming to be the router's IP but presenting a MAC address that doesn't match the known-good one (classic MITM signature)
- [x] `portscan_watch.py` — detects port scans: tracks unique destination ports per source IP in a rolling 10-second window, alerts if one IP hits more than 15 different ports
- [x] Both detectors run **concurrently** via Python threading — not sequential, genuinely parallel
- [x] `logger.py` — every alert is printed live and appended to `alerts.log` as a JSON line (timestamp, type, details)

### Testing
- [x] Verified end-to-end with crafted ARP spoof packets (random fake MAC per run) and simulated port scans (crafted SYN packets across 29 ports)
- [x] Confirmed both detectors fire correctly and simultaneously while running as a single process

### Splunk pipeline
- [x] Splunk Enterprise installed standalone on the same Kali VM
- [x] `alerts.log` added as a monitored data input, indexed as JSON (fields `type`, `details`, `timestamp` auto-extracted)
- [x] Dashboard built with 3 panels: alerts-over-time (column chart), alert-type breakdown (pie chart), recent-alerts (table)

**Dashboard:**


<img width="1072" height="772" alt="image" src="https://github.com/user-attachments/assets/feeb4932-8102-49dc-bb42-af017c300ad4" />

### Possible next steps
- [ ] CLI args (`--interface`, `--threshold`) instead of hardcoded config
- [ ] Grace-period handling so a legitimate router MAC change doesn't spam false positives
- [ ] Auto-refreshing dashboard for a live demo

## Project structure
```
netguard-lite/
├── main.py              # entry point — runs both detectors concurrently
├── arp_watch.py         # ARP spoof detection
├── portscan_watch.py    # port scan detection
├── logger.py            # JSON alert logging
├── config.py             # trusted router IP/MAC, interface, log path
```

## Setup

**Environment:** Kali Linux (VM, Bridged network mode — NAT mode is too slow/unreliable for this)

```bash
# Install dependencies
sudo apt install python3-pip -y
pip install scapy --break-system-packages

# Confirm scapy can sniff traffic
sudo python3 -c "from scapy.all import *; sniff(prn=lambda p: p.summary(), count=5)"

# Get your router's IP + MAC (for config.py)
ip route | grep default
arp -a | grep <router_ip>
```

Fill in `config.py` with your router's IP/MAC and your network interface name, then run:
```bash
sudo python3 main.py
```

## How detection works

**ARP spoofing:** `config.py` holds the known-good router IP + MAC. Every ARP reply ("is-at") claiming to be the router's IP is checked against that MAC. A mismatch means someone else on the network is impersonating the router — a classic ARP spoofing / man-in-the-middle setup.

**Port scanning:** for every TCP packet, the source IP and destination port are logged with a timestamp. Old entries outside a 10-second rolling window are dropped. If a single source IP touches more than 15 distinct ports inside that window, it's flagged as scan behaviour.

## Testing it yourself

**ARP spoof:**
```bash
sudo python3 -c "
from scapy.all import *
import random
fake_mac = ':'.join(['%02x' % random.randint(0,255) for _ in range(6)])
pkt = Ether(dst='ff:ff:ff:ff:ff:ff')/ARP(op=2, psrc='<router_ip>', hwsrc=fake_mac)
sendp(pkt, iface='<interface>', verbose=False)
print('Sent fake ARP with MAC:', fake_mac)
"
```

**Port scan:**
```bash
sudo python3 -c "
from scapy.all import *
import time, random
fake_ip = f'172.17.76.{random.randint(100,200)}'
for port in range(1, 30):
    pkt = Ether()/IP(src=fake_ip, dst='172.17.76.1')/TCP(dport=port, flags='S')
    sendp(pkt, iface='eth1', verbose=False)
    time.sleep(0.03)
print(f'Port scan from {fake_ip} sent')
```

> Note: use `sendp()` with an explicit `Ether()` frame, not `send()`. Layer-3 `send()` was unreliable in this VM setup (packets never actually left the interface); `sendp()` at Layer 2 worked consistently.

You should see `[ALERT]` lines print live in the terminal running `main.py`.

## Live detection output
Both detectors running concurrently, catching simulated ARP spoof and port scan traffic in real time:

<img width="735" height="325" alt="image" src="https://github.com/user-attachments/assets/9e7288a0-3e0d-4e30-b0b3-6dd4526c19d1" />


## Splunk setup (optional, for the dashboard)

1. Install Splunk Enterprise on Kali (needs ~6-8GB RAM allocated to the VM)
2. Settings → Add Data → Monitor → Files & Directories → point to `alerts.log`
3. New sourcetype, category "Structured," Indexed Extractions = JSON
4. New or existing index, then Review → Submit
5. Search with `index=<your_index> sourcetype=<your_sourcetype>`
6. Build panels: `timechart count by type` (column chart), `stats count by type` (pie chart), `table timestamp type details | sort -timestamp` (table) — save each as a panel on one dashboard

## Tech stack
Python 3 · Scapy · Kali Linux · Splunk Enterprise
