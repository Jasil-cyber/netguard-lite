# main.py
import threading
from arp_watch import start_arp_watch
from portscan_watch import start_portscan_watch

if __name__ == "__main__":
    arp_thread = threading.Thread(target=start_arp_watch)
    portscan_thread = threading.Thread(target=start_portscan_watch)

    arp_thread.start()
    portscan_thread.start()

    arp_thread.join()
    portscan_thread.join()