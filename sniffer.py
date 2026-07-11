import sys
import argparse
import threading
import time
import os
from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Raw
os.system('')
GREEN = '\033[92m'
RED = '\033[91m'
YELLOW = '\033[93m'
CYAN = '\033[96m'
RESET = '\033[0m'

def process_packet(packet):
    if packet.haslayer(IP):
        ip_src = packet[IP].src
        ip_dst = packet[IP].dst
        protocol = "Other"

        if packet.haslayer(TCP):
            protocol = "TCP"
            port_dst = packet[TCP].dport

            if packet[TCP].dport == 80 or packet[TCP].sport ==80:
                protocol = "HTTP (Unencrypted ;)"
            elif port_dst == 21:
                protocol = "FTP (Unencrypted ;)"
        elif packet.haslayer(UDP):
            protocol = "UDP"

        if packet.haslayer(Raw):
            raw_payload = packet[Raw].load
            text = raw_payload.decode('utf-8', errors='ignore').replace('\n', ' ').replace('\r', '')
            if text.strip():
                payload_info = f"\n    └─ {GREEN}[Data]: {text[:150]}{RESET}"
            else:
                payload_info = f"\n    └─ {RED}[Data]: <Invisible/Garbage bytes>{RESET}"
        else:
            payload_info = f"\n    └─ {YELLOW}[Data]: <Empty TCP Handshake>{RESET}"

        print(f"[{protocol}] {ip_src} -> {ip_dst}{payload_info}")

def start_sniff(filter_str):
    sniff(iface="Ethernet", filter=filter_str, prn=process_packet, store=False)

def main():
    parser = argparse.ArgumentParser(description="baaa")
    parser.add_argument("-f","--filter", type=str, help="BPF filter string", default="")
    parser.add_argument("-c","--count",type=int,help="Number of packets to capture (0 = infinite",default=0)
    args = parser.parse_args()

    print(f"[*] Starting capture...")
    print(f"[*] Filter: {args.filter if args.filter else 'None'} | Packet Count: {args.count if args.count > 0 else 'Infinite'}")
    print("[*] Press Ctrl+C to stop.\n")

    capture_thread = threading.Thread(target=start_sniff, args=(args.filter,))
    capture_thread.daemon = True
    capture_thread.start()

    try:
        while True:
            time.sleep(1)
    except PermissionError:
        print("[!] Error: Packet sniffing requires administrative privileges.")
        print("[!] Please run the script with 'sudo' (Linux/macOS) or as Administrator (Windows).")
        sys.exit(1)

    except KeyboardInterrupt:
        print("\n[*] Capture stopped by user. Exiting cleanly.")
        sys.exit(0)

    except Exception as e:
        print(f"\n[!] An unexpected error occurred: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()