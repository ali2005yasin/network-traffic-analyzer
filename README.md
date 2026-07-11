\# Network Traffic Analyzer



A lightweight, multi-threaded packet sniffer written in Python using Scapy. This tool captures raw network traffic, analyzes TCP/UDP headers, and actively extracts and decodes cleartext payloads (like HTTP) in real-time.



\## Project Purpose

I built this tool to deepen my understanding of network layers, the OSI model, and how data moves across a network. Instead of just logging IP addresses, this script actively intercepts the payload, handling TCP 3-way handshakes and decoding raw bytes into readable text.



\## Features

\*   \*\*Deep Packet Inspection:\*\* Extracts Source/Destination IPs, Ports, and Protocols.

\*   \*\*Payload Extraction:\*\* Captures and decodes raw data from unencrypted traffic (HTTP/FTP), safely ignoring garbage bytes.

\*   \*\*Multi-Threading:\*\* Runs the sniffing engine in a background thread to prevent OS-level blocking and ensure zero packet loss.

\*   \*\*BPF Filtering:\*\* Supports Berkeley Packet Filter syntax via command-line arguments to target specific traffic.

\*   \*\*Color-Coded CLI:\*\* Uses ANSI escape codes to visually distinguish between connections, empty handshakes, and actual data payloads.



\## Prerequisites

\*   Python 3.x

\*   \[Scapy](https://scapy.net/) (`pip install scapy`)

\*   > \*\*Windows Users:\*\* You must install \[Npcap](https://npcap.com/) in "WinPcap API-compatible Mode" to allow Python to read raw network interfaces.



\## Usage

> Because the script interacts directly with network hardware, it must be run with administrative privileges.



\*\*Basic Capture (All Traffic):\*\*

```bash

python sniffer.py



\*\*Targeted Capture (Web Traffic Only):\*\*

```bash

python sniffer.py -f "tcp and port 80"





\#What I Learned

During this project, I tackled several low-level networking and OS challenges:



* Windows Networking Quirks: Overcame Windows' native blocking of raw sockets by integrating the Npcap driver and forcing ANSI color processing in the PowerShell environment.



* TCP Handshakes: Modified the parsing logic to recognize empty TCP packets (SYN/ACK) versus packets containing actual data payloads.



* Thread Management: Implemented the threading library to prevent the sniff() function from locking the main terminal thread, allowing for graceful Ctrl+C exits without missing packets.



\### Disclaimer

> This tool was created for educational purposes and personal network analysis only.

