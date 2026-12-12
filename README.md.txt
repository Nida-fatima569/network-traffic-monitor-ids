# Real-Time Network Monitor & Active Port Scan IDS

A Python-based desktop security tool built with **Tkinter** and **Scapy** to monitor live TCP/IP network traffic, detect port scans and repeated port probes using a sliding time window, save/replay PCAP captures, log alerts, and manage Windows Firewall IP blocks.

---

## Author & Signature
* **Name:** Nida Fatima
* **Program:** BS Cyber Security (KFUEIT)
* **Signature:** `~ Nida Fatima | Cyber Security Lab Submission`

---

## Features & Functionality
* **Live TCP Traffic Monitoring:** Captures IP/TCP packets in real time using Scapy (`sniff`) on a background thread and updates a live GUI dashboard.
* **Scan & Probe Detection:** Tracks per-port hits and distinct ports probed within a configurable sliding window (`WINDOW_SECONDS`, default `10s`) to flag:
  * **TCP SYN Scan** (`flags == "S"` exceeding threshold)
  * **Repeated Port Probe** (exceeding single-port hit threshold)
  * **Multi-Port Scan** (probing multiple distinct ports within the window)
* **Whitelist Support:** Ignores trusted IPs listed in `whitelist.txt` (includes `127.0.0.1` by default).
* **Alert Popups & Logging:** Shows cooldown-protected alert popups during live monitoring and logs activity/alerts to `traffic_log.txt` and `security_alerts.csv`.
* **Firewall Mitigation:** Allows blocking a selected source IP via `netsh advfirewall` and unblocking session-blocked IPs from the UI.
* **PCAP Save & Offline Replay:** Saves captured packets to `.pcap` and loads existing `.pcap`/`.pcapng` files into a detailed packet inspection window.

---

## Installation & Setup Guide

### Prerequisites
* **OS:** Windows (required for `netsh advfirewall` block/unblock features and `os.startfile`)
* **Python:** Python 3.10+ recommended
* **Packet Capture Driver:** Npcap / WinPcap installed (required by Scapy on Windows for live packet sniffing)
* **Privileges:** Run your terminal or IDE (such as VS Code) **as Administrator** for live sniffing and firewall rule management.

### Setup Steps
1. **Clone the repository:**
   ```bash
   git clone [https://github.com/](https://github.com/)<your-username>/<your-repo-name>.git
   cd <your-repo-name>
   ```
2. **Install dependencies:**
   ```bash
   pip install scapy
   ```
   *(Note: `tkinter`, `csv`, `threading`, `subprocess`, and `collections` are part of the Python standard library.)*
3. **Configure whitelist (optional):**
   Add trusted IP addresses (one per line) to `whitelist.txt`.
4. **Run the application:**
   ```bash
   python ids_dashboard.py
   ```