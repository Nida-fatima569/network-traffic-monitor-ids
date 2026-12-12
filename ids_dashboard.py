# =====================================================================
# Author: Nida Fatima
# Program: BS Cyber Security (KFUEIT)
# Project: Real-Time Network Monitor & Active Port Scan IDS
# Signature: ~ Nida Fatima | Cyber Security Lab Submission
# =====================================================================
import csv
import csv
import datetime
import os
import subprocess
import threading
import time
import tkinter as tk
from collections import Counter, defaultdict, deque
from tkinter import filedialog, messagebox, ttk

from scapy.all import ICMP, IP, TCP, UDP, rdpcap, sniff, wrpcap

# ---------------- CONFIGURATION ----------------
WINDOW_SECONDS = 10        # Sliding time window in seconds
PORT_HIT_THRESHOLD = 20    # Hits on a single port within the window to trigger an alert
MULTI_PORT_THRESHOLD = 10  # Distinct ports probed within the window to trigger a multi-port scan alert
POPUP_COOLDOWN = 15        # Minimum seconds between alert popups for the same IP
MAX_STORED_PCAP_PACKETS = 5000

LOG_TXT_FILE = "traffic_log.txt"
ALERTS_CSV_FILE = "security_alerts.csv"
WHITELIST_FILE = "whitelist.txt"
DEFAULT_PCAP_FILE = "captured_traffic.pcap"


class MiniIDSApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Real-Time Network Monitor & Active Port Scan IDS")
        self.root.geometry("1180x680")
        self.root.configure(bg="#121826")

        self.sniffing = False
        self.stop_event = threading.Event()
        self.lock = threading.Lock()

        # Tracking structures
        self.ip_port_events = defaultdict(lambda: defaultdict(deque))
        self.ip_all_events = defaultdict(deque)
        self.last_popup_time = defaultdict(float)
        self.whitelist = self.load_whitelist()
        self.captured_packets = deque(maxlen=MAX_STORED_PCAP_PACKETS)

        # Counters
        self.total_packets = 0
        self.unique_ips = set()
        self.total_alerts = 0
        self.blocked_ips = set()

        self.init_files()
        self.build_ui()

    def load_whitelist(self):
        default_trusted = {"127.0.0.1"}
        if not os.path.exists(WHITELIST_FILE):
            with open(WHITELIST_FILE, "w", encoding="utf-8") as f:
                f.write("# Trusted / Whitelisted IPs (one per line)\n127.0.0.1\n")
            return default_trusted

        trusted = set(default_trusted)
        with open(WHITELIST_FILE, "r", encoding="utf-8") as f:
            for line in f:
                ip = line.strip()
                if ip and not ip.startswith("#"):
                    trusted.add(ip)
        return trusted

    def init_files(self):
        with open(LOG_TXT_FILE, "a", encoding="utf-8") as f:
            f.write(f"\n=== Session Started: {datetime.datetime.now()} ===\n")

        if not os.path.exists(ALERTS_CSV_FILE):
            with open(ALERTS_CSV_FILE, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(["Timestamp", "Source IP", "Target Port", "Attempts (10s)", "Attack Type", "Action"])

    def build_ui(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure(
            "Treeview",
            background="#1e293b",
            foreground="#f8fafc",
            fieldbackground="#1e293b",
            rowheight=26,
            font=("Consolas", 10),
        )
        style.configure("Treeview.Heading", background="#334155", foreground="#f8fafc", font=("Segoe UI", 10, "bold"))

        # Top Header
        header = tk.Frame(self.root, bg="#0f172a", pady=12, padx=20)
        header.pack(fill="x")
        tk.Label(
            header,
            text="NETWORK TRAFFIC MONITOR & ACTIVE PORT SCAN IDS",
            font=("Segoe UI", 15, "bold"),
            fg="#38bdf8",
            bg="#0f172a",
        ).pack(side="left")

        self.status_badge = tk.Label(
            header,
            text="● IDLE",
            font=("Segoe UI", 11, "bold"),
            fg="#facc15",
            bg="#0f172a",
        )
        self.status_badge.pack(side="right")

        # Summary Cards
        cards_frame = tk.Frame(self.root, bg="#121826", pady=10, padx=20)
        cards_frame.pack(fill="x")

        self.lbl_packets = self._make_card(cards_frame, "TOTAL PACKETS", "0", "#38bdf8")
        self.lbl_ips = self._make_card(cards_frame, "UNIQUE IPS", "0", "#a78bfa")
        self.lbl_alerts = self._make_card(cards_frame, "SECURITY ALERTS", "0", "#f87171")
        self.lbl_blocked = self._make_card(cards_frame, "BLOCKED IPS", "0", "#fb923c")

        # Controls Bar
        ctrl_frame = tk.Frame(self.root, bg="#1e293b", pady=8, padx=20)
        ctrl_frame.pack(fill="x", padx=20, pady=(0, 10))

        self.btn_start = tk.Button(
            ctrl_frame,
            text="▶ Start Monitoring",
            command=self.start_monitoring,
            bg="#16a34a",
            fg="white",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            padx=12,
            pady=5,
        )
        self.btn_start.pack(side="left", padx=(0, 6))

        self.btn_stop = tk.Button(
            ctrl_frame,
            text="⏹ Stop",
            command=self.stop_monitoring,
            bg="#dc2626",
            fg="white",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            padx=12,
            pady=5,
            state="disabled",
        )
        self.btn_stop.pack(side="left", padx=(0, 12))

        tk.Label(ctrl_frame, text="10s Threshold:", bg="#1e293b", fg="#e2e8f0", font=("Segoe UI", 10)).pack(side="left")
        self.thresh_var = tk.StringVar(value=str(PORT_HIT_THRESHOLD))
        tk.Entry(ctrl_frame, textvariable=self.thresh_var, width=5, font=("Segoe UI", 10)).pack(side="left", padx=(4, 12))

        tk.Button(
            ctrl_frame,
            text="🛡 Block Selected IP",
            command=self.block_selected_ip,
            bg="#d97706",
            fg="white",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            padx=10,
            pady=5,
        ).pack(side="left", padx=(0, 6))

        tk.Button(
            ctrl_frame,
            text="🔓 Unblock All",
            command=self.unblock_all_ips,
            bg="#2563eb",
            fg="white",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            padx=10,
            pady=5,
        ).pack(side="left", padx=(0, 6))

        tk.Button(
            ctrl_frame,
            text="💾 Save PCAP",
            command=self.save_pcap_file,
            bg="#0d9488",
            fg="white",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            padx=10,
            pady=5,
        ).pack(side="left", padx=(0, 6))

        tk.Button(
            ctrl_frame,
            text="📂 Load PCAP",
            command=self.load_pcap_file,
            bg="#7c3aed",
            fg="white",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            padx=10,
            pady=5,
        ).pack(side="left", padx=(0, 6))

        tk.Button(
            ctrl_frame,
            text="📄 Open Logs",
            command=self.open_log_file,
            bg="#475569",
            fg="white",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            padx=10,
            pady=5,
        ).pack(side="right")

        # Live Traffic Table
        table_frame = tk.Frame(self.root, bg="#121826", padx=20)
        table_frame.pack(fill="both", expand=True)

        cols = ("Time", "Source IP", "Target Port", "10s Hits", "Status", "Detection / Note")
        self.tree = ttk.Treeview(table_frame, columns=cols, show="headings")
        widths = [100, 160, 110, 90, 110, 500]
        for col, w in zip(cols, widths):
            self.tree.heading(col, text=col)
            self.tree.column(col, width=w, anchor="center" if w < 200 else "w")

        self.tree.tag_configure("normal", foreground="#4ade80")
        self.tree.tag_configure("alert", background="#450a0a", foreground="#fca5a5")

        scrollbar = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        # Footer Info
        footer = tk.Label(
            self.root,
            text=f"Logs: {os.path.abspath(LOG_TXT_FILE)}  |  Alerts CSV: {os.path.abspath(ALERTS_CSV_FILE)}",
            font=("Consolas", 9),
            fg="#94a3b8",
            bg="#121826",
            pady=8,
            padx=20,
            anchor="w",
        )
        footer.pack(fill="x")

    def _make_card(self, parent, title, value, color):
        card = tk.Frame(parent, bg="#1e293b", padx=16, pady=10, relief="groove", bd=1)
        card.pack(side="left", expand=True, fill="x", padx=5)
        tk.Label(card, text=title, font=("Segoe UI", 9, "bold"), fg="#94a3b8", bg="#1e293b").pack(anchor="w")
        lbl = tk.Label(card, text=value, font=("Segoe UI", 16, "bold"), fg=color, bg="#1e293b")
        lbl.pack(anchor="w")
        return lbl

    def get_threshold(self):
        try:
            val = int(self.thresh_var.get())
            return max(1, val)
        except ValueError:
            return PORT_HIT_THRESHOLD

    def start_monitoring(self):
        if self.sniffing:
            return
        self.sniffing = True
        self.stop_event.clear()
        self.btn_start.config(state="disabled")
        self.btn_stop.config(state="normal")
        self.status_badge.config(text="● LIVE MONITORING", fg="#4ade80")

        t = threading.Thread(target=self._sniff_worker, daemon=True)
        t.start()

    def stop_monitoring(self):
        self.sniffing = False
        self.stop_event.set()
        self.btn_start.config(state="normal")
        self.btn_stop.config(state="disabled")
        self.status_badge.config(text="● STOPPED", fg="#f87171")

    def _sniff_worker(self):
        try:
            sniff(
                filter="ip and tcp",
                prn=lambda pkt: self._process_packet(pkt, show_popup=True),
                store=0,
                stop_filter=lambda _: self.stop_event.is_set(),
            )
        except Exception as exc:
            self.root.after(0, lambda: messagebox.showerror("Sniffing Error", f"Run VS Code as Administrator.\n\nDetails: {exc}"))
            self.root.after(0, self.stop_monitoring)

    def _process_packet(self, packet, show_popup=True, store_packet=True):
        if not (packet.haslayer(IP) and packet.haslayer(TCP)):
            return None

        now = time.time()
        pkt_time = float(getattr(packet, "time", now))
        ts_full = datetime.datetime.fromtimestamp(pkt_time).strftime("%Y-%m-%d %H:%M:%S")
        ts_short = datetime.datetime.fromtimestamp(pkt_time).strftime("%H:%M:%S")
        src_ip = packet[IP].src
        dst_port = int(packet[TCP].dport)
        flags = str(packet[TCP].flags)
        is_syn_only = flags == "S"
        threshold = self.get_threshold()

        with self.lock:
            if store_packet:
                self.captured_packets.append(packet)

            self.total_packets += 1
            self.unique_ips.add(src_ip)

            # Sliding window per (IP, port)
            port_q = self.ip_port_events[src_ip][dst_port]
            port_q.append(pkt_time)
            while port_q and (pkt_time - port_q[0]) > WINDOW_SECONDS:
                port_q.popleft()
            port_hits_10s = len(port_q)

            # Sliding window across all ports for this IP
            all_q = self.ip_all_events[src_ip]
            all_q.append((pkt_time, dst_port))
            while all_q and (pkt_time - all_q[0][0]) > WINDOW_SECONDS:
                all_q.popleft()
            distinct_ports_10s = len({p for _, p in all_q})

            is_whitelisted = src_ip in self.whitelist
            attack_type = None

            if not is_whitelisted:
                if port_hits_10s > threshold:
                    attack_type = "TCP SYN Scan" if is_syn_only else "Repeated Port Probe"
                elif distinct_ports_10s >= MULTI_PORT_THRESHOLD:
                    attack_type = "Multi-Port Scan"

            if attack_type:
                status = "ALERT"
                note = f"{attack_type} ({distinct_ports_10s} ports in {WINDOW_SECONDS}s)"
                self.total_alerts += 1

                # Log to CSV & TXT
                self._write_alert_csv(ts_full, src_ip, dst_port, port_hits_10s, attack_type, "Detected")
                log_line = f"[{ts_full}] [ALERT] {src_ip} -> Port {dst_port} | 10s Hits: {port_hits_10s} | {note}\n"

                # Popup with cooldown (only during live monitoring)
                if show_popup and (now - self.last_popup_time[src_ip]) >= POPUP_COOLDOWN:
                    self.last_popup_time[src_ip] = now
                    self.root.after(
                        0,
                        lambda ip=src_ip, pt=dst_port, hits=port_hits_10s, atype=attack_type: messagebox.showwarning(
                            "SECURITY ALERT — PORT SCAN DETECTED",
                            f"Attack Type: {atype}\nSource IP: {ip}\nTarget Port: {pt}\nHits in {WINDOW_SECONDS}s: {hits}",
                        ),
                    )
            else:
                status = "NORMAL"
                note = "Whitelisted IP" if is_whitelisted else f"Flags: {flags} | Normal activity"
                log_line = f"[{ts_full}] [NORMAL] {src_ip} -> Port {dst_port} | 10s Hits: {port_hits_10s} | {note}\n"

            with open(LOG_TXT_FILE, "a", encoding="utf-8") as f:
                f.write(log_line)

            row_data = (ts_short, src_ip, str(dst_port), str(port_hits_10s), status, note)
            tag = "alert" if status == "ALERT" else "normal"

            self.root.after(0, lambda r=row_data, tg=tag: self._update_ui(r, tg))
            return status, note

    def _extract_packet_detail(self, idx, pkt, status="NORMAL", note=""):
        pkt_time = float(getattr(pkt, "time", time.time()))
        ts_short = datetime.datetime.fromtimestamp(pkt_time).strftime("%H:%M:%S")
        pkt_len = len(pkt)

        if pkt.haslayer(IP):
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            if pkt.haslayer(TCP):
                proto = "TCP"
                src_port = str(pkt[TCP].sport)
                dst_port = str(pkt[TCP].dport)
                flags = str(pkt[TCP].flags)
            elif pkt.haslayer(UDP):
                proto = "UDP"
                src_port = str(pkt[UDP].sport)
                dst_port = str(pkt[UDP].dport)
                flags = "-"
            elif pkt.haslayer(ICMP):
                proto = "ICMP"
                src_port = "-"
                dst_port = "-"
                flags = "-"
            else:
                proto = f"IP({pkt[IP].proto})"
                src_port = "-"
                dst_port = "-"
                flags = "-"
        else:
            src_ip = "-"
            dst_ip = "-"
            proto = pkt.name
            src_port = "-"
            dst_port = "-"
            flags = "-"

        info_text = note if note else f"{proto} packet ({pkt_len} bytes)"
        return (str(idx), ts_short, src_ip, dst_ip, proto, src_port, dst_port, flags, str(pkt_len), status, info_text)

    def _open_pcap_details_window(self, file_path, packets, packet_rows, tcp_count, alert_count, src_counter, port_counter):
        win = tk.Toplevel(self.root)
        win.title(f"PCAP Packet Details — {os.path.basename(file_path)}")
        win.geometry("1220x660")
        win.configure(bg="#121826")

        top_bar = tk.Frame(win, bg="#0f172a", pady=10, padx=18)
        top_bar.pack(fill="x")
        tk.Label(
            top_bar,
            text=f"PCAP ANALYSIS & PACKET DETAILS: {os.path.basename(file_path)}",
            font=("Segoe UI", 13, "bold"),
            fg="#38bdf8",
            bg="#0f172a",
        ).pack(side="left")

        top_srcs = ", ".join(f"{ip} ({cnt})" for ip, cnt in src_counter.most_common(3)) or "None"
        top_ports = ", ".join(f"{pt} ({cnt})" for pt, cnt in port_counter.most_common(4)) or "None"

        summary_text = (
            f"Total Packets: {len(packets)}   |   TCP/IP Analyzed: {tcp_count}   |   "
            f"Alerts Triggered: {alert_count}   |   Top Source IPs: {top_srcs}   |   Top Target Ports: {top_ports}"
        )
        tk.Label(
            win,
            text=summary_text,
            font=("Consolas", 9, "bold"),
            fg="#e2e8f0",
            bg="#1e293b",
            pady=8,
            padx=16,
            anchor="w",
        ).pack(fill="x", padx=18, pady=(10, 8))

        frame = tk.Frame(win, bg="#121826", padx=18)
        frame.pack(fill="both", expand=True, pady=(0, 14))

        cols = ("#", "Time", "Source IP", "Dest IP", "Proto", "Src Port", "Dst Port", "Flags", "Length", "Status", "Details")
        pkt_tree = ttk.Treeview(frame, columns=cols, show="headings")
        widths = [55, 85, 135, 135, 70, 75, 75, 65, 75, 80, 320]
        for col, w in zip(cols, widths):
            pkt_tree.heading(col, text=col)
            pkt_tree.column(col, width=w, anchor="center" if w < 150 else "w")

        pkt_tree.tag_configure("normal", foreground="#4ade80")
        pkt_tree.tag_configure("alert", background="#450a0a", foreground="#fca5a5")

        for r in packet_rows:
            tg = "alert" if r[9] == "ALERT" else "normal"
            pkt_tree.insert("", "end", values=r, tags=(tg,))

        y_scroll = ttk.Scrollbar(frame, orient="vertical", command=pkt_tree.yview)
        pkt_tree.configure(yscrollcommand=y_scroll.set)
        pkt_tree.pack(side="left", fill="both", expand=True)
        y_scroll.pack(side="right", fill="y")

    def save_pcap_file(self):
        with self.lock:
            pkts = list(self.captured_packets)

        if not pkts:
            messagebox.showinfo("No Packets", "No captured packets available to save yet.")
            return

        file_path = filedialog.asksaveasfilename(
            title="Save Captured Packets as PCAP",
            initialdir=os.getcwd(),
            initialfile=DEFAULT_PCAP_FILE,
            defaultextension=".pcap",
            filetypes=[("PCAP Files", "*.pcap"), ("PCAPNG Files", "*.pcapng"), ("All Files", "*.*")],
        )
        if not file_path:
            return

        try:
            wrpcap(file_path, pkts)
            messagebox.showinfo("PCAP Saved", f"Saved {len(pkts)} packets to:\n{file_path}")
        except Exception as exc:
            messagebox.showerror("Save PCAP Error", f"Failed to save PCAP file:\n{exc}")

    def load_pcap_file(self):
        if self.sniffing:
            messagebox.showwarning("Monitoring Active", "Please stop live monitoring before loading a PCAP file.")
            return

        file_path = filedialog.askopenfilename(
            title="Load PCAP File for Analysis",
            initialdir=os.getcwd(),
            filetypes=[("PCAP Files", "*.pcap *.pcapng"), ("All Files", "*.*")],
        )
        if not file_path:
            return

        try:
            packets = rdpcap(file_path)
        except Exception as exc:
            messagebox.showerror("Load PCAP Error", f"Failed to read PCAP file:\n{exc}")
            return

        # Reset sliding windows for clean offline replay analysis
        with self.lock:
            self.ip_port_events.clear()
            self.ip_all_events.clear()

        tcp_count = 0
        alert_count = 0
        src_counter = Counter()
        port_counter = Counter()
        packet_rows = []

        for idx, pkt in enumerate(packets, start=1):
            if pkt.haslayer(IP):
                src_counter[pkt[IP].src] += 1
            if pkt.haslayer(TCP) or pkt.haslayer(UDP):
                port = int(pkt[TCP].dport) if pkt.haslayer(TCP) else int(pkt[UDP].dport)
                port_counter[port] += 1

            if pkt.haslayer(IP) and pkt.haslayer(TCP):
                res = self._process_packet(pkt, show_popup=False, store_packet=False)
                tcp_count += 1
                status, note = res if res else ("NORMAL", "")
                if status == "ALERT":
                    alert_count += 1
                packet_rows.append(self._extract_packet_detail(idx, pkt, status=status, note=note))
            else:
                packet_rows.append(self._extract_packet_detail(idx, pkt, status="NORMAL", note="Non-TCP/IP packet"))

        self._open_pcap_details_window(file_path, packets, packet_rows, tcp_count, alert_count, src_counter, port_counter)

    def _update_ui(self, row_data, tag):
        self.lbl_packets.config(text=str(self.total_packets))
        self.lbl_ips.config(text=str(len(self.unique_ips)))
        self.lbl_alerts.config(text=str(self.total_alerts))
        self.lbl_blocked.config(text=str(len(self.blocked_ips)))

        self.tree.insert("", 0, values=row_data, tags=(tag,))
        if len(self.tree.get_children()) > 250:
            self.tree.delete(self.tree.get_children()[-1])

    def _write_alert_csv(self, ts, src_ip, dst_port, hits, attack_type, action):
        with open(ALERTS_CSV_FILE, "a", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow([ts, src_ip, dst_port, hits, attack_type, action])

    def block_selected_ip(self):
        selected = self.tree.selection()
        if not selected:
            messagebox.showinfo("Select Row", "Please select a row containing an IP address from the table first.")
            return

        ip = self.tree.item(selected[0], "values")[1]
        if ip in self.whitelist:
            messagebox.showwarning("Whitelisted IP", f"{ip} is in the whitelist and was not blocked.")
            return

        rule_name = f"MiniIDS_Block_{ip}"
        cmd = [
            "netsh",
            "advfirewall",
            "firewall",
            "add",
            "rule",
            f"name={rule_name}",
            "dir=in",
            "action=block",
            f"remoteip={ip}",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode == 0:
            self.blocked_ips.add(ip)
            self.lbl_blocked.config(text=str(len(self.blocked_ips)))
            self._write_alert_csv(
                datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                ip,
                "-",
                "-",
                "Manual Firewall Block",
                "Blocked",
            )
            messagebox.showinfo("IP Blocked", f"Windows Firewall has successfully blocked {ip}.")
        else:
            messagebox.showerror("Firewall Error", f"Unable to block IP (Run VS Code as Administrator).\n{res.stderr}")

    def unblock_all_ips(self):
        if not self.blocked_ips:
            messagebox.showinfo("No Blocked IPs", "No IP addresses have been blocked in this session.")
            return

        for ip in list(self.blocked_ips):
            rule_name = f"MiniIDS_Block_{ip}"
            subprocess.run(
                ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"],
                capture_output=True,
                text=True,
            )
            self.blocked_ips.discard(ip)

        self.lbl_blocked.config(text="0")
        messagebox.showinfo("Unblocked", "All Windows Firewall rules for blocked IPs have been removed.")

    def open_log_file(self):
        os.startfile(os.path.abspath(LOG_TXT_FILE))


if __name__ == "__main__":
    root = tk.Tk()
    app = MiniIDSApp(root)
    root.mainloop()
