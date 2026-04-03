"""
Network Port Scanner — Enhanced GUI
─────────────────────────────────────
Features:
  • Dark modern theme with accent colours
  • Treeview results table (sortable columns)
  • Banner / service-version grabbing
  • Port-range presets (Top 20, Top 100, All, Custom)
  • Adjustable timeout & thread count
  • Export to TXT / CSV / JSON
  • Scan statistics panel
  • Right-click context menu on results
  • Keyboard shortcuts (Enter → scan, Esc → stop, Ctrl+S → save)
  • Graceful shutdown on window close
"""

import socket
import threading
import time
import queue
import sys
import json
import csv
import io
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from datetime import datetime

# ──────────────────────────────────
# Colour Palette & Theme Constants
# ──────────────────────────────────
COLORS = {
    "bg_dark":       "#1a1b26",
    "bg_mid":        "#24283b",
    "bg_light":      "#2f3347",
    "bg_entry":      "#1f2233",
    "fg":            "#c0caf5",
    "fg_dim":        "#565f89",
    "fg_bright":     "#e0e6ff",
    "accent":        "#7aa2f7",
    "accent_hover":  "#89b4fa",
    "green":         "#9ece6a",
    "red":           "#f7768e",
    "orange":        "#ff9e64",
    "yellow":        "#e0af68",
    "purple":        "#bb9af7",
    "border":        "#3b4261",
    "selection":     "#33467c",
}

# ──────────────────────────────────
# Service Map (extended)
# ──────────────────────────────────
COMMON_PORTS = {
    20: "FTP-Data",   21: "FTP",        22: "SSH",        23: "Telnet",
    25: "SMTP",       53: "DNS",        67: "DHCP-S",     68: "DHCP-C",
    69: "TFTP",       80: "HTTP",       110: "POP3",      111: "RPCBind",
    119: "NNTP",      123: "NTP",       135: "MS-RPC",    137: "NetBIOS-NS",
    138: "NetBIOS-DG",139: "NetBIOS-SS",143: "IMAP",      161: "SNMP",
    162: "SNMP-Trap", 389: "LDAP",      443: "HTTPS",     445: "SMB",
    465: "SMTPS",     514: "Syslog",    515: "LPD",       587: "SMTP-Sub",
    636: "LDAPS",     993: "IMAPS",     995: "POP3S",     1080: "SOCKS",
    1433: "MSSQL",    1521: "Oracle",   1723: "PPTP",     2049: "NFS",
    3306: "MySQL",    3389: "RDP",      5432: "PostgreSQL",5900: "VNC",
    5901: "VNC-1",    6379: "Redis",    8080: "HTTP-Alt", 8443: "HTTPS-Alt",
    8888: "HTTP-Alt2",9090: "WebProxy", 9200: "Elastic",  27017: "MongoDB",
}

PORT_PRESETS = {
    "Top 20":  [21, 22, 23, 25, 53, 80, 110, 111, 135, 139,
                143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080],
    "Top 100": sorted(COMMON_PORTS.keys()),
    "Well-Known (1-1023)": (1, 1023),
    "All (1-65535)":       (1, 65535),
    "Custom":  None,
}

# ──────────────────────────────────
# Scanner Engine
# ──────────────────────────────────
class PortScanner:
    """Threaded TCP port scanner with optional banner grabbing."""

    def __init__(self, target: str, start_port: int, end_port: int,
                 timeout: float = 0.5, max_workers: int = 500,
                 grab_banner: bool = False):
        self.target = target
        self.start_port = start_port
        self.end_port = end_port
        self.timeout = timeout
        self.max_workers = max_workers
        self.grab_banner = grab_banner
        self._stop_event = threading.Event()

        self.total_ports = max(0, end_port - start_port + 1)
        self.scanned_count = 0
        self.open_ports: list[tuple[int, str, str]] = []   # (port, service, banner)
        self._lock = threading.Lock()
        self.result_queue: queue.Queue = queue.Queue()

    def stop(self):
        self._stop_event.set()

    @property
    def stopped(self) -> bool:
        return self._stop_event.is_set()

    def resolve_target(self) -> str:
        return socket.gethostbyname(self.target)

    def _grab_banner(self, sock: socket.socket, port: int) -> str:
        """Attempt to read a service banner from the open port."""
        try:
            # Some services send a banner on connect; others need a nudge
            if port in (80, 443, 8080, 8443):
                sock.sendall(b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n")
            elif port in (25, 587, 465):
                pass  # SMTP sends banner automatically
            else:
                sock.sendall(b"\r\n")
            banner = sock.recv(1024).decode("utf-8", errors="replace").strip()
            # Truncate long banners
            if len(banner) > 120:
                banner = banner[:117] + "..."
            return banner.split("\r\n")[0] if banner else ""
        except Exception:
            return ""

    def _scan_port(self, port: int):
        if self._stop_event.is_set():
            return
        banner = ""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(self.timeout)
            result = s.connect_ex((self.target, port))
            if result == 0:
                service = COMMON_PORTS.get(port, "Unknown")
                if self.grab_banner:
                    banner = self._grab_banner(s, port)
                with self._lock:
                    self.open_ports.append((port, service, banner))
                self.result_queue.put(("open", port, service, banner))
            s.close()
        except Exception as e:
            self.result_queue.put(("error", port, str(e), ""))
        finally:
            with self._lock:
                self.scanned_count += 1
            self.result_queue.put(("progress", self.scanned_count, self.total_ports, ""))

    def _worker_wrapper(self, sem: threading.Semaphore, port: int):
        try:
            self._scan_port(port)
        finally:
            sem.release()

    def run(self):
        sem = threading.Semaphore(self.max_workers)
        threads: list[threading.Thread] = []

        for port in range(self.start_port, self.end_port + 1):
            if self._stop_event.is_set():
                break
            sem.acquire()
            t = threading.Thread(target=self._worker_wrapper,
                                 args=(sem, port), daemon=True)
            threads.append(t)
            t.start()

        for t in threads:
            t.join()

        self.result_queue.put(("done", None, None, None))


# ──────────────────────────────────
# Modern Dark Theme Setup
# ──────────────────────────────────
def apply_dark_theme(root: tk.Tk):
    """Apply a modern dark colour scheme to ttk widgets."""
    style = ttk.Style(root)
    style.theme_use("clam")

    # General
    style.configure(".", background=COLORS["bg_dark"], foreground=COLORS["fg"],
                     fieldbackground=COLORS["bg_entry"], bordercolor=COLORS["border"],
                     insertcolor=COLORS["fg"], font=("Segoe UI", 10))

    # Frames
    style.configure("TFrame", background=COLORS["bg_dark"])
    style.configure("TLabelframe", background=COLORS["bg_dark"],
                     foreground=COLORS["accent"], bordercolor=COLORS["border"])
    style.configure("TLabelframe.Label", background=COLORS["bg_dark"],
                     foreground=COLORS["accent"], font=("Segoe UI", 10, "bold"))

    # Labels
    style.configure("TLabel", background=COLORS["bg_dark"],
                     foreground=COLORS["fg"])
    style.configure("Accent.TLabel", foreground=COLORS["accent"])
    style.configure("Stats.TLabel", foreground=COLORS["fg_dim"],
                     font=("Segoe UI", 9))
    style.configure("Title.TLabel", foreground=COLORS["fg_bright"],
                     font=("Segoe UI", 14, "bold"))

    # Entries
    style.configure("TEntry", fieldbackground=COLORS["bg_entry"],
                     foreground=COLORS["fg"], bordercolor=COLORS["border"],
                     insertcolor=COLORS["fg"])
    style.map("TEntry",
              fieldbackground=[("focus", COLORS["bg_light"])],
              bordercolor=[("focus", COLORS["accent"])])

    # Buttons
    style.configure("TButton", background=COLORS["bg_light"],
                     foreground=COLORS["fg"], bordercolor=COLORS["border"],
                     padding=(12, 6), font=("Segoe UI", 10))
    style.map("TButton",
              background=[("active", COLORS["bg_mid"]),
                          ("disabled", COLORS["bg_dark"])],
              foreground=[("disabled", COLORS["fg_dim"])])

    # Accent Button
    style.configure("Accent.TButton", background=COLORS["accent"],
                     foreground=COLORS["bg_dark"], font=("Segoe UI", 10, "bold"))
    style.map("Accent.TButton",
              background=[("active", COLORS["accent_hover"]),
                          ("disabled", COLORS["fg_dim"])],
              foreground=[("disabled", COLORS["bg_mid"])])

    # Danger Button
    style.configure("Danger.TButton", background=COLORS["red"],
                     foreground=COLORS["bg_dark"], font=("Segoe UI", 10, "bold"))
    style.map("Danger.TButton",
              background=[("active", "#ff99a8"), ("disabled", COLORS["fg_dim"])],
              foreground=[("disabled", COLORS["bg_mid"])])

    # Progressbar
    style.configure("pointed.Horizontal.TProgressbar",
                     troughcolor=COLORS["bg_light"],
                     background=COLORS["accent"],
                     bordercolor=COLORS["border"],
                     lightcolor=COLORS["accent"],
                     darkcolor=COLORS["accent"])

    # Combobox
    style.configure("TCombobox", fieldbackground=COLORS["bg_entry"],
                     background=COLORS["bg_light"], foreground=COLORS["fg"],
                     bordercolor=COLORS["border"], arrowcolor=COLORS["accent"],
                     selectbackground=COLORS["selection"],
                     selectforeground=COLORS["fg_bright"])
    style.map("TCombobox",
              fieldbackground=[("readonly", COLORS["bg_entry"])],
              foreground=[("readonly", COLORS["fg"])],
              bordercolor=[("focus", COLORS["accent"])])

    # Checkbutton
    style.configure("TCheckbutton", background=COLORS["bg_dark"],
                     foreground=COLORS["fg"])
    style.map("TCheckbutton",
              background=[("active", COLORS["bg_dark"])])

    # Treeview
    style.configure("Treeview",
                     background=COLORS["bg_mid"],
                     foreground=COLORS["fg"],
                     fieldbackground=COLORS["bg_mid"],
                     bordercolor=COLORS["border"],
                     rowheight=28,
                     font=("Consolas", 10))
    style.configure("Treeview.Heading",
                     background=COLORS["bg_light"],
                     foreground=COLORS["accent"],
                     font=("Segoe UI", 10, "bold"),
                     bordercolor=COLORS["border"])
    style.map("Treeview",
              background=[("selected", COLORS["selection"])],
              foreground=[("selected", COLORS["fg_bright"])])
    style.map("Treeview.Heading",
              background=[("active", COLORS["bg_mid"])])

    # Scrollbar
    style.configure("Vertical.TScrollbar",
                     background=COLORS["bg_light"],
                     troughcolor=COLORS["bg_dark"],
                     bordercolor=COLORS["bg_dark"],
                     arrowcolor=COLORS["accent"])

    root.configure(bg=COLORS["bg_dark"])
    root.option_add("*TCombobox*Listbox.background", COLORS["bg_entry"])
    root.option_add("*TCombobox*Listbox.foreground", COLORS["fg"])
    root.option_add("*TCombobox*Listbox.selectBackground", COLORS["selection"])
    root.option_add("*TCombobox*Listbox.selectForeground", COLORS["fg_bright"])


# ──────────────────────────────────
# Main GUI Application
# ──────────────────────────────────
class ScannerGUI(tk.Tk):
    """Enhanced network port scanner with a modern dark UI."""

    def __init__(self):
        super().__init__()
        self.title("⚡ NetProbe — Advanced Port Scanner")
        self.geometry("960x680")
        self.minsize(860, 600)

        apply_dark_theme(self)

        self.scanner_thread: threading.Thread | None = None
        self.scanner: PortScanner | None = None
        self.start_time: float | None = None
        self.poll_after_ms = 30
        self.scan_history: list[dict] = []

        self._build_ui()
        self._bind_shortcuts()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # ───────────── UI Construction ─────────────
    def _build_ui(self):
        # ── Title Bar ──
        frm_title = ttk.Frame(self)
        frm_title.pack(fill="x", padx=16, pady=(12, 4))
        ttk.Label(frm_title, text="⚡ NetProbe", style="Title.TLabel").pack(side="left")
        ttk.Label(frm_title, text="Advanced Port Scanner  |  Ctrl+Enter: Scan  •  Esc: Stop  •  Ctrl+S: Save",
                  style="Stats.TLabel").pack(side="right")

        # ── Scan Settings ──
        frm_top = ttk.LabelFrame(self, text="  Scan Configuration  ")
        frm_top.pack(fill="x", padx=16, pady=(4, 8))

        # Row 0: Target + Preset
        ttk.Label(frm_top, text="Target:").grid(row=0, column=0, padx=(12, 4), pady=8, sticky="e")
        self.ent_target = ttk.Entry(frm_top, width=32)
        self.ent_target.grid(row=0, column=1, padx=4, pady=8, sticky="ew")

        ttk.Label(frm_top, text="Preset:").grid(row=0, column=2, padx=(16, 4), pady=8, sticky="e")
        self.cmb_preset = ttk.Combobox(frm_top, values=list(PORT_PRESETS.keys()),
                                        state="readonly", width=18)
        self.cmb_preset.set("Custom")
        self.cmb_preset.grid(row=0, column=3, padx=4, pady=8, sticky="w")
        self.cmb_preset.bind("<<ComboboxSelected>>", self._on_preset_change)

        # Row 1: Ports + Timeout + Threads
        ttk.Label(frm_top, text="Start Port:").grid(row=1, column=0, padx=(12, 4), pady=8, sticky="e")
        self.ent_start = ttk.Entry(frm_top, width=10)
        self.ent_start.insert(0, "1")
        self.ent_start.grid(row=1, column=1, padx=4, pady=8, sticky="w")

        ttk.Label(frm_top, text="End Port:").grid(row=1, column=2, padx=(16, 4), pady=8, sticky="e")
        self.ent_end = ttk.Entry(frm_top, width=10)
        self.ent_end.insert(0, "1024")
        self.ent_end.grid(row=1, column=3, padx=4, pady=8, sticky="w")

        ttk.Label(frm_top, text="Timeout (s):").grid(row=1, column=4, padx=(16, 4), pady=8, sticky="e")
        self.ent_timeout = ttk.Entry(frm_top, width=8)
        self.ent_timeout.insert(0, "0.5")
        self.ent_timeout.grid(row=1, column=5, padx=4, pady=8, sticky="w")

        ttk.Label(frm_top, text="Threads:").grid(row=1, column=6, padx=(16, 4), pady=8, sticky="e")
        self.ent_threads = ttk.Entry(frm_top, width=8)
        self.ent_threads.insert(0, "500")
        self.ent_threads.grid(row=1, column=7, padx=(4, 12), pady=8, sticky="w")

        # Row 2: Banner grab checkbox + Buttons
        self.var_banner = tk.BooleanVar(value=False)
        chk_banner = ttk.Checkbutton(frm_top, text="Grab Banners (slower)",
                                      variable=self.var_banner)
        chk_banner.grid(row=2, column=0, columnspan=2, padx=12, pady=8, sticky="w")

        frm_btns = ttk.Frame(frm_top)
        frm_btns.grid(row=2, column=4, columnspan=4, padx=12, pady=8, sticky="e")

        self.btn_start = ttk.Button(frm_btns, text="▶  Start Scan",
                                     command=self.start_scan, style="Accent.TButton")
        self.btn_start.pack(side="left", padx=(0, 8))

        self.btn_stop = ttk.Button(frm_btns, text="■  Stop",
                                    command=self.stop_scan, style="Danger.TButton",
                                    state="disabled")
        self.btn_stop.pack(side="left")

        frm_top.grid_columnconfigure(1, weight=1)

        # ── Status / Progress ──
        frm_status = ttk.Frame(self)
        frm_status.pack(fill="x", padx=16, pady=(0, 4))

        self.var_status = tk.StringVar(value="⏸  Idle — enter a target and press Start")
        self.lbl_status = ttk.Label(frm_status, textvariable=self.var_status,
                                     style="Accent.TLabel")
        self.lbl_status.pack(side="left")

        self.var_elapsed = tk.StringVar(value="")
        self.lbl_elapsed = ttk.Label(frm_status, textvariable=self.var_elapsed,
                                      style="Stats.TLabel")
        self.lbl_elapsed.pack(side="right")

        self.progress = ttk.Progressbar(self, orient="horizontal", mode="determinate",
                                         style="pointed.Horizontal.TProgressbar")
        self.progress.pack(fill="x", padx=16, pady=(0, 8))

        # ── Stats Row ──
        frm_stats = ttk.Frame(self)
        frm_stats.pack(fill="x", padx=16, pady=(0, 4))

        self.var_stat_total = tk.StringVar(value="Total: —")
        self.var_stat_open = tk.StringVar(value="Open: —")
        self.var_stat_rate = tk.StringVar(value="Rate: —")
        self.var_stat_closed = tk.StringVar(value="Closed: —")

        for var in [self.var_stat_total, self.var_stat_open,
                    self.var_stat_closed, self.var_stat_rate]:
            ttk.Label(frm_stats, textvariable=var,
                      style="Stats.TLabel").pack(side="left", padx=(0, 24))

        # ── Results Treeview ──
        frm_results = ttk.LabelFrame(self, text="  Open Ports  ")
        frm_results.pack(fill="both", expand=True, padx=16, pady=(0, 8))

        columns = ("port", "service", "banner")
        self.tree = ttk.Treeview(frm_results, columns=columns, show="headings",
                                  selectmode="extended")
        self.tree.heading("port", text="Port", command=lambda: self._sort_tree("port", False))
        self.tree.heading("service", text="Service", command=lambda: self._sort_tree("service", False))
        self.tree.heading("banner", text="Banner / Version", command=lambda: self._sort_tree("banner", False))
        self.tree.column("port", width=90, minwidth=70, anchor="center")
        self.tree.column("service", width=140, minwidth=100, anchor="center")
        self.tree.column("banner", width=500, minwidth=200, anchor="w")

        yscroll = ttk.Scrollbar(frm_results, orient="vertical",
                                 command=self.tree.yview)
        self.tree.configure(yscrollcommand=yscroll.set)

        self.tree.pack(side="left", fill="both", expand=True, padx=(8, 0), pady=8)
        yscroll.pack(side="right", fill="y", pady=8, padx=(0, 8))

        # Tag for alternating row colours
        self.tree.tag_configure("even", background=COLORS["bg_mid"])
        self.tree.tag_configure("odd", background=COLORS["bg_light"])

        # Context menu
        self.ctx_menu = tk.Menu(self, tearoff=0,
                                bg=COLORS["bg_light"], fg=COLORS["fg"],
                                activebackground=COLORS["selection"],
                                activeforeground=COLORS["fg_bright"],
                                font=("Segoe UI", 10))
        self.ctx_menu.add_command(label="📋  Copy Port", command=self._copy_port)
        self.ctx_menu.add_command(label="📋  Copy Row", command=self._copy_row)
        self.ctx_menu.add_separator()
        self.ctx_menu.add_command(label="🗑  Remove Selected", command=self._remove_selected)
        self.tree.bind("<Button-3>", self._show_context_menu)

        # ── Bottom Bar ──
        frm_bottom = ttk.Frame(self)
        frm_bottom.pack(fill="x", padx=16, pady=(0, 12))

        self.btn_clear = ttk.Button(frm_bottom, text="🗑  Clear",
                                     command=self.clear_results)
        self.btn_clear.pack(side="left", padx=(0, 8))

        self.btn_save = ttk.Button(frm_bottom, text="💾  Save Results",
                                    command=self._save_dialog, state="disabled")
        self.btn_save.pack(side="right")

        self.lbl_count = ttk.Label(frm_bottom, text="0 results",
                                    style="Stats.TLabel")
        self.lbl_count.pack(side="right", padx=16)

    # ───────────── Keyboard Shortcuts ─────────────
    def _bind_shortcuts(self):
        self.bind("<Control-Return>", lambda e: self.start_scan())
        self.bind("<Return>", lambda e: self.start_scan()
                  if self.focus_get() in (self.ent_target, self.ent_start,
                                           self.ent_end, self.ent_timeout,
                                           self.ent_threads) else None)
        self.bind("<Escape>", lambda e: self.stop_scan())
        self.bind("<Control-s>", lambda e: self._save_dialog())
        self.bind("<Control-S>", lambda e: self._save_dialog())

    # ───────────── Preset Handler ─────────────
    def _on_preset_change(self, _event=None):
        preset = self.cmb_preset.get()
        value = PORT_PRESETS.get(preset)

        if value is None:
            # Custom — let user edit freely
            self.ent_start.configure(state="normal")
            self.ent_end.configure(state="normal")
            return

        self.ent_start.configure(state="normal")
        self.ent_end.configure(state="normal")
        self.ent_start.delete(0, tk.END)
        self.ent_end.delete(0, tk.END)

        if isinstance(value, tuple):
            self.ent_start.insert(0, str(value[0]))
            self.ent_end.insert(0, str(value[1]))
        elif isinstance(value, list):
            # For discrete port lists, we scan the full range covering them
            self.ent_start.insert(0, str(min(value)))
            self.ent_end.insert(0, str(max(value)))

    # ───────────── Scan Control ─────────────
    def start_scan(self):
        if self.scanner_thread and self.scanner_thread.is_alive():
            messagebox.showinfo("Scanner", "A scan is already running.")
            return

        target = self.ent_target.get().strip()
        if not target:
            messagebox.showerror("Input Error", "Please enter a target IP or hostname.")
            return

        try:
            start_port = int(self.ent_start.get().strip())
            end_port = int(self.ent_end.get().strip())
        except ValueError:
            messagebox.showerror("Input Error", "Ports must be integers.")
            return

        if not (0 <= start_port <= 65535 and 0 <= end_port <= 65535 and start_port <= end_port):
            messagebox.showerror("Input Error",
                                 "Port range must be within 0–65535 and start ≤ end.")
            return

        try:
            timeout = float(self.ent_timeout.get().strip())
            if timeout <= 0:
                raise ValueError
        except ValueError:
            messagebox.showerror("Input Error", "Timeout must be a positive number.")
            return

        try:
            max_threads = int(self.ent_threads.get().strip())
            if max_threads <= 0:
                raise ValueError
        except ValueError:
            messagebox.showerror("Input Error", "Threads must be a positive integer.")
            return

        grab_banner = self.var_banner.get()

        self.scanner = PortScanner(target, start_port, end_port,
                                    timeout=timeout, max_workers=max_threads,
                                    grab_banner=grab_banner)

        # Pre-resolve target
        try:
            resolved_ip = self.scanner.resolve_target()
        except Exception as e:
            messagebox.showerror("Resolution Error",
                                 f"Failed to resolve target '{target}'.\n{e}")
            self.scanner = None
            return

        # Clear previous results
        self._clear_tree()
        self.btn_start.configure(state="disabled")
        self.btn_stop.configure(state="normal")
        self.btn_save.configure(state="disabled")
        self._reset_progress()

        self.start_time = time.time()
        total = self.scanner.total_ports
        self.var_status.set(f"🔍  Scanning {target} ({resolved_ip}) — "
                            f"ports {start_port}–{end_port}")
        self.var_stat_total.set(f"Total: {total:,}")
        self.var_stat_open.set("Open: 0")
        self.var_stat_closed.set("Closed: 0")
        self.var_stat_rate.set("Rate: — ports/s")
        self._update_elapsed()

        self.scanner_thread = threading.Thread(target=self.scanner.run, daemon=True)
        self.scanner_thread.start()
        self.after(self.poll_after_ms, self._poll_results)

    def stop_scan(self):
        if self.scanner:
            self.scanner.stop()
            self.var_status.set("⏹  Stopping…")

    # ───────────── Results Polling ─────────────
    def _poll_results(self):
        if not self.scanner:
            return

        open_count = len(self.scanner.open_ports)

        try:
            batch = 0
            while batch < 200:  # process up to 200 messages per tick
                msg_type, a, b, c = self.scanner.result_queue.get_nowait()
                batch += 1

                if msg_type == "open":
                    port, service, banner = a, b, c
                    row_count = len(self.tree.get_children())
                    tag = "even" if row_count % 2 == 0 else "odd"
                    self.tree.insert("", "end", values=(port, service, banner),
                                     tags=(tag,))
                    self.lbl_count.configure(
                        text=f"{row_count + 1} result{'s' if row_count else ''}")
                    open_count = row_count + 1

                elif msg_type == "progress":
                    scanned, total = a, b
                    self.progress.configure(maximum=max(total, 1), value=scanned)
                    pct = int(scanned / max(total, 1) * 100)
                    self.var_status.set(
                        f"🔍  Scanning… {scanned:,}/{total:,}  ({pct}%)")
                    self.var_stat_open.set(f"Open: {open_count}")
                    self.var_stat_closed.set(f"Closed: {scanned - open_count:,}")

                    if self.start_time:
                        elapsed = time.time() - self.start_time
                        rate = scanned / elapsed if elapsed > 0 else 0
                        self.var_stat_rate.set(f"Rate: {rate:,.0f} ports/s")

                elif msg_type == "done":
                    total_open = len(self.scanner.open_ports)
                    elapsed = time.time() - self.start_time if self.start_time else 0
                    self.var_status.set(
                        f"✅  Complete — {total_open} open port{'s' if total_open != 1 else ''} "
                        f"found in {elapsed:.2f}s")
                    self.btn_start.configure(state="normal")
                    self.btn_stop.configure(state="disabled")
                    self.btn_save.configure(
                        state="normal" if total_open else "disabled")
                    self.start_time = None

                    # Save to history
                    self.scan_history.append({
                        "target": self.scanner.target,
                        "range": f"{self.scanner.start_port}-{self.scanner.end_port}",
                        "open_ports": total_open,
                        "elapsed": f"{elapsed:.2f}s",
                        "timestamp": datetime.now().isoformat(),
                    })
                    return  # stop polling
        except queue.Empty:
            pass

        if self.scanner_thread and self.scanner_thread.is_alive():
            self.after(self.poll_after_ms, self._poll_results)
        else:
            # Thread ended without 'done' message (e.g. stopped early)
            if self.var_status.get().startswith(("🔍", "⏹")):
                total_open = len(self.scanner.open_ports) if self.scanner else 0
                self.var_status.set(
                    f"⏹  Stopped — {total_open} open port{'s' if total_open != 1 else ''} found")
            self.btn_start.configure(state="normal")
            self.btn_stop.configure(state="disabled")
            if self.scanner and self.scanner.open_ports:
                self.btn_save.configure(state="normal")

    # ───────────── UI Helpers ─────────────
    def _update_elapsed(self):
        if self.start_time and self.var_status.get().startswith(("🔍", "⏹")):
            elapsed = time.time() - self.start_time
            self.var_elapsed.set(f"⏱ {elapsed:.1f}s")
            self.after(200, self._update_elapsed)
        elif not self.start_time:
            pass  # keep last value

    def _reset_progress(self):
        self.progress.configure(value=0, maximum=1)

    def _clear_tree(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.lbl_count.configure(text="0 results")

    def clear_results(self):
        self._clear_tree()
        self._reset_progress()
        self.var_status.set("⏸  Idle — enter a target and press Start")
        self.var_elapsed.set("")
        self.var_stat_total.set("Total: —")
        self.var_stat_open.set("Open: —")
        self.var_stat_closed.set("Closed: —")
        self.var_stat_rate.set("Rate: —")
        self.btn_save.configure(state="disabled")

    # ───────────── Treeview Sorting ─────────────
    def _sort_tree(self, col: str, reverse: bool):
        data = [(self.tree.set(child, col), child)
                for child in self.tree.get_children("")]
        if col == "port":
            data.sort(key=lambda t: int(t[0]) if t[0].isdigit() else 0,
                      reverse=reverse)
        else:
            data.sort(key=lambda t: t[0].lower(), reverse=reverse)

        for idx, (_, child) in enumerate(data):
            self.tree.move(child, "", idx)
            tag = "even" if idx % 2 == 0 else "odd"
            self.tree.item(child, tags=(tag,))

        self.tree.heading(col, command=lambda: self._sort_tree(col, not reverse))

    # ───────────── Context Menu ─────────────
    def _show_context_menu(self, event):
        item = self.tree.identify_row(event.y)
        if item:
            self.tree.selection_set(item)
            self.ctx_menu.tk_popup(event.x_root, event.y_root)

    def _copy_port(self):
        selected = self.tree.selection()
        if selected:
            port = self.tree.set(selected[0], "port")
            self.clipboard_clear()
            self.clipboard_append(port)

    def _copy_row(self):
        selected = self.tree.selection()
        if selected:
            vals = self.tree.item(selected[0], "values")
            text = f"Port {vals[0]} ({vals[1]})"
            if vals[2]:
                text += f" — {vals[2]}"
            self.clipboard_clear()
            self.clipboard_append(text)

    def _remove_selected(self):
        for item in self.tree.selection():
            self.tree.delete(item)
        count = len(self.tree.get_children())
        self.lbl_count.configure(text=f"{count} result{'s' if count != 1 else ''}")

    # ───────────── Save / Export ─────────────
    def _save_dialog(self):
        if not self.scanner or not self.scanner.open_ports:
            messagebox.showinfo("Save", "No open ports to save.")
            return

        file_path = filedialog.asksaveasfilename(
            title="Save scan results",
            defaultextension=".txt",
            initialfile=f"scan_{self.scanner.target}_{int(time.time())}",
            filetypes=[
                ("Text File", "*.txt"),
                ("CSV File", "*.csv"),
                ("JSON File", "*.json"),
                ("All Files", "*.*"),
            ],
        )
        if not file_path:
            return

        try:
            sorted_ports = sorted(self.scanner.open_ports, key=lambda x: x[0])

            if file_path.endswith(".json"):
                self._save_json(file_path, sorted_ports)
            elif file_path.endswith(".csv"):
                self._save_csv(file_path, sorted_ports)
            else:
                self._save_txt(file_path, sorted_ports)

            messagebox.showinfo("Saved", f"Results saved to:\n{file_path}")
        except Exception as e:
            messagebox.showerror("Save Error", f"Failed to save file.\n{e}")

    def _save_txt(self, path: str, ports: list):
        with open(path, "w", encoding="utf-8") as f:
            f.write(f"NetProbe Scan Results\n")
            f.write(f"{'=' * 60}\n")
            f.write(f"Target:    {self.scanner.target}\n")
            f.write(f"Range:     {self.scanner.start_port}–{self.scanner.end_port}\n")
            f.write(f"Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"{'=' * 60}\n\n")
            f.write(f"{'Port':<10} {'Service':<18} {'Banner'}\n")
            f.write(f"{'-'*10} {'-'*18} {'-'*30}\n")
            for port, service, banner in ports:
                f.write(f"{port:<10} {service:<18} {banner}\n")
            f.write(f"\nTotal open ports: {len(ports)}\n")

    def _save_csv(self, path: str, ports: list):
        with open(path, "w", encoding="utf-8", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["Port", "Service", "Banner"])
            for port, service, banner in ports:
                writer.writerow([port, service, banner])

    def _save_json(self, path: str, ports: list):
        data = {
            "target": self.scanner.target,
            "range": f"{self.scanner.start_port}-{self.scanner.end_port}",
            "timestamp": datetime.now().isoformat(),
            "total_open": len(ports),
            "ports": [
                {"port": p, "service": s, "banner": b}
                for p, s, b in ports
            ],
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)

    # ───────────── Graceful Shutdown ─────────────
    def _on_close(self):
        if self.scanner:
            self.scanner.stop()
        # Wait briefly for threads to wind down
        if self.scanner_thread and self.scanner_thread.is_alive():
            self.scanner_thread.join(timeout=1.0)
        self.destroy()


# ──────────────────────────────────
# Entry Point
# ──────────────────────────────────
def main():
    if sys.platform.startswith("win"):
        try:
            import ctypes
            # Enable ANSI / VT100 sequences in Windows console
            kernel32 = ctypes.windll.kernel32
            kernel32.SetConsoleMode(kernel32.GetStdHandle(-10), 7)
            # DPI awareness for crisp rendering
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass

    app = ScannerGUI()
    app.mainloop()


if __name__ == "__main__":
    main()
