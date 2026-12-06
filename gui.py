import tkinter as tk
from tkinter import ttk, messagebox
from threading import Thread, Event
from queue import Queue, Empty
from contextlib import redirect_stdout
from io import StringIO
from ipaddress import IPv4Address
import socket
import struct
import time

from capture import PacketCapture
from parser import parse_packet
from filters import filter_packets
from display import format_time, show_detail


def demo_packets():
    samples = []
    for i in range(12):
        payload = b"Demo packet" if i % 3 else b""
        if i % 3 == 0:
            protocol = 6
            transport = struct.pack("!HHIIHHHH", 51000 + i, 443, 100, 200, 0x5010, 4096, 0, 0)
        elif i % 3 == 1:
            protocol = 17
            transport = struct.pack("!HHHH", 53000 + i, 53, 8 + len(payload), 0)
        else:
            protocol = 1
            transport = b"\x08\x00\x00\x00\x00\x01\x00\x01"
        header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(transport) + len(payload),
                             i, 0, 64, protocol, 0, socket.inet_aton("192.0.2.10"),
                             socket.inet_aton("198.51.100.20"))
        samples.append(parse_packet(header + transport + payload, i + 1, time.time()))
    return samples


def capture_worker(ip, count, stop, events):
    capture = PacketCapture(ip)
    number = 0
    try:
        capture.start()
        events.put(("interface", capture.interface_ip))
        while number < count and not stop.is_set():
            received = capture.receive()
            if received is None or stop.is_set():
                continue
            raw, timestamp = received
            packet = parse_packet(raw, number + 1, timestamp)
            if packet is not None:
                number += 1
                events.put(("packet", packet))
    except Exception as exc:
        events.put(("error", str(exc)))
    finally:
        try:
            capture.stop()
        except Exception as exc:
            events.put(("error", str(exc)))
        events.put(("done", stop.is_set()))


class Analyzer(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Mini Packet Analyzer")
        self.geometry("1220x820")
        self.minsize(920, 660)
        self.configure(bg="#101827")
        self.packets = []
        self.events = Queue()
        self.stop_event = Event()
        self.active = False
        self.closing = False
        self.mode = "Idle"
        self.criteria = (None,) * 5
        self.count = tk.StringVar(value="50")
        self.ip = tk.StringVar()
        self.protocol_filter = tk.StringVar(value="All")
        self.fields = [tk.StringVar() for _ in range(4)]
        self.status = tk.StringVar(value="Ready. Start a capture or load the demo.")
        self.metrics = [tk.StringVar(value="0") for _ in range(4)]
        self.visible = tk.StringVar(value="0 of 0 packets")
        self.style_ui()
        self.build()
        self.wm_protocol("WM_DELETE_WINDOW", self.close)
        self.after(80, self.poll)

    def style_ui(self):
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure(".", background="#182438", foreground="#e2e8f0", font=("Segoe UI", 10))
        style.configure("TFrame", background="#101827")
        style.configure("TLabel", background="#101827")
        style.configure("Title.TLabel", font=("Segoe UI", 19, "bold"))
        style.configure("Muted.TLabel", foreground="#9fb0c7")
        style.configure("Metric.TLabel", font=("Segoe UI", 16, "bold"), foreground="#7dd3fc")
        style.configure("TButton", padding=(10, 5))
        style.configure("Accent.TButton", background="#0369a1", foreground="white")
        style.map("TButton", background=[("active", "#334763")])
        style.configure("TEntry", fieldbackground="#23334b", insertcolor="white")
        style.configure("TCombobox", fieldbackground="#23334b", selectbackground="#23334b", selectforeground="white")
        style.map("TCombobox", fieldbackground=[("readonly", "#23334b")])
        style.configure("Treeview", background="#182438", fieldbackground="#182438", rowheight=26, borderwidth=0)
        style.configure("Treeview.Heading", background="#273951", foreground="#e2e8f0", font=("Segoe UI", 9, "bold"))
        style.map("Treeview", background=[("selected", "#075985")], foreground=[("selected", "white")])

    def build(self):
        body = ttk.Frame(self, padding=16)
        body.pack(fill="both", expand=True)
        ttk.Label(body, text="Mini Packet Analyzer", style="Title.TLabel").pack(anchor="w")
        ttk.Label(body, text="NETWORK INSPECTION  /  IPv4 · TCP · UDP", style="Muted.TLabel").pack(anchor="w", pady=(2, 10))
        controls = ttk.Frame(body)
        controls.pack(fill="x", pady=(0, 10))
        ttk.Label(controls, text="Packet count").pack(side="left")
        self.count_entry = ttk.Entry(controls, textvariable=self.count, width=8)
        self.count_entry.pack(side="left", padx=(8, 18))
        ttk.Label(controls, text="Local IPv4 (optional)").pack(side="left")
        self.ip_entry = ttk.Entry(controls, textvariable=self.ip, width=20)
        self.ip_entry.pack(side="left", padx=(8, 12))
        self.start_button = ttk.Button(controls, text="Start capture", style="Accent.TButton", command=self.start)
        self.start_button.pack(side="left", padx=5)
        self.stop_button = ttk.Button(controls, text="Stop", command=self.stop, state="disabled")
        self.stop_button.pack(side="left", padx=5)
        self.demo_button = ttk.Button(controls, text="Load demo", command=self.demo)
        self.demo_button.pack(side="right")
        stats = ttk.Frame(body)
        stats.pack(fill="x", pady=(0, 10))
        for i, label in enumerate(("TOTAL PACKETS", "TCP", "UDP", "OTHER")):
            stats.columnconfigure(i, weight=1)
            cell = ttk.Frame(stats, padding=(8, 6))
            cell.grid(row=0, column=i, sticky="ew")
            ttk.Label(cell, text=label, style="Muted.TLabel").pack(side="left", padx=(0, 10))
            ttk.Label(cell, textvariable=self.metrics[i], style="Metric.TLabel").pack(side="left")
        filters = ttk.Frame(body)
        filters.pack(fill="x", pady=(0, 10))
        for i, label in enumerate(("Protocol", "Source IP", "Destination IP", "Source port", "Destination port")):
            ttk.Label(filters, text=label).grid(row=0, column=i, sticky="w", padx=5, pady=(0, 2))
            filters.columnconfigure(i, weight=1)
            if i == 0:
                widget = ttk.Combobox(filters, textvariable=self.protocol_filter, values=("All", "TCP", "UDP"), state="readonly", width=10)
            else:
                widget = ttk.Entry(filters, textvariable=self.fields[i - 1], width=14)
            widget.grid(row=1, column=i, sticky="ew", padx=5, pady=2)
        ttk.Button(filters, text="Apply", command=self.apply).grid(row=1, column=5, padx=5)
        ttk.Button(filters, text="Reset", command=self.reset).grid(row=1, column=6, padx=5)
        ttk.Label(body, text="Capture only on systems and networks you are authorized to analyze.", style="Muted.TLabel").pack(side="bottom", anchor="w", pady=(2, 0))
        ttk.Label(body, textvariable=self.status, style="Muted.TLabel", wraplength=950).pack(side="bottom", anchor="w", pady=(8, 2))
        panes = ttk.Panedwindow(body, orient="vertical")
        panes.pack(fill="both", expand=True)
        self.after_idle(lambda: panes.sashpos(0, int(panes.winfo_height() * 0.42)))
        upper = ttk.Frame(panes)
        lower = ttk.Frame(panes)
        panes.add(upper, weight=2)
        panes.add(lower, weight=3)
        bar = ttk.Frame(upper)
        bar.pack(fill="x", pady=(0, 6))
        ttk.Label(bar, text="PACKET STREAM").pack(side="left")
        ttk.Label(bar, textvariable=self.visible, style="Muted.TLabel").pack(side="right")
        columns = ("No.", "Time", "Source", "Destination", "Protocol", "Src port", "Dst port", "Bytes")
        self.table = ttk.Treeview(upper, columns=columns, show="headings", selectmode="browse", height=8)
        for col, width in zip(columns, (55, 125, 165, 165, 105, 85, 85, 80)):
            self.table.heading(col, text=col, anchor="center")
            self.table.column(col, width=width, minwidth=50, anchor="center")
        self.table.tag_configure("TCP", foreground="#7dd3fc")
        self.table.tag_configure("UDP", foreground="#86efac")
        self.table.tag_configure("other", foreground="#c4b5fd")
        scroll = ttk.Scrollbar(upper, orient="vertical", command=self.table.yview)
        self.table.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.table.pack(fill="both", expand=True)
        self.table.bind("<<TreeviewSelect>>", self.inspect)
        ttk.Label(lower, text="PACKET INSPECTOR  /  Select a row to view headers and payload").pack(anchor="w", pady=(8, 4))
        self.detail = tk.Text(lower, bg="#182438", fg="#e2e8f0", font=("Consolas", 10), relief="flat", wrap="word", padx=12, pady=8, height=16)
        ds = ttk.Scrollbar(lower, orient="vertical", command=self.detail.yview)
        self.detail.configure(yscrollcommand=ds.set, state="disabled")
        ds.pack(side="right", fill="y")
        self.detail.pack(fill="both", expand=True)

    def set_detail(self, text):
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", text)
        self.detail.configure(state="disabled")

    def inspect(self, event=None):
        selected = self.table.selection()
        if selected:
            packet = self.packets[int(selected[0]) - 1]
            output = StringIO()
            with redirect_stdout(output):
                show_detail(packet)
            self.set_detail(output.getvalue().lstrip("\n"))

    def update_metrics(self):
        tcp = sum(p["protocol"] == "TCP" for p in self.packets)
        udp = sum(p["protocol"] == "UDP" for p in self.packets)
        for variable, value in zip(self.metrics, (len(self.packets), tcp, udp, len(self.packets) - tcp - udp)):
            variable.set(str(value))
        self.visible.set(f"{len(self.table.get_children())} of {len(self.packets)} packets · {self.mode}")

    def insert(self, p):
        values = (p["number"], format_time(p["timestamp"]), p["source_ip"], p["destination_ip"], p["protocol"],
                  p["source_port"] if p["source_port"] is not None else "—", p["destination_port"] if p["destination_port"] is not None else "—", p["captured_length"])
        self.table.insert("", "end", iid=str(p["number"]), values=values, tags=(p["protocol"] if p["protocol"] in ("TCP", "UDP") else "other",))

    def refresh(self):
        self.table.delete(*self.table.get_children())
        self.set_detail("")
        for packet in filter_packets(self.packets, *self.criteria):
            self.insert(packet)
        self.update_metrics()

    def apply(self):
        try:
            src, dst, sp, dp = [v.get().strip() for v in self.fields]
            ports = [int(p) if p else None for p in (sp, dp)]
            if any(p is not None and not 0 <= p <= 65535 for p in ports):
                raise ValueError("Ports must be between 0 and 65535.")
            self.criteria = (None if self.protocol_filter.get() == "All" else self.protocol_filter.get(),
                             str(IPv4Address(src)) if src else None, str(IPv4Address(dst)) if dst else None, *ports)
        except ValueError as exc:
            messagebox.showerror("Invalid filter", str(exc), parent=self)
            return
        self.refresh()

    def reset(self):
        self.protocol_filter.set("All")
        for field in self.fields:
            field.set("")
        self.criteria = (None,) * 5
        self.refresh()

    def demo(self):
        self.mode = "Demo"
        self.packets = demo_packets()
        self.reset()
        self.status.set("Demo loaded: synthetic packets only. No network capture performed.")

    def set_active(self, active):
        self.active = active
        for widget in (self.start_button, self.demo_button, self.count_entry, self.ip_entry):
            widget.configure(state="disabled" if active else "normal")
        self.stop_button.configure(state="normal" if active else "disabled")

    def start(self):
        try:
            count = int(self.count.get())
            if not 1 <= count <= 10000:
                raise ValueError("Packet count must be between 1 and 10000.")
            ip = str(IPv4Address(self.ip.get().strip())) if self.ip.get().strip() else None
        except ValueError as exc:
            messagebox.showerror("Invalid capture settings", str(exc), parent=self)
            return
        if not hasattr(socket, "SIO_RCVALL"):
            messagebox.showerror("Windows required", "Live capture requires Windows. Use Load demo on this platform.", parent=self)
            return
        if not messagebox.askyesno("Authorized capture", "Capture packets on a network you own or are authorized to analyze? This replaces the current session.", parent=self):
            return
        self.packets = []
        self.mode = "Live"
        self.reset()
        self.stop_event.clear()
        self.error = None
        self.set_active(True)
        self.status.set("Opening capture socket…")
        Thread(target=capture_worker, args=(ip, count, self.stop_event, self.events), daemon=True).start()

    def stop(self):
        self.stop_event.set()
        self.stop_button.configure(state="disabled")
        self.status.set("Stopping capture…")

    def poll(self):
        changed = False
        for _ in range(300):
            try:
                kind, value = self.events.get_nowait()
            except Empty:
                break
            if kind == "packet":
                self.packets.append(value)
                if filter_packets([value], *self.criteria):
                    self.insert(value)
                changed = True
            elif kind == "interface":
                self.status.set(f"Capturing on {value}…")
            elif kind == "error":
                self.error = value
            elif kind == "done":
                self.set_active(False)
                if self.error:
                    self.status.set(f"Capture error: {self.error}. Run as Administrator and check local IPv4.")
                else:
                    self.status.set(f"Capture {'stopped' if value else 'complete'} · {len(self.packets)} packets.")
        if changed:
            self.update_metrics()
        if self.closing and not self.active:
            self.destroy()
        else:
            self.after(80, self.poll)

    def close(self):
        if self.active:
            self.closing = True
            self.stop()
        else:
            self.destroy()


if __name__ == "__main__":
    Analyzer().mainloop()