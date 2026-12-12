#!/usr/bin/env python3
import json
import os
import queue
import shlex
import subprocess
import sys
import threading
import webbrowser
from pathlib import Path

import tkinter as tk
from tkinter import messagebox, ttk

from matplotlib import rcParams
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"
PLOTS = ROOT / "plots"
WORKLOADS = ("market-data", "cpu-intensive", "io-intensive")
IPCS = ("shm", "unix", "net")
ROLES = ("consumer", "producer")
IPC_ROLES = tuple((ipc, role) for ipc in IPCS for role in ROLES)
SCENARIOS = tuple((w, i, r) for w in WORKLOADS for i in IPCS for r in ROLES)
BUCKETS = ("<10us", "<100us", "<1ms", "<10ms", ">=10ms")
COLORS = ("#60a5fa", "#4ade80", "#fbbf24", "#f87171", "#c084fc",
          "#22d3ee", "#fb7185", "#a3e635")
BG = "#0b1120"
CARD = "#111827"
TEXT = "#e5e7eb"
MUTED = "#94a3b8"
GRID = "#334155"
BORDER = "#475569"
FIELD = "#1e293b"
ACCENT = "#2563eb"
ACCENT_ACTIVE = "#1d4ed8"
LOG_BG = "#020617"
LOG_FG = "#a7f3d0"
EXISTS_BG = "#14532d"
EXISTS_ACTIVE = "#166534"
MISSING_BG = "#1e293b"
MISSING_ACTIVE = "#334155"

rcParams.update({
    "figure.facecolor": CARD,
    "savefig.facecolor": CARD,
    "axes.facecolor": CARD,
    "axes.edgecolor": BORDER,
    "axes.labelcolor": MUTED,
    "axes.titlecolor": TEXT,
    "text.color": TEXT,
    "xtick.color": MUTED,
    "ytick.color": MUTED,
    "grid.color": GRID,
    "legend.facecolor": CARD,
    "legend.edgecolor": BORDER,
    "legend.labelcolor": TEXT,
})


def as_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def as_number(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def result_path(workload, ipc, role):
    return RESULTS / f"{workload}-{ipc}-{role}.json"


class Result:
    def __init__(self, path):
        self.path = Path(path)
        self.rows = []
        self.parse_errors = []
        self._load()

    def _load(self):
        try:
            with self.path.open("r", encoding="utf-8") as handle:
                for line_no, line in enumerate(handle, 1):
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        row = json.loads(line)
                    except json.JSONDecodeError as exc:
                        self.parse_errors.append(f"linia {line_no}: {exc}")
                        continue
                    if isinstance(row, dict):
                        self.rows.append(row)
                    else:
                        self.parse_errors.append(f"linia {line_no}: nu este obiect")
        except OSError as exc:
            self.parse_errors.append(str(exc))

    def has(self, key):
        return any(key in row for row in self.rows)

    def numeric(self, key):
        return [as_number(row.get(key)) for row in self.rows]

    def rates(self):
        return [as_int(row.get("syscall_count")) for row in self.rows]

    def histogram(self):
        values = [0] * len(BUCKETS)
        for row in self.rows:
            hist = row.get("syscall_duration_histogram")
            if not isinstance(hist, list):
                continue
            for index, value in enumerate(hist[:len(values)]):
                values[index] += as_int(value)
        return values

    def per_syscall(self):
        counts = {}
        for row in self.rows:
            breakdown = row.get("syscalls_by_name")
            if not isinstance(breakdown, dict):
                continue
            for name, value in breakdown.items():
                counts[name] = counts.get(name, 0) + as_int(value)
        return counts

    def slow_events(self):
        events = []
        for row in self.rows:
            items = row.get("slow_events")
            if not isinstance(items, list):
                continue
            for item in items:
                if isinstance(item, dict):
                    events.append(item)
        return events

    def active(self):
        return sum(1 for rate in self.rates() if rate > 0)

    def total(self):
        return sum(self.rates())

    def field_presence(self):
        groups = (
            ("Per-syscall", ("syscalls_by_name", "top_syscalls")),
            ("CPU", ("cpu_percent", "cpu_time_ms")),
            ("Scheduler", ("context_switches", "cpu_migrations")),
            ("Așteptare", ("runnable_delay_ms", "off_cpu_ms")),
            ("Threads", ("thread_starts", "thread_exits")),
            ("Page faults", ("page_faults",)),
            ("I/O", ("read_bytes", "write_bytes", "io_operations", "io_errors")),
            ("Slow events", ("slow_events",)),
        )
        present = []
        missing = []
        for label, keys in groups:
            target = present if any(self.has(key) for key in keys) else missing
            target.append(label)
        return present, missing


def style_axis(axis, title):
    axis.clear()
    axis.set_facecolor(CARD)
    axis.set_title(title, loc="left", fontsize=10, fontweight="bold", color=TEXT)
    axis.grid(True, color=GRID, linewidth=0.8)
    axis.tick_params(labelsize=8, colors=MUTED)
    axis.xaxis.label.set_color(MUTED)
    axis.yaxis.label.set_color(MUTED)
    for spine in ("top", "right"):
        axis.spines[spine].set_visible(False)
    for spine in ("left", "bottom"):
        axis.spines[spine].set_color(BORDER)


def no_data(axis, message):
    style_axis(axis, axis.get_title(loc="left") or "")
    axis.set_xticks([])
    axis.set_yticks([])
    axis.text(0.5, 0.5, message, transform=axis.transAxes, ha="center",
              va="center", fontsize=9, color=MUTED, wrap=True)


def plot_rate(axis, result):
    style_axis(axis, "Syscalls / eșantion")
    rates = result.rates()
    if not rates:
        no_data(axis, "Nu există eșantioane.")
        return
    x = list(range(1, len(rates) + 1))
    axis.plot(x, rates, color=COLORS[0], linewidth=1.6, marker="o",
              markersize=2.5)
    axis.fill_between(x, rates, color=COLORS[0], alpha=0.10)
    axis.set_xlabel("eșantion", fontsize=8)
    axis.set_ylabel("syscalls", fontsize=8)


def plot_histogram(axis, result):
    style_axis(axis, "Histogramă durată syscall")
    histogram = result.histogram()
    total = sum(histogram)
    if total <= 0:
        no_data(axis, "Histograma este goală.")
        return
    percentages = [100.0 * value / total for value in histogram]
    bars = axis.bar(BUCKETS, percentages, color=COLORS[:len(BUCKETS)])
    axis.set_ylabel("% din syscall-uri", fontsize=8)
    axis.set_ylim(0, max(5.0, max(percentages) * 1.18))
    for bar, value in zip(bars, percentages):
        axis.text(bar.get_x() + bar.get_width() / 2, value,
                  f"{value:.1f}%", ha="center", va="bottom", fontsize=8,
                  color=TEXT)


def plot_syscalls(axis, result):
    style_axis(axis, "Top syscalls")
    counts = result.per_syscall()
    if not result.has("syscalls_by_name"):
        no_data(axis, "Câmpul syscalls_by_name nu există.\n"
                      "Rulează observer-ul actualizat cu sudo.")
        return
    if not counts:
        no_data(axis, "Nu există activitate per syscall.")
        return
    ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:10]
    names = [name for name, _ in ordered][::-1]
    values = [value for _, value in ordered][::-1]
    axis.barh(names, values, color=COLORS[4])
    axis.set_xlabel("apeluri", fontsize=8)
    axis.tick_params(axis="y", labelsize=7)


def draw_series(axis, result, keys, labels, title, ylabel):
    style_axis(axis, title)
    x = list(range(1, len(result.rows) + 1))
    plotted = False
    for index, (key, label) in enumerate(zip(keys, labels)):
        if not result.has(key):
            continue
        values = result.numeric(key)
        if all(value is None for value in values):
            continue
        axis.plot(x, values, label=label, color=COLORS[index % len(COLORS)],
                  linewidth=1.5, marker="o", markersize=2.2)
        plotted = True
    if not plotted:
        expected = " / ".join(keys)
        no_data(axis, f"Câmpul {expected} nu există.\n"
                      "Rulează observer-ul actualizat cu sudo.")
        return
    axis.set_ylabel(ylabel, fontsize=8)
    legend = axis.legend(fontsize=7, frameon=False, loc="upper right")
    for text in legend.get_texts():
        text.set_color(TEXT)


def plot_slow_events(axis, result):
    style_axis(axis, "Slow events")
    if not result.has("slow_events"):
        no_data(axis, "Câmpul slow_events nu există.\n"
                      "Rulează observer-ul actualizat cu sudo.")
        return
    events = result.slow_events()
    if not events:
        no_data(axis, "Niciun eveniment peste prag.")
        return
    x = []
    y = []
    for event in events:
        timestamp = as_number(event.get("timestamp_ms"))
        duration = as_number(event.get("duration_us"))
        if timestamp is not None and duration is not None:
            x.append(timestamp)
            y.append(duration)
    if not x:
        no_data(axis, "Evenimentele nu conțin timestamp/durată.")
        return
    axis.scatter(x, y, s=16, color=COLORS[3], alpha=0.8)
    axis.set_xlabel("timestamp (ms)", fontsize=8)
    axis.set_ylabel("durată (us)", fontsize=8)
    axis.ticklabel_format(style="plain", axis="x")


class PlotTab(ttk.Frame):
    def __init__(self, master, rows, cols, figsize=(9.2, 6.2)):
        super().__init__(master, style="Card.TFrame")
        self.figure = Figure(figsize=figsize, dpi=100, constrained_layout=True,
                             facecolor=CARD)
        self.canvas = FigureCanvasTkAgg(self.figure, master=self)
        widget = self.canvas.get_tk_widget()
        widget.configure(bg=CARD, highlightthickness=0)
        widget.pack(fill=tk.BOTH, expand=True)
        grid = self.figure.subplots(rows, cols, squeeze=False)
        self.axes = [axis for row in grid for axis in row]

    def done(self):
        self.canvas.draw_idle()


class ObserverGui:
    def __init__(self, root):
        self.root = root
        self.root.title("eBPF Observer Dashboard")
        self.root.geometry("1440x920")
        self.root.minsize(1120, 720)
        self.root.configure(bg=BG)
        self.events = queue.Queue()
        self.current_result = None
        self.selected = None
        self.running = False
        self.proc = None
        self.buttons = {}
        self._build_style()
        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(100, self._poll_queue)
        default = self._default_scenario()
        self._select_scenario(*default)

    def _build_style(self):
        style = ttk.Style()
        if "clam" in style.theme_names():
            style.theme_use("clam")
        self.root.option_add("*TCombobox*Listbox.background", FIELD)
        self.root.option_add("*TCombobox*Listbox.foreground", TEXT)
        self.root.option_add("*TCombobox*Listbox.selectBackground", ACCENT)
        self.root.option_add("*TCombobox*Listbox.selectForeground", "#ffffff")
        style.configure(".", background=BG, foreground=TEXT,
                        fieldbackground=FIELD, selectbackground=ACCENT,
                        selectforeground="#ffffff", font=("TkDefaultFont", 9))
        style.configure("TFrame", background=BG)
        style.configure("Card.TFrame", background=CARD)
        style.configure("TPanedwindow", background=BG)
        style.configure("TLabel", background=BG, foreground=TEXT)
        style.configure("Title.TLabel", background=BG, foreground=TEXT,
                        font=("TkDefaultFont", 18, "bold"))
        style.configure("Sub.TLabel", background=BG, foreground=MUTED)
        style.configure("TLabelframe", background=BG, bordercolor=BORDER,
                        lightcolor=BG, darkcolor=BG)
        style.configure("TLabelframe.Label", background=BG, foreground=TEXT,
                        font=("TkDefaultFont", 10, "bold"))
        style.configure("TButton", padding=(8, 5), background=FIELD,
                        foreground=TEXT, bordercolor=BORDER,
                        lightcolor=FIELD, darkcolor=FIELD, focuscolor=BG)
        style.map("TButton",
                  background=[("active", "#334155"), ("pressed", "#0f172a"),
                              ("disabled", "#172033")],
                  foreground=[("disabled", MUTED)])
        style.configure("Accent.TButton", foreground="#ffffff",
                        background=ACCENT, bordercolor=ACCENT_ACTIVE,
                        lightcolor=ACCENT, darkcolor=ACCENT_ACTIVE)
        style.map("Accent.TButton",
                  background=[("active", ACCENT_ACTIVE),
                              ("pressed", "#1e40af"),
                              ("disabled", "#1e293b")],
                  foreground=[("disabled", MUTED)])
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure("TNotebook.Tab", padding=(12, 6), background="#0f172a",
                        foreground=MUTED, bordercolor=BORDER,
                        lightcolor=BG, darkcolor=BG)
        style.map("TNotebook.Tab",
                  background=[("selected", CARD), ("active", "#1e293b")],
                  foreground=[("selected", TEXT), ("active", TEXT)])
        style.configure("TCombobox", fieldbackground=FIELD, background=FIELD,
                        foreground=TEXT, arrowcolor=TEXT, bordercolor=BORDER,
                        lightcolor=FIELD, darkcolor=FIELD)
        style.map("TCombobox",
                  fieldbackground=[("readonly", FIELD),
                                   ("disabled", "#172033")],
                  foreground=[("readonly", TEXT), ("disabled", MUTED)],
                  background=[("active", "#334155")],
                  selectbackground=[("readonly", ACCENT)],
                  selectforeground=[("readonly", "#ffffff")])
        style.configure("TScrollbar", background=FIELD, troughcolor=BG,
                        bordercolor=BG, arrowcolor=TEXT,
                        lightcolor=FIELD, darkcolor=FIELD)
        style.map("TScrollbar", background=[("active", "#334155")])

    def _build_ui(self):
        header = ttk.Frame(self.root, padding=(18, 14, 18, 8))
        header.pack(fill=tk.X)
        ttk.Label(header, text="eBPF Observer Dashboard",
                  style="Title.TLabel").pack(side=tk.LEFT)
        ttk.Label(header,
                  text="Syscall-uri, scheduler, așteptări, I/O și slow events",
                  style="Sub.TLabel").pack(side=tk.LEFT, padx=(16, 0), pady=(5, 0))
        self.header_status = ttk.Label(header, text="", style="Sub.TLabel")
        self.header_status.pack(side=tk.RIGHT, pady=(5, 0))

        main = ttk.Panedwindow(self.root, orient=tk.HORIZONTAL)
        main.pack(fill=tk.BOTH, expand=True, padx=14, pady=(0, 14))

        sidebar = ttk.Frame(main, width=355)
        sidebar.pack_propagate(False)
        main.add(sidebar, weight=0)
        content = ttk.Frame(main)
        main.add(content, weight=1)

        self._build_sidebar(sidebar)
        self._build_content(content)

    def _build_sidebar(self, parent):
        box = ttk.LabelFrame(parent, text="Scenariu selectat", padding=10)
        box.pack(fill=tk.X, pady=(0, 10))

        self.workload_var = tk.StringVar(value=WORKLOADS[0])
        self.ipc_var = tk.StringVar(value=IPCS[0])
        self.role_var = tk.StringVar(value=ROLES[0])

        for row, (label, var, values) in enumerate((
                ("Workload", self.workload_var, WORKLOADS),
                ("IPC", self.ipc_var, IPCS),
                ("Rol", self.role_var, ROLES))):
            ttk.Label(box, text=label).grid(row=row, column=0, sticky="w",
                                            pady=2)
            combo = ttk.Combobox(box, textvariable=var, values=values,
                                 state="readonly", width=20)
            combo.grid(row=row, column=1, sticky="ew", pady=2)
            combo.bind("<<ComboboxSelected>>", self._on_combo)
        box.columnconfigure(1, weight=1)

        button_row = ttk.Frame(box)
        button_row.grid(row=3, column=0, columnspan=2, sticky="ew", pady=(8, 0))
        self.run_button = ttk.Button(button_row, text="Rulează selecția",
                                     style="Accent.TButton",
                                     command=self._run_selected)
        self.run_button.pack(side=tk.LEFT, fill=tk.X, expand=True)
        ttk.Button(button_row, text="Copiază comanda",
                   command=self._copy_command).pack(side=tk.LEFT, padx=(6, 0))

        tools = ttk.LabelFrame(parent, text="Instrumente", padding=10)
        tools.pack(fill=tk.X, pady=(0, 10))
        self.verify_button = ttk.Button(tools, text="Verifică proiectul",
                                        command=self._run_verify)
        self.verify_button.pack(fill=tk.X, pady=2)
        self.regen_button = ttk.Button(tools, text="Regenerează ploturile",
                                       command=self._run_regen_plots)
        self.regen_button.pack(fill=tk.X, pady=2)
        ttk.Button(tools, text="Deschide plots/index.html",
                   command=self._open_plots).pack(fill=tk.X, pady=2)
        ttk.Button(tools, text="Deschide folderul results/",
                   command=self._open_results).pack(fill=tk.X, pady=2)
        ttk.Button(tools, text="Reîncarcă rezultatele",
                   command=self._refresh).pack(fill=tk.X, pady=2)

        log_box = ttk.LabelFrame(parent, text="Log execuție", padding=8)
        log_box.pack(fill=tk.BOTH, expand=True)
        self.log_text = tk.Text(log_box, height=10, wrap="word", state="disabled",
                                bg=LOG_BG, fg=LOG_FG,
                                insertbackground=LOG_FG,
                                selectbackground=ACCENT,
                                selectforeground="#ffffff",
                                highlightthickness=0,
                                font=("TkFixedFont", 8), relief="flat")
        scroll = ttk.Scrollbar(log_box, orient="vertical",
                               command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=scroll.set)
        self.log_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)

        self.status_var = tk.StringVar(value="Pornit.")
        ttk.Label(parent, textvariable=self.status_var, style="Sub.TLabel",
                  wraplength=330).pack(fill=tk.X, pady=(10, 0))

    def _build_content(self, parent):
        scenario_box = ttk.LabelFrame(parent, text="Tipuri de run", padding=8)
        scenario_box.pack(fill=tk.X, pady=(0, 8))
        grid = ttk.Frame(scenario_box)
        grid.pack(fill=tk.X)
        ttk.Label(grid, text="Workload", style="Sub.TLabel").grid(
            row=0, column=0, sticky="w", padx=(2, 8))
        for column, (ipc, role) in enumerate(IPC_ROLES, start=1):
            ttk.Label(grid, text=f"{ipc} / {role}", style="Sub.TLabel").grid(
                row=0, column=column, sticky="ew", padx=2)
            grid.columnconfigure(column, weight=1)
        for row, workload in enumerate(WORKLOADS, start=1):
            ttk.Label(grid, text=workload).grid(row=row, column=0, sticky="w",
                                                padx=(2, 8), pady=3)
            for column, (ipc, role) in enumerate(IPC_ROLES, start=1):
                button = tk.Button(
                    grid, text=f"{ipc} {role}", width=14, height=1,
                    font=("TkDefaultFont", 8), relief="flat", bd=0,
                    fg=TEXT, activeforeground="#ffffff",
                    highlightthickness=0, cursor="hand2",
                    command=lambda w=workload, i=ipc, r=role:
                    self._select_scenario(w, i, r))
                button.grid(row=row, column=column, sticky="ew", padx=2, pady=3)
                self.buttons[(workload, ipc, role)] = button

        self.notebook = ttk.Notebook(parent)
        self.notebook.pack(fill=tk.BOTH, expand=True)
        self.overview = PlotTab(self.notebook, 2, 2)
        self.scheduler = PlotTab(self.notebook, 2, 2)
        self.io_tab = PlotTab(self.notebook, 2, 2)
        self.summary = ttk.Frame(self.notebook)
        self.summary_text = tk.Text(self.summary, wrap="word", state="disabled",
                                    bg=CARD, fg=TEXT, insertbackground=TEXT,
                                    selectbackground=ACCENT,
                                    selectforeground="#ffffff",
                                    highlightthickness=0, relief="flat",
                                    padx=14, pady=12,
                                    font=("TkDefaultFont", 9))
        summary_scroll = ttk.Scrollbar(self.summary, orient="vertical",
                                       command=self.summary_text.yview)
        self.summary_text.configure(yscrollcommand=summary_scroll.set)
        self.summary_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        summary_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.notebook.add(self.overview, text="Dashboard")
        self.notebook.add(self.scheduler, text="Scheduler și așteptări")
        self.notebook.add(self.io_tab, text="I/O, fault-uri, slow events")
        self.notebook.add(self.summary, text="Sumar")

    def _default_scenario(self):
        preferred = ("io-intensive", "net", "consumer")
        candidates = [preferred] + list(SCENARIOS)
        for candidate in candidates:
            if result_path(*candidate).exists():
                return candidate
        return preferred

    def _on_combo(self, _event=None):
        workload = self.workload_var.get()
        ipc = self.ipc_var.get()
        role = self.role_var.get()
        if (workload, ipc, role) in self.buttons:
            self._select_scenario(workload, ipc, role)

    def _select_scenario(self, workload, ipc, role, log=True):
        self.workload_var.set(workload)
        self.ipc_var.set(ipc)
        self.role_var.set(role)
        self.selected = (workload, ipc, role)
        self._update_button_styles()
        path = result_path(workload, ipc, role)
        if not path.exists():
            self.current_result = None
            self._render_all()
            self._set_status(f"Rezultatul {path.name} nu există. "
                             "Apasă Rulează selecția.")
            if log:
                self._log(f"Lipsește {path}")
            return
        result = Result(path)
        if not result.rows:
            self.current_result = None
            self._render_all()
            self._set_status(f"{path.name} nu conține eșantioane valide.")
            if result.parse_errors:
                self._log(f"{path.name}: " + "; ".join(result.parse_errors[:3]))
            return
        self.current_result = result
        self._render_all()
        self._set_status(
            f"{path.name}: {len(result.rows)} eșantioane, "
            f"{result.active()} active, {result.total()} syscalls.")
        if log:
            self._log(f"Încărcat {path.name}")
        if result.parse_errors:
            self._log(f"{path.name}: {len(result.parse_errors)} linie/locuri ignorate")

    def _update_button_styles(self):
        for key, button in self.buttons.items():
            exists = result_path(*key).exists()
            selected = key == self.selected
            if selected:
                background, active, foreground = ACCENT, ACCENT_ACTIVE, "#ffffff"
            elif exists:
                background, active, foreground = EXISTS_BG, EXISTS_ACTIVE, TEXT
            else:
                background, active, foreground = (MISSING_BG, MISSING_ACTIVE,
                                                  MUTED)
            button.configure(bg=background, activebackground=active,
                             fg=foreground, activeforeground="#ffffff",
                             relief=tk.SUNKEN if selected else tk.FLAT)

    def _render_all(self):
        result = self.current_result
        if result is None:
            for tab in (self.overview, self.scheduler, self.io_tab):
                for axis in tab.axes:
                    no_data(axis, "Selectează un scenariu cu date.")
                tab.done()
            self._set_summary("Selectează un scenariu cu date.")
            return

        axes = self.overview.axes
        plot_rate(axes[0], result)
        plot_histogram(axes[1], result)
        plot_syscalls(axes[2], result)
        draw_series(axes[3], result, ("cpu_percent",), ("CPU %",),
                    "CPU % (bonus)", "%")
        self.overview.done()

        axes = self.scheduler.axes
        draw_series(axes[0], result, ("context_switches",),
                    ("context switches",), "Context switches / eșantion", "nr.")
        draw_series(axes[1], result, ("cpu_migrations",),
                    ("migrări CPU",), "Migrări CPU / eșantion", "nr.")
        draw_series(axes[2], result, ("runnable_delay_ms", "off_cpu_ms"),
                    ("runnable delay", "off-CPU"), "Așteptare CPU / off-CPU",
                    "ms")
        draw_series(axes[3], result, ("thread_starts", "thread_exits"),
                    ("thread starts", "thread exits"), "Ciclul de viață threaduri",
                    "nr.")
        self.scheduler.done()

        axes = self.io_tab.axes
        draw_series(axes[0], result, ("read_bytes", "write_bytes"),
                    ("read bytes", "write bytes"), "I/O bytes / eșantion", "bytes")
        draw_series(axes[1], result, ("io_operations", "io_errors"),
                    ("operații", "erori"), "Operații I/O / eșantion", "nr.")
        draw_series(axes[2], result, ("page_faults",),
                    ("page faults",), "Page faults / eșantion", "nr.")
        plot_slow_events(axes[3], result)
        self.io_tab.done()
        self._set_summary(self._summary_text(result))

    def _summary_text(self, result):
        rates = result.rates()
        total = result.total()
        active = result.active()
        average = total / len(rates) if rates else 0
        histogram = result.histogram()
        histogram_total = sum(histogram)
        percentages = [100.0 * value / histogram_total if histogram_total else 0
                       for value in histogram]
        present, missing = result.field_presence()
        workload, ipc, role = self.selected or ("?", "?", "?")
        lines = [
            "REZULTAT CURENT",
            f"Fișier: {result.path}",
            f"Scenariu: {workload} / {ipc} / {role}",
            "",
            "REQUIRED",
            f"Eșantioane: {len(result.rows)}",
            f"Eșantioane active: {active}",
            f"Syscalls total: {total}",
            f"Medie syscalls/eșantion: {average:.1f}",
            f"Erori syscall: {sum(as_int(r.get('syscall_errors')) for r in result.rows)}",
            f"Unmatched exits: {sum(as_int(r.get('unmatched_exits')) for r in result.rows)}",
            f"Start failures: {sum(as_int(r.get('start_failures')) for r in result.rows)}",
            "Histogramă: " + " / ".join(
                f"{label} {value:.1f}%" for label, value in zip(BUCKETS, percentages)),
            "",
            "BONUS",
            "Prezent: " + (", ".join(present) if present else "niciunul"),
            "Lipsă: " + (", ".join(missing) if missing else "niciunul"),
            "",
            "COMANDĂ",
            self._command_string(),
        ]
        if result.parse_errors:
            lines.extend(["", "AVERTISMENTE"])
            lines.extend(result.parse_errors[:10])
        return "\n".join(lines)

    def _set_summary(self, text):
        self.summary_text.configure(state="normal")
        self.summary_text.delete("1.0", tk.END)
        self.summary_text.insert("1.0", text)
        self.summary_text.configure(state="disabled")

    def _command_string(self):
        workload, ipc, role = self.selected or ("?", "?", "?")
        prefix = "" if os.geteuid() == 0 else "sudo -v && "
        return f"{prefix}./run.sh {workload} {ipc} {role}"

    def _command_list(self):
        workload, ipc, role = self.selected
        return [str(ROOT / "run.sh"), workload, ipc, role]

    def _sudo_noninteractive(self):
        if os.geteuid() == 0:
            return True
        try:
            completed = subprocess.run(["sudo", "-n", "true"], cwd=ROOT,
                                       stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, timeout=3)
            return completed.returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    def _run_selected(self):
        if self.running:
            self._log("Rulează deja un proces.")
            return
        if not self.selected:
            messagebox.showinfo("Scenariu", "Selectează mai întâi un scenariu.")
            return
        command = self._command_string()
        if not self._sudo_noninteractive():
            self._copy_text(command)
            messagebox.showinfo(
                "Necesită root",
                "Observerul are nevoie de root pentru eBPF.\n\n"
                "Comanda a fost copiată în clipboard:\n"
                f"{command}\n\n"
                "Rulează `sudo -v` într-un terminal, apoi apasă din nou.\n"
                "Nu porni GUI-ul sau run.sh cu sudo: doar observerul cere root.")
            return
        self._start_process(self._command_list(), "run", self.selected)

    def _copy_command(self):
        command = self._command_string()
        self._copy_text(command)
        self._set_status(f"Comandă copiată: {command}")

    def _copy_text(self, text):
        self.root.clipboard_clear()
        self.root.clipboard_append(text)

    def _run_verify(self):
        if self.running:
            self._log("Rulează deja un proces.")
            return
        self._start_process([str(ROOT / "verify.sh")], "verify", None)

    def _run_regen_plots(self):
        if self.running:
            self._log("Rulează deja un proces.")
            return
        script = ROOT / "scripts" / "plot_results.py"
        if not script.exists():
            messagebox.showerror("Ploturi", "scripts/plot_results.py lipsește.")
            return
        self._start_process([sys.executable, str(script), "--format", "png"],
                            "regen", None)

    def _open_plots(self):
        path = PLOTS / "index.html"
        if not path.exists():
            messagebox.showinfo("Ploturi", "plots/index.html nu există. "
                                "Rulează Regenerează ploturile.")
            return
        webbrowser.open(path.as_uri())

    def _open_results(self):
        try:
            subprocess.Popen(["xdg-open", str(RESULTS)], cwd=ROOT)
        except OSError:
            webbrowser.open(RESULTS.as_uri())

    def _start_process(self, command, kind, context):
        self.running = True
        self._set_buttons_enabled(False)
        self._set_status("Rulează...")
        self._log("$ " + " ".join(shlex.quote(part) for part in command))
        thread = threading.Thread(target=self._stream_process,
                                  args=(command, kind, context), daemon=True)
        thread.start()

    def _stream_process(self, command, kind, context):
        code = 1
        try:
            self.proc = subprocess.Popen(
                command, cwd=ROOT, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, bufsize=1)
            if self.proc.stdout is not None:
                for line in self.proc.stdout:
                    self.events.put(("log", line.rstrip()))
            code = self.proc.wait()
        except OSError as exc:
            self.events.put(("log", f"Eroare la pornire: {exc}"))
        finally:
            self.proc = None
            self.events.put(("done", kind, code, context))

    def _set_buttons_enabled(self, enabled):
        state = "normal" if enabled else "disabled"
        for button in (self.run_button, self.verify_button, self.regen_button):
            button.configure(state=state)

    def _poll_queue(self):
        while True:
            try:
                item = self.events.get_nowait()
            except queue.Empty:
                break
            kind = item[0]
            if kind == "log":
                self._log(item[1])
            elif kind == "done":
                _, process_kind, code, context = item
                self.running = False
                self._set_buttons_enabled(True)
                if process_kind == "run":
                    self._refresh_buttons()
                    if code == 0 and context:
                        self._select_scenario(*context)
                    self._set_status(
                        f"Run {context} terminat cu codul {code}." if context
                        else f"Proces terminat cu codul {code}.")
                elif process_kind == "verify":
                    self._set_status(f"verify.sh terminat cu codul {code}.")
                    self._log(f"verify.sh exit={code}")
                else:
                    self._set_status(f"Ploturi regenerate, exit={code}.")
                    self._refresh_buttons()
        self.root.after(100, self._poll_queue)

    def _refresh(self):
        self._refresh_buttons()
        if self.selected:
            self._select_scenario(*self.selected, log=False)
        self._set_status("Rezultate reîncărcate.")

    def _refresh_buttons(self):
        self._update_button_styles()

    def _log(self, text):
        self.log_text.configure(state="normal")
        self.log_text.insert(tk.END, text + "\n")
        self.log_text.see(tk.END)
        line_count = int(self.log_text.index("end-1c").split(".")[0])
        if line_count > 1000:
            self.log_text.delete("1.0", f"{line_count - 1000}.0")
        self.log_text.configure(state="disabled")

    def _set_status(self, text):
        self.status_var.set(text)
        self.header_status.configure(text=text)

    def _on_close(self):
        if self.running and self.proc is not None:
            if not messagebox.askyesno(
                    "Proces activ",
                    "Un proces rulează. Îl oprești și închizi fereastra?"):
                return
            try:
                self.proc.terminate()
            except OSError:
                pass
        self.root.destroy()


def main():
    root = tk.Tk()
    ObserverGui(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
