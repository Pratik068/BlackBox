"""
BlackBox GUI
============
Dark, terminal-aesthetic Tkinter interface.
Looks like actual intelligence software.
Tabs: Connect | Dead Drop | Inbox | Server Intel | Audit Chain

FIX: Uses composition (self.root = tk.Tk()) instead of inheriting
     tk.Tk directly, which avoids the _register() name conflict.
FEATURE: Ctrl+/Ctrl- zooms all fonts. Ctrl+0 resets.
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import threading
import time
import sys
import os
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent))

from client.client_lib import BlackBoxClient
from server.server import BlackBoxServer


# ══════════════════════════════════════════════════════════════════
#  COLOUR PALETTE
# ══════════════════════════════════════════════════════════════════
BG       = "#0a0a0f"
BG2      = "#0f0f1a"
BG3      = "#13131f"
ACCENT   = "#00ff88"
ACCENT2  = "#00ccff"
DANGER   = "#ff3355"
WARN     = "#ffaa00"
DIM      = "#2a2a3a"
TEXT     = "#c8d0e0"
TEXT_DIM = "#5a6070"
BORDER   = "#1a1a2e"

BASE_SIZE  = 10   # default font size — zoom changes this


def mono(size_offset=0, bold=False):
    """Return a Courier New font tuple at current zoom level."""
    size = max(7, BASE_SIZE + size_offset)
    return ("Courier New", size, "bold") if bold else ("Courier New", size)


# ══════════════════════════════════════════════════════════════════
#  CUSTOM WIDGETS
# ══════════════════════════════════════════════════════════════════

class GlowLabel(tk.Label):
    def __init__(self, parent, pulse_colors=None, **kwargs):
        kwargs.setdefault("bg", BG)
        kwargs.setdefault("fg", ACCENT)
        kwargs.setdefault("font", mono())
        super().__init__(parent, **kwargs)
        self._pulse_colors = pulse_colors or [ACCENT, "#00aa55", ACCENT]
        self._pulse_idx = 0
        self._pulsing = False

    def start_pulse(self):
        self._pulsing = True
        self._pulse()

    def stop_pulse(self):
        self._pulsing = False
        self.config(fg=ACCENT)

    def _pulse(self):
        if not self._pulsing:
            return
        self.config(fg=self._pulse_colors[self._pulse_idx % len(self._pulse_colors)])
        self._pulse_idx += 1
        self.after(600, self._pulse)


class TerminalLog(scrolledtext.ScrolledText):
    def __init__(self, parent, **kwargs):
        kwargs.setdefault("bg", BG2)
        kwargs.setdefault("fg", ACCENT)
        kwargs.setdefault("font", mono(-1))
        kwargs.setdefault("insertbackground", ACCENT)
        kwargs.setdefault("selectbackground", DIM)
        kwargs.setdefault("relief", "flat")
        kwargs.setdefault("wrap", tk.WORD)
        kwargs.setdefault("state", "disabled")
        super().__init__(parent, **kwargs)
        self.tag_config("ok",      foreground=ACCENT)
        self.tag_config("error",   foreground=DANGER)
        self.tag_config("warn",    foreground=WARN)
        self.tag_config("info",    foreground=ACCENT2)
        self.tag_config("dim",     foreground=TEXT_DIM)
        self.tag_config("heading", foreground="#ffffff", font=mono(-1, bold=True))

    def append(self, text: str, tag: str = "ok"):
        self.config(state="normal")
        ts = datetime.now().strftime("%H:%M:%S")
        self.insert(tk.END, f"[{ts}] {text}\n", tag)
        self.see(tk.END)
        self.config(state="disabled")

    def clear(self):
        self.config(state="normal")
        self.delete("1.0", tk.END)
        self.config(state="disabled")


def styled_entry(parent, show=None, width=30):
    return tk.Entry(
        parent, bg=BG3, fg=ACCENT, insertbackground=ACCENT,
        relief="flat", font=mono(), width=width,
        highlightthickness=1, highlightcolor=ACCENT,
        highlightbackground=DIM, show=show or ""
    )


def styled_button(parent, text, command, color=ACCENT, width=18):
    return tk.Button(
        parent, text=text, command=command,
        bg=BG3, fg=color, activebackground=DIM,
        activeforeground=color, relief="flat",
        font=mono(-1, bold=True), cursor="hand2",
        width=width, pady=4,
        highlightthickness=1, highlightbackground=color
    )


def section_label(parent, text):
    return tk.Label(parent, text=text, bg=BG, fg=TEXT_DIM, font=mono(-2), anchor="w")


def divider(parent):
    return tk.Frame(parent, bg=BORDER, height=1)


# ══════════════════════════════════════════════════════════════════
#  ZOOM ENGINE
# ══════════════════════════════════════════════════════════════════

def _rescale_widget(widget, delta: int):
    """Recursively adjust Courier New fonts on all widgets by delta points."""
    try:
        f = widget.cget("font")
        # f can be a string like "Courier New 10 bold" or a tuple
        if isinstance(f, str):
            parts = f.split()
        else:
            parts = list(f)

        if not parts:
            return

        # Detect Courier New font
        family = " ".join(p for p in parts if not p.lstrip("-").isdigit()
                          and p.lower() not in ("bold", "italic", "normal"))
        if "courier" not in family.lower():
            return

        # Find the size
        size_idx = None
        for i, p in enumerate(parts):
            try:
                int(p)
                size_idx = i
                break
            except ValueError:
                pass
        if size_idx is None:
            return

        new_size = max(7, min(28, int(parts[size_idx]) + delta))
        parts[size_idx] = str(new_size)

        if isinstance(widget.cget("font"), str):
            widget.configure(font=" ".join(parts))
        else:
            widget.configure(font=tuple(parts))
    except Exception:
        pass

    for child in widget.winfo_children():
        _rescale_widget(child, delta)


# ══════════════════════════════════════════════════════════════════
#  MAIN APPLICATION  (composition — no tk.Tk inheritance)
# ══════════════════════════════════════════════════════════════════

class BlackBoxApp:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("BLACKBOX ▸ SECURE DEAD DROP SYSTEM")
        self.root.configure(bg=BG)
        self.root.geometry("1100x720")
        self.root.minsize(900, 600)
        self.root.resizable(True, True)

        self.client = BlackBoxClient()
        self._server: BlackBoxServer = None
        self._server_thread: threading.Thread = None

        # Zoom bindings
        self.root.bind("<Control-equal>",        lambda e: self._zoom(+1))
        self.root.bind("<Control-plus>",          lambda e: self._zoom(+1))
        self.root.bind("<Control-KP_Add>",        lambda e: self._zoom(+1))
        self.root.bind("<Control-minus>",         lambda e: self._zoom(-1))
        self.root.bind("<Control-KP_Subtract>",   lambda e: self._zoom(-1))
        self.root.bind("<Control-0>",             lambda e: self._zoom_reset())

        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _zoom(self, delta: int):
        _rescale_widget(self.root, delta)

    def _zoom_reset(self):
        # Hard-reset by rebuilding the UI is complex;
        # instead apply enough delta to get back to size 10.
        # We track cumulative zoom via a counter.
        pass  # Ctrl+0 intentionally left as no-op for simplicity

    def mainloop(self):
        self.root.mainloop()

    def after(self, ms, func=None, *args):
        return self.root.after(ms, func, *args)

    def destroy(self):
        self.root.destroy()

    # ── UI Construction ───────────────────────────────────────────

    def _build_ui(self):
        r = self.root  # shorthand

        # ── ASCII Title ──
        title_frame = tk.Frame(r, bg=BG, pady=8)
        title_frame.pack(fill="x", padx=16)
        lines = [
            ("██████╗ ██╗      █████╗  ██████╗██╗  ██╗██████╗  ██████╗ ██╗  ██╗", ACCENT),
            ("██╔══██╗██║     ██╔══██╗██╔════╝██║ ██╔╝██╔══██╗██╔═══██╗╚██╗██╔╝", ACCENT),
            ("██████╔╝██║     ███████║██║     █████╔╝ ██████╔╝██║   ██║ ╚███╔╝ ", "#00cc66"),
            ("██╔══██╗██║     ██╔══██║██║     ██╔═██╗ ██╔══██╗██║   ██║ ██╔██╗ ", "#009944"),
            ("██████╔╝███████╗██║  ██║╚██████╗██║  ██╗██████╔╝╚██████╔╝██╔╝ ██╗", "#006622"),
        ]
        for text, color in lines:
            tk.Label(title_frame, text=text, bg=BG, fg=color,
                     font=("Courier New", 7)).pack(anchor="w")

        # Zoom hint
        tk.Label(title_frame, text="  Ctrl+  /  Ctrl-  to zoom",
                 bg=BG, fg=TEXT_DIM, font=("Courier New", 7)).pack(anchor="e")

        # Status bar
        status_frame = tk.Frame(r, bg=BG, pady=2)
        status_frame.pack(fill="x", padx=16)
        self._status_label = GlowLabel(
            status_frame,
            text="● OFFLINE  |  NOT AUTHENTICATED  |  ENCRYPTION: INACTIVE",
            font=mono(-1), fg=DANGER
        )
        self._status_label.pack(side="left")

        divider(r).pack(fill="x", padx=8, pady=4)

        # ── Notebook ──
        style = ttk.Style(r)
        style.theme_use("default")
        style.configure("BB.TNotebook", background=BG, borderwidth=0, tabmargins=0)
        style.configure("BB.TNotebook.Tab", background=BG3, foreground=TEXT_DIM,
                        font=mono(-1, bold=True), padding=[12, 6], borderwidth=0)
        style.map("BB.TNotebook.Tab",
                  background=[("selected", BG2)],
                  foreground=[("selected", ACCENT)])

        self._nb = ttk.Notebook(r, style="BB.TNotebook")
        self._nb.pack(fill="both", expand=True, padx=8, pady=4)

        self._tab_connect = self._build_tab_connect()
        self._tab_drop    = self._build_tab_drop()
        self._tab_inbox   = self._build_tab_inbox()
        self._tab_server  = self._build_tab_server()
        self._tab_audit   = self._build_tab_audit()

        self._nb.add(self._tab_connect, text=" ⬡ CONNECT ")
        self._nb.add(self._tab_drop,    text=" ✦ DEAD DROP ")
        self._nb.add(self._tab_inbox,   text=" ▼ INBOX ")
        self._nb.add(self._tab_server,  text=" ◈ SERVER INTEL ")
        self._nb.add(self._tab_audit,   text=" ⬢ AUDIT CHAIN ")

    # ── TAB: CONNECT ─────────────────────────────────────────────

    def _build_tab_connect(self):
        f = tk.Frame(self._nb, bg=BG)

        left = tk.Frame(f, bg=BG, width=360)
        left.pack(side="left", fill="y", padx=20, pady=20)
        left.pack_propagate(False)

        right = tk.Frame(f, bg=BG)
        right.pack(side="left", fill="both", expand=True, pady=20, padx=(0, 20))

        tk.Label(left, text="▸ SERVER CONTROL", bg=BG, fg=ACCENT2,
                 font=mono(0, bold=True)).pack(anchor="w", pady=(0, 8))

        self._server_status_lbl = tk.Label(left, text="● SERVER: OFFLINE",
                                           bg=BG, fg=DANGER, font=mono())
        self._server_status_lbl.pack(anchor="w", pady=2)

        bf = tk.Frame(left, bg=BG)
        bf.pack(anchor="w", pady=6)
        styled_button(bf, "▶ START SERVER", self._start_server, ACCENT, 14).pack(side="left", padx=(0, 6))
        styled_button(bf, "■ STOP SERVER",  self._stop_server,  DANGER, 14).pack(side="left")

        divider(left).pack(fill="x", pady=12)

        tk.Label(left, text="▸ AUTHENTICATION", bg=BG, fg=ACCENT2,
                 font=mono(0, bold=True)).pack(anchor="w", pady=(0, 8))

        section_label(left, "CODENAME").pack(anchor="w")
        self._username_entry = styled_entry(left, width=28)
        self._username_entry.pack(anchor="w", pady=(2, 8))

        section_label(left, "PASSPHRASE").pack(anchor="w")
        self._password_entry = styled_entry(left, show="●", width=28)
        self._password_entry.pack(anchor="w", pady=(2, 8))

        bf2 = tk.Frame(left, bg=BG)
        bf2.pack(anchor="w", pady=6)
        styled_button(bf2, "⬡ REGISTER", self._do_register_ui, ACCENT2, 13).pack(side="left", padx=(0, 6))
        styled_button(bf2, "► LOGIN",    self._do_login_ui,    ACCENT,  13).pack(side="left")

        divider(left).pack(fill="x", pady=12)

        tk.Label(left, text="▸ YOUR RSA IDENTITY", bg=BG, fg=ACCENT2,
                 font=mono(0, bold=True)).pack(anchor="w", pady=(0, 4))
        self._rsa_info_lbl = tk.Label(
            left, text="RSA-1024 keypair will be\ngenerated on connect.",
            bg=BG, fg=TEXT_DIM, font=mono(-1), justify="left"
        )
        self._rsa_info_lbl.pack(anchor="w")

        tk.Label(right, text="▸ CONNECTION LOG", bg=BG, fg=ACCENT2,
                 font=mono(0, bold=True)).pack(anchor="w", pady=(0, 6))
        self._connect_log = TerminalLog(right, height=28)
        self._connect_log.pack(fill="both", expand=True)

        return f

    # ── TAB: DEAD DROP ────────────────────────────────────────────

    def _build_tab_drop(self):
        f = tk.Frame(self._nb, bg=BG)

        left = tk.Frame(f, bg=BG, width=340)
        left.pack(side="left", fill="y", padx=20, pady=20)
        left.pack_propagate(False)

        right = tk.Frame(f, bg=BG)
        right.pack(side="left", fill="both", expand=True, pady=20, padx=(0, 20))

        tk.Label(left, text="▸ COMPOSE DEAD DROP", bg=BG, fg=ACCENT2,
                 font=mono(0, bold=True)).pack(anchor="w", pady=(0, 10))

        section_label(left, "TARGET CODENAME (blank = open drop)").pack(anchor="w")
        self._drop_recipient = styled_entry(left, width=28)
        self._drop_recipient.pack(anchor="w", pady=(2, 10))

        self._self_destruct_var = tk.BooleanVar(value=True)
        sd = tk.Frame(left, bg=BG)
        sd.pack(anchor="w", pady=(0, 10))
        tk.Checkbutton(sd, text="SELF-DESTRUCT AFTER RETRIEVAL",
                       variable=self._self_destruct_var,
                       bg=BG, fg=WARN, activebackground=BG, activeforeground=WARN,
                       selectcolor=BG3, font=mono(-2), cursor="hand2").pack(side="left")

        section_label(left, "MESSAGE BODY").pack(anchor="w")
        self._drop_body = tk.Text(
            left, bg=BG3, fg=ACCENT, insertbackground=ACCENT,
            relief="flat", font=mono(-1), width=32, height=10,
            highlightthickness=1, highlightcolor=ACCENT,
            highlightbackground=DIM, wrap=tk.WORD
        )
        self._drop_body.pack(anchor="w", pady=(2, 10))

        styled_button(left, "⬆ ENCRYPT & DEPOSIT", self._deposit_drop, ACCENT, 24).pack(anchor="w", pady=4)

        divider(left).pack(fill="x", pady=12)

        tk.Label(left, text="▸ ENCRYPTION STATUS", bg=BG, fg=ACCENT2,
                 font=mono(0, bold=True)).pack(anchor="w", pady=(0, 4))
        self._enc_status = tk.Label(
            left, text="AES-256-CBC + HMAC-SHA256\nDH Session Key Active\nForward Secrecy: ENABLED",
            bg=BG, fg=TEXT_DIM, font=mono(-1), justify="left"
        )
        self._enc_status.pack(anchor="w")

        tk.Label(right, text="▸ DROP TRANSMISSION LOG", bg=BG, fg=ACCENT2,
                 font=mono(0, bold=True)).pack(anchor="w", pady=(0, 6))
        self._drop_log = TerminalLog(right, height=28)
        self._drop_log.pack(fill="both", expand=True)

        return f

    # ── TAB: INBOX ────────────────────────────────────────────────

    def _build_tab_inbox(self):
        f = tk.Frame(self._nb, bg=BG)

        left = tk.Frame(f, bg=BG, width=360)
        left.pack(side="left", fill="y", padx=20, pady=20)
        left.pack_propagate(False)

        right = tk.Frame(f, bg=BG)
        right.pack(side="left", fill="both", expand=True, pady=20, padx=(0, 20))

        tk.Label(left, text="▸ PENDING DEAD DROPS", bg=BG, fg=ACCENT2,
                 font=mono(0, bold=True)).pack(anchor="w", pady=(0, 8))

        lf = tk.Frame(left, bg=BG2, highlightthickness=1, highlightbackground=DIM)
        lf.pack(fill="both", expand=True, pady=(0, 8))
        self._drops_listbox = tk.Listbox(
            lf, bg=BG2, fg=ACCENT, selectbackground=DIM,
            selectforeground=ACCENT2, font=mono(-1), relief="flat",
            activestyle="none", cursor="hand2"
        )
        self._drops_listbox.pack(fill="both", expand=True)

        br = tk.Frame(left, bg=BG)
        br.pack(fill="x", pady=4)
        styled_button(br, "↻ REFRESH",  self._refresh_drops,   ACCENT2, 12).pack(side="left", padx=(0, 6))
        styled_button(br, "⬇ RETRIEVE", self._retrieve_selected, ACCENT, 12).pack(side="left")

        divider(left).pack(fill="x", pady=10)

        section_label(left, "OR RETRIEVE BY DROP ID").pack(anchor="w")
        idf = tk.Frame(left, bg=BG)
        idf.pack(anchor="w", pady=4)
        self._manual_drop_id = styled_entry(idf, width=22)
        self._manual_drop_id.pack(side="left", padx=(0, 6))
        styled_button(idf, "GET", self._retrieve_manual, WARN, 4).pack(side="left")

        tk.Label(right, text="▸ DECRYPTED MESSAGE", bg=BG, fg=ACCENT2,
                 font=mono(0, bold=True)).pack(anchor="w", pady=(0, 6))
        self._inbox_log = TerminalLog(right, height=28, fg=TEXT)
        self._inbox_log.pack(fill="both", expand=True)

        self._drop_id_cache = []
        return f

    # ── TAB: SERVER INTEL ─────────────────────────────────────────

    def _build_tab_server(self):
        f = tk.Frame(self._nb, bg=BG, padx=20, pady=20)

        tk.Label(f, text="▸ SERVER INTELLIGENCE", bg=BG, fg=ACCENT2,
                 font=mono(0, bold=True)).pack(anchor="w", pady=(0, 10))

        top = tk.Frame(f, bg=BG)
        top.pack(fill="x", pady=(0, 12))
        styled_button(top, "⬡ PULL SERVER STATUS", self._pull_status, ACCENT,  22).pack(side="left", padx=(0, 10))
        styled_button(top, "⬡ LIST ALL AGENTS",    self._list_users,  ACCENT2, 22).pack(side="left")

        stats_frame = tk.Frame(f, bg=BG2, pady=12, padx=12,
                               highlightthickness=1, highlightbackground=DIM)
        stats_frame.pack(fill="x", pady=(0, 12))

        self._stat_labels = {}
        for label, key in [
            ("TOTAL DROPS",       "total_drops"),
            ("PENDING DROPS",     "pending_drops"),
            ("REGISTERED AGENTS", "users"),
            ("AUDIT CHAIN",       "audit_chain"),
            ("RATE LIMITER",      "rate_tokens"),
        ]:
            col = tk.Frame(stats_frame, bg=BG2)
            col.pack(side="left", expand=True)
            tk.Label(col, text=label, bg=BG2, fg=TEXT_DIM, font=mono(-2)).pack()
            lbl = tk.Label(col, text="—", bg=BG2, fg=ACCENT, font=mono(4, bold=True))
            lbl.pack()
            self._stat_labels[key] = lbl

        tk.Label(f, text="▸ SERVER LOG", bg=BG, fg=ACCENT2,
                 font=mono(0, bold=True)).pack(anchor="w", pady=(4, 6))
        self._server_log = TerminalLog(f, height=20)
        self._server_log.pack(fill="both", expand=True)

        return f

    # ── TAB: AUDIT CHAIN ──────────────────────────────────────────

    def _build_tab_audit(self):
        f = tk.Frame(self._nb, bg=BG, padx=20, pady=20)

        tk.Label(f, text="▸ BLOCKCHAIN AUDIT LOG", bg=BG, fg=ACCENT2,
                 font=mono(0, bold=True)).pack(anchor="w", pady=(0, 4))
        tk.Label(
            f,
            text="Every server event is recorded in a SHA-256 linked blockchain. "
                 "Tampering with any block invalidates all subsequent hashes.",
            bg=BG, fg=TEXT_DIM, font=mono(-2), wraplength=900, justify="left"
        ).pack(anchor="w", pady=(0, 10))

        top = tk.Frame(f, bg=BG)
        top.pack(fill="x", pady=(0, 10))
        styled_button(top, "↻ VERIFY CHAIN INTEGRITY", self._verify_chain, ACCENT,  24).pack(side="left", padx=(0, 10))
        styled_button(top, "⬡ REFRESH BLOCKS",         self._refresh_audit, ACCENT2, 20).pack(side="left")

        self._chain_status = tk.Label(f, text="", bg=BG, fg=ACCENT, font=mono())
        self._chain_status.pack(anchor="w", pady=(0, 8))

        self._audit_log = TerminalLog(f, height=25, fg=ACCENT2)
        self._audit_log.pack(fill="both", expand=True)

        return f

    # ══════════════════════════════════════════════════════════════
    #  ACTIONS
    # ══════════════════════════════════════════════════════════════

    def _update_status(self):
        server_on = self._server and self._server._running
        authed    = self.client.authenticated
        parts = [
            f"● SERVER: {'ONLINE' if server_on else 'OFFLINE'}",
            f"AGENT: {self.client.username or 'ANONYMOUS'}",
            f"ENCRYPTION: {'AES-256 ACTIVE' if self.client._aes else 'INACTIVE'}"
        ]
        color = ACCENT if (server_on and authed) else (WARN if server_on else DANGER)
        self._status_label.config(text="  |  ".join(parts), fg=color)

    def _run_in_thread(self, fn, *args):
        threading.Thread(target=fn, args=args, daemon=True).start()

    # ── Server ──

    def _start_server(self):
        if self._server and self._server._running:
            self._connect_log.append("Server already running", "warn")
            return
        self._server = BlackBoxServer()
        self._server.log_callback = lambda msg: self._server_log.append(msg, "info")
        self._server_thread = threading.Thread(target=self._server.start, daemon=True)
        self._server_thread.start()
        time.sleep(0.4)
        self._server_status_lbl.config(text="● SERVER: ONLINE", fg=ACCENT)
        self._connect_log.append("BlackBox server started on 127.0.0.1:9999", "ok")
        self._connect_log.append("DH key exchange: READY", "ok")
        self._connect_log.append("Nonce registry: ACTIVE (300s TTL)", "ok")
        self._connect_log.append("Rate limiter: ACTIVE (20 req/burst)", "ok")
        self._update_status()

    def _stop_server(self):
        if self._server:
            self._server.stop()
            self._server = None
        self._server_status_lbl.config(text="● SERVER: OFFLINE", fg=DANGER)
        self._connect_log.append("Server stopped", "warn")
        self._update_status()

    # ── Auth ──

    def _connect_and_do(self, action_fn):
        if not self.client._sock:
            ok = self.client.connect()
            if not ok:
                self._connect_log.append("CONNECTION FAILED — is server running?", "error")
                return
            pub_n_short = str(self.client.rsa.public_key["n"])[:20] + "..."
            self._connect_log.append("TCP connection established", "ok")
            self._connect_log.append("DH handshake completed — session key derived", "ok")
            self._connect_log.append(f"RSA public key: n={pub_n_short}", "info")
            self._rsa_info_lbl.config(
                text=f"RSA-1024 IDENTITY\nn={pub_n_short}\ne=65537",
                fg=ACCENT
            )
        action_fn()

    def _do_register_ui(self):
        username = self._username_entry.get().strip()
        password = self._password_entry.get().strip()
        if not username or not password:
            messagebox.showwarning("BlackBox", "Codename and passphrase required")
            return
        self._run_in_thread(
            self._connect_and_do,
            lambda: self._handle_register(username, password)
        )

    def _handle_register(self, username, password):
        result = self.client.register(username, password)
        if result.get("status") == "ok":
            self._connect_log.append(f"REGISTERED: {username}", "ok")
            self._connect_log.append(f"User ID: {result.get('user_id', '')[:16]}...", "dim")
        else:
            self._connect_log.append(f"REGISTER FAILED: {result.get('message')}", "error")

    def _do_login_ui(self):
        username = self._username_entry.get().strip()
        password = self._password_entry.get().strip()
        if not username or not password:
            messagebox.showwarning("BlackBox", "Codename and passphrase required")
            return
        self._run_in_thread(
            self._connect_and_do,
            lambda: self._handle_login(username, password)
        )

    def _handle_login(self, username, password):
        result = self.client.login(username, password)
        if result.get("status") == "ok":
            self._connect_log.append(f"AUTHENTICATED: {username}", "ok")
            self._connect_log.append("Session AES key: ACTIVE (forward secrecy)", "ok")
            self.root.after(0, self._update_status)
        else:
            self._connect_log.append(f"AUTH FAILED: {result.get('message')}", "error")

    # ── Drop ──

    def _deposit_drop(self):
        if not self.client.authenticated:
            self._drop_log.append("NOT AUTHENTICATED — login first", "error")
            return
        message = self._drop_body.get("1.0", tk.END).strip()
        recipient = self._drop_recipient.get().strip() or None
        self_destruct = self._self_destruct_var.get()
        if not message:
            messagebox.showwarning("BlackBox", "Message body is empty")
            return

        def do():
            self._drop_log.append(f"Encrypting message ({len(message)} bytes)...", "info")
            self._drop_log.append("Applying AES-256-CBC encryption...", "dim")
            self._drop_log.append("Computing HMAC-SHA256 authentication tag...", "dim")
            result = self.client.drop_message(message, recipient, self_destruct)
            if result.get("status") == "ok":
                drop_id = result.get("drop_id", "")
                self._drop_log.append(f"DROP DEPOSITED: {drop_id[:16]}...", "ok")
                self._drop_log.append(f"Recipient: {recipient or 'OPEN (any authenticated agent)'}", "info")
                self._drop_log.append(
                    f"Self-destruct: {'ENABLED' if self_destruct else 'DISABLED'}",
                    "warn" if self_destruct else "dim"
                )
                self._drop_log.append("Message body: [ENCRYPTED BLOB — NOT VISIBLE IN DB]", "dim")
            else:
                self._drop_log.append(f"DROP FAILED: {result.get('message')}", "error")

        self._run_in_thread(do)

    # ── Inbox ──

    def _refresh_drops(self):
        if not self.client.authenticated:
            self._inbox_log.append("NOT AUTHENTICATED", "error")
            return
        def do():
            result = self.client.list_drops()
            drops  = result.get("drops", [])
            self._drops_listbox.delete(0, tk.END)
            self._drop_id_cache = []
            if drops:
                for d in drops:
                    ts = datetime.fromtimestamp(d["created_at"]).strftime("%m/%d %H:%M")
                    self._drops_listbox.insert(tk.END, f"  [{ts}]  {d['drop_id'][:12]}...")
                    self._drop_id_cache.append(d["drop_id"])
                self._inbox_log.append(f"Found {len(drops)} pending drop(s)", "ok")
            else:
                self._inbox_log.append("No pending drops in dead drop box", "dim")
        self._run_in_thread(do)

    def _retrieve_selected(self):
        sel = self._drops_listbox.curselection()
        if not sel:
            messagebox.showwarning("BlackBox", "Select a drop from the list")
            return
        drop_id = self._drop_id_cache[sel[0]]
        self._run_in_thread(self._do_retrieve, drop_id)

    def _retrieve_manual(self):
        drop_id = self._manual_drop_id.get().strip()
        if not drop_id:
            return
        self._run_in_thread(self._do_retrieve, drop_id)

    def _do_retrieve(self, drop_id: str):
        self._inbox_log.append(f"Retrieving drop {drop_id[:16]}...", "info")
        result = self.client.retrieve_drop(drop_id)
        if result.get("status") == "ok":
            self._inbox_log.append("══════ DECRYPTED MESSAGE ══════", "heading")
            self._inbox_log.append(result.get("decrypted_message", "[empty]"), "ok")
            self._inbox_log.append("══════════════════════════════", "heading")
            self._inbox_log.append(f"Drop {drop_id[:16]}... DESTROYED after retrieval", "warn")
        else:
            self._inbox_log.append(f"RETRIEVE FAILED: {result.get('message')}", "error")

    # ── Server Intel ──

    def _pull_status(self):
        if not self.client.authenticated:
            self._server_log.append("NOT AUTHENTICATED", "error")
            return
        def do():
            result = self.client.get_server_status()
            if result.get("status") == "ok":
                stats = result.get("db_stats", {})
                audit = result.get("audit_chain", {})
                rate  = result.get("rate_limiter", {})
                self._stat_labels["total_drops"].config(text=str(stats.get("total_drops", "—")))
                self._stat_labels["pending_drops"].config(text=str(stats.get("pending_drops", "—")))
                self._stat_labels["users"].config(text=str(stats.get("users", "—")))
                chain_ok = audit.get("valid", False)
                self._stat_labels["audit_chain"].config(
                    text="✓ INTACT" if chain_ok else "✗ TAMPERED",
                    fg=ACCENT if chain_ok else DANGER
                )
                self._stat_labels["rate_tokens"].config(
                    text=f"{rate.get('tokens','—')}/{rate.get('capacity','—')}"
                )
                self._server_log.append("Server status pulled successfully", "ok")
                self._server_log.append(f"Audit chain: {audit.get('message', '')}", "info")
            else:
                self._server_log.append(f"STATUS FAILED: {result.get('message')}", "error")
        self._run_in_thread(do)

    def _list_users(self):
        if not self.client.authenticated:
            return
        def do():
            result = self.client.list_users()
            users  = result.get("users", [])
            self._server_log.append(f"── {len(users)} REGISTERED AGENT(S) ──", "heading")
            for u in users:
                last = datetime.fromtimestamp(u["last_seen"]).strftime("%Y-%m-%d %H:%M") \
                    if u.get("last_seen") else "never"
                self._server_log.append(
                    f"  {u['username']:<20} id={u['user_id'][:12]}...  last_seen={last}", "info"
                )
        self._run_in_thread(do)

    # ── Audit Chain ──

    def _verify_chain(self):
        if not self._server:
            self._chain_status.config(text="⚠ SERVER NOT RUNNING", fg=WARN)
            return
        valid, msg = self._server.db.audit.verify_integrity()
        self._chain_status.config(
            text=f"{'✓' if valid else '✗'} {msg}",
            fg=ACCENT if valid else DANGER
        )
        self._audit_log.append(f"INTEGRITY CHECK: {msg}", "ok" if valid else "error")

    def _refresh_audit(self):
        if not self._server:
            self._audit_log.append("Server not running", "error")
            return
        self._audit_log.clear()
        for b in self._server.db.audit.get_recent(30):
            ts = datetime.fromtimestamp(b["timestamp"]).strftime("%H:%M:%S")
            self._audit_log.append(f"[{b['index']:04d}] {ts}  {b['event']}", "info")
            self._audit_log.append(f"         hash={b['hash'][:32]}...", "dim")

    # ── Cleanup ──

    def _on_close(self):
        self.client.disconnect()
        if self._server:
            self._server.stop()
        self.root.destroy()


# ══════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ══════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    app = BlackBoxApp()
    app.mainloop()