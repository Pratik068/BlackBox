"""
BlackBox — Server Control Panel
================================
Run this file to start the BlackBox server.
Requires admin login (admin : admin123) before the server can be started.

Usage:
    python run_server.py
"""

import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import threading
import time
import sys
import os
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent))

from server.server import BlackBoxServer
from core.crypto_engine import TokenBucket


# ══════════════════════════════════════════════════════════════════
#  THEME
# ══════════════════════════════════════════════════════════════════
BG       = "#0a0a0f"
BG2      = "#0f0f1a"
BG3      = "#13131f"
ACCENT   = "#00ff88"
ACCENT2  = "#00ccff"
DANGER   = "#ff3355"
WARN     = "#ffaa00"
DIM      = "#2a2a3a"
TEXT_DIM = "#5a6070"
BORDER   = "#1a1a2e"

ADMIN_USER = "admin"
ADMIN_PASS = "admin123"


def mono(off=0, bold=False):
    size = max(7, 10 + off)
    return ("Courier New", size, "bold") if bold else ("Courier New", size)


def _rescale(widget, delta):
    try:
        f = widget.cget("font")
        parts = list(f) if not isinstance(f, str) else f.split()
        for i, p in enumerate(parts):
            try:
                parts[i] = str(max(7, min(28, int(p) + delta)))
                break
            except ValueError:
                pass
        widget.configure(font=tuple(parts) if not isinstance(f, str) else " ".join(parts))
    except Exception:
        pass
    for c in widget.winfo_children():
        _rescale(c, delta)


def styled_btn(parent, text, cmd, color=ACCENT, width=16):
    return tk.Button(parent, text=text, command=cmd,
                     bg=BG3, fg=color, activebackground=DIM, activeforeground=color,
                     relief="flat", font=mono(-1, bold=True), cursor="hand2",
                     width=width, pady=5,
                     highlightthickness=1, highlightbackground=color)


def styled_entry(parent, show=None, width=24):
    return tk.Entry(parent, bg=BG3, fg=ACCENT, insertbackground=ACCENT,
                    relief="flat", font=mono(), width=width,
                    highlightthickness=1, highlightcolor=ACCENT,
                    highlightbackground=DIM, show=show or "")


class TerminalLog(scrolledtext.ScrolledText):
    def __init__(self, parent, **kw):
        kw.setdefault("bg", BG2); kw.setdefault("fg", ACCENT)
        kw.setdefault("font", mono(-1)); kw.setdefault("relief", "flat")
        kw.setdefault("wrap", tk.WORD); kw.setdefault("state", "disabled")
        kw.setdefault("insertbackground", ACCENT)
        super().__init__(parent, **kw)
        self.tag_config("ok",      foreground=ACCENT)
        self.tag_config("error",   foreground=DANGER)
        self.tag_config("warn",    foreground=WARN)
        self.tag_config("info",    foreground=ACCENT2)
        self.tag_config("dim",     foreground=TEXT_DIM)
        self.tag_config("heading", foreground="#ffffff", font=mono(-1, bold=True))

    def append(self, text, tag="ok"):
        self.config(state="normal")
        ts = datetime.now().strftime("%H:%M:%S")
        self.insert(tk.END, f"[{ts}] {text}\n", tag)
        self.see(tk.END)
        self.config(state="disabled")

    def clear(self):
        self.config(state="normal")
        self.delete("1.0", tk.END)
        self.config(state="disabled")


# ══════════════════════════════════════════════════════════════════
#  LOGIN SCREEN
# ══════════════════════════════════════════════════════════════════

class AdminLogin:
    def __init__(self, on_success):
        self.on_success = on_success
        self.root = tk.Tk()
        self.root.title("BlackBox — Admin Authentication")
        self.root.configure(bg=BG)
        self.root.geometry("460x440")
        self.root.resizable(False, False)
        self._build()
        self.root.bind("<Return>", lambda e: self._attempt_login())

    def _build(self):
        r = self.root

        # ASCII art header
        tk.Label(r, text="█▄▄ █░░ ▄▀█ █▀▀ █▄▀ █▄▄ █▀█ ▀▄▀",
                 bg=BG, fg=ACCENT, font=("Courier New", 11, "bold")).pack(pady=(28, 2))
        tk.Label(r, text="█▄█ █▄▄ █▀█ █▄▄ █░█ █▄█ █▄█ █░█",
                 bg=BG, fg="#006622", font=("Courier New", 11, "bold")).pack(pady=(0, 4))
        tk.Label(r, text="S E R V E R   C O N T R O L   P A N E L",
                 bg=BG, fg=TEXT_DIM, font=mono(-1)).pack(pady=(0, 24))

        tk.Frame(r, bg=BORDER, height=1).pack(fill="x", padx=30)

        card = tk.Frame(r, bg=BG2, padx=30, pady=24)
        card.pack(fill="x", padx=30, pady=20)

        tk.Label(card, text="▸ ADMIN CREDENTIALS REQUIRED",
                 bg=BG2, fg=ACCENT2, font=mono(0, bold=True)).pack(anchor="w", pady=(0, 16))

        tk.Label(card, text="USERNAME", bg=BG2, fg=TEXT_DIM, font=mono(-2)).pack(anchor="w")
        self._user_entry = styled_entry(card, width=26)
        self._user_entry.pack(anchor="w", pady=(2, 10))
        self._user_entry.insert(0, "admin")

        tk.Label(card, text="PASSWORD", bg=BG2, fg=TEXT_DIM, font=mono(-2)).pack(anchor="w")
        self._pass_entry = styled_entry(card, show="●", width=26)
        self._pass_entry.pack(anchor="w", pady=(2, 16))

        self._err_label = tk.Label(card, text="", bg=BG2, fg=DANGER, font=mono(-1))
        self._err_label.pack(anchor="w", pady=(0, 8))

        styled_btn(card, "► AUTHENTICATE", self._attempt_login, ACCENT, 22).pack(anchor="w")

        tk.Label(r, text="Unauthorised access is prohibited and logged.",
                 bg=BG, fg=TEXT_DIM, font=mono(-3)).pack(pady=(0, 12))

    def _attempt_login(self):
        u = self._user_entry.get().strip()
        p = self._pass_entry.get().strip()
        if u == ADMIN_USER and p == ADMIN_PASS:
            self.root.destroy()
            self.on_success()
        else:
            self._err_label.config(text="✗  Invalid credentials — access denied")
            self._pass_entry.delete(0, tk.END)

    def run(self):
        self.root.mainloop()


# ══════════════════════════════════════════════════════════════════
#  SERVER DASHBOARD
# ══════════════════════════════════════════════════════════════════

class ServerDashboard:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("BlackBox — Server Control Panel  [ADMIN]")
        self.root.configure(bg=BG)
        self.root.geometry("1050x700")
        self.root.minsize(800, 560)
        self.root.resizable(True, True)

        self._server: BlackBoxServer = None
        self._server_thread = None
        self._auto_refresh = False

        self.root.bind("<Control-equal>",      lambda e: _rescale(self.root, +1))
        self.root.bind("<Control-plus>",       lambda e: _rescale(self.root, +1))
        self.root.bind("<Control-KP_Add>",     lambda e: _rescale(self.root, +1))
        self.root.bind("<Control-minus>",      lambda e: _rescale(self.root, -1))
        self.root.bind("<Control-KP_Subtract>",lambda e: _rescale(self.root, -1))

        self._build()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _build(self):
        r = self.root

        # Header
        hdr = tk.Frame(r, bg=BG, pady=10)
        hdr.pack(fill="x", padx=16)
        tk.Label(hdr, text="BLACKBOX  //  SERVER CONTROL PANEL",
                 bg=BG, fg=ACCENT, font=mono(4, bold=True)).pack(side="left")
        tk.Label(hdr, text="● ADMIN SESSION ACTIVE",
                 bg=BG, fg=ACCENT2, font=mono(-1)).pack(side="right")

        tk.Frame(r, bg=BORDER, height=1).pack(fill="x", padx=8)

        # Server on/off bar
        ctrl = tk.Frame(r, bg=BG2, pady=10, padx=16)
        ctrl.pack(fill="x", padx=8, pady=6)

        self._srv_status = tk.Label(ctrl, text="● SERVER: OFFLINE",
                                    bg=BG2, fg=DANGER, font=mono(0, bold=True))
        self._srv_status.pack(side="left", padx=(0, 20))

        styled_btn(ctrl, "▶ START SERVER", self._start_server, ACCENT, 14).pack(side="left", padx=(0, 8))
        styled_btn(ctrl, "■ STOP SERVER",  self._stop_server,  DANGER, 14).pack(side="left", padx=(0, 20))

        tk.Label(ctrl, text="Port: 9999  |  Host: 127.0.0.1",
                 bg=BG2, fg=TEXT_DIM, font=mono(-2)).pack(side="left")

        # Notebook
        style = ttk.Style(r)
        style.theme_use("default")
        style.configure("S.TNotebook", background=BG, borderwidth=0, tabmargins=0)
        style.configure("S.TNotebook.Tab", background=BG3, foreground=TEXT_DIM,
                        font=mono(-1, bold=True), padding=[12, 5], borderwidth=0)
        style.map("S.TNotebook.Tab",
                  background=[("selected", BG2)], foreground=[("selected", ACCENT)])

        nb = ttk.Notebook(r, style="S.TNotebook")
        nb.pack(fill="both", expand=True, padx=8, pady=4)

        nb.add(self._build_tab_live(),    text=" ◈ LIVE LOG ")
        nb.add(self._build_tab_users(),   text=" ⬡ AGENTS ")
        nb.add(self._build_tab_drops(),   text=" ✦ DROPS ")
        nb.add(self._build_tab_rate(),    text=" ⚡ RATE LIMITER ")
        nb.add(self._build_tab_audit(),   text=" ⬢ AUDIT CHAIN ")
        nb.add(self._build_tab_keys(),    text=" 🔑 CRYPTO KEYS ")

    # ── TAB: LIVE LOG ─────────────────────────────────────────────

    def _build_tab_live(self):
        f = tk.Frame(None, bg=BG, padx=16, pady=12)
        tk.Label(f, text="▸ LIVE SERVER LOG", bg=BG, fg=ACCENT2,
                 font=mono(0, bold=True)).pack(anchor="w", pady=(0, 6))
        self._live_log = TerminalLog(f, height=30)
        self._live_log.pack(fill="both", expand=True)
        bf = tk.Frame(f, bg=BG)
        bf.pack(fill="x", pady=(6, 0))
        styled_btn(bf, "⊘ CLEAR LOG", self._live_log.clear, WARN, 12).pack(side="left")
        return f

    # ── TAB: AGENTS ───────────────────────────────────────────────

    def _build_tab_users(self):
        f = tk.Frame(None, bg=BG, padx=16, pady=12)
        tk.Label(f, text="▸ REGISTERED AGENTS", bg=BG, fg=ACCENT2,
                 font=mono(0, bold=True)).pack(anchor="w", pady=(0, 6))
        styled_btn(f, "↻ REFRESH AGENTS", self._refresh_users, ACCENT2, 18).pack(anchor="w", pady=(0, 8))
        self._users_log = TerminalLog(f, height=28)
        self._users_log.pack(fill="both", expand=True)
        return f

    # ── TAB: DROPS ────────────────────────────────────────────────

    def _build_tab_drops(self):
        f = tk.Frame(None, bg=BG, padx=16, pady=12)
        tk.Label(f, text="▸ DEAD DROP REGISTRY", bg=BG, fg=ACCENT2,
                 font=mono(0, bold=True)).pack(anchor="w", pady=(0, 6))
        styled_btn(f, "↻ REFRESH DROPS", self._refresh_drops, ACCENT2, 18).pack(anchor="w", pady=(0, 8))
        self._drops_log = TerminalLog(f, height=28)
        self._drops_log.pack(fill="both", expand=True)
        return f

    # ── TAB: RATE LIMITER ─────────────────────────────────────────

    def _build_tab_rate(self):
        f = tk.Frame(None, bg=BG, padx=16, pady=12)
        tk.Label(f, text="▸ RATE LIMITER — DOS PROTECTION", bg=BG, fg=ACCENT2,
                 font=mono(0, bold=True)).pack(anchor="w", pady=(0, 4))

        # Explanation panel
        explanation = tk.Frame(f, bg=BG2, padx=16, pady=12,
                                highlightthickness=1, highlightbackground=DIM)
        explanation.pack(fill="x", pady=(0, 12))

        tk.Label(explanation, text="What is the Rate Limiter?",
                 bg=BG2, fg=ACCENT, font=mono(0, bold=True)).pack(anchor="w")
        explain_text = (
            "The Token Bucket algorithm prevents Denial-of-Service (DoS) attacks.\n\n"
            "Each IP address gets a 'bucket' of tokens (default: 20).\n"
            "Every request to the server costs 1 token.\n"
            "Tokens refill at 2 per second — so normal use never gets blocked.\n"
            "If an attacker floods the server with requests, their bucket empties\n"
            "and all further requests are rejected until tokens refill.\n\n"
            "This prevents a single IP from overwhelming the server."
        )
        tk.Label(explanation, text=explain_text, bg=BG2, fg=TEXT_DIM,
                 font=mono(-1), justify="left").pack(anchor="w", pady=(6, 0))

        # Live status
        tk.Label(f, text="▸ LIVE IP STATUS", bg=BG, fg=ACCENT2,
                 font=mono(0, bold=True)).pack(anchor="w", pady=(8, 4))
        styled_btn(f, "↻ REFRESH STATUS", self._refresh_rate, ACCENT2, 18).pack(anchor="w", pady=(0, 8))
        self._rate_log = TerminalLog(f, height=14)
        self._rate_log.pack(fill="both", expand=True)
        return f

    # ── TAB: AUDIT CHAIN ──────────────────────────────────────────

    def _build_tab_audit(self):
        f = tk.Frame(None, bg=BG, padx=16, pady=12)
        tk.Label(f, text="▸ BLOCKCHAIN AUDIT LOG", bg=BG, fg=ACCENT2,
                 font=mono(0, bold=True)).pack(anchor="w", pady=(0, 4))
        tk.Label(f,
                 text="Every event is SHA-256 chained. Tamper with one block → all subsequent hashes break.",
                 bg=BG, fg=TEXT_DIM, font=mono(-2), wraplength=800).pack(anchor="w", pady=(0, 8))
        bf = tk.Frame(f, bg=BG)
        bf.pack(anchor="w", pady=(0, 8))
        styled_btn(bf, "↻ VERIFY INTEGRITY", self._verify_audit, ACCENT,  20).pack(side="left", padx=(0, 8))
        styled_btn(bf, "⬡ REFRESH BLOCKS",   self._refresh_audit, ACCENT2, 18).pack(side="left")
        self._chain_status = tk.Label(f, text="", bg=BG, fg=ACCENT, font=mono())
        self._chain_status.pack(anchor="w", pady=(0, 6))
        self._audit_log = TerminalLog(f, height=24, fg=ACCENT2)
        self._audit_log.pack(fill="both", expand=True)
        return f

    # ── TAB: CRYPTO KEYS ──────────────────────────────────────────

    def _build_tab_keys(self):
        f = tk.Frame(None, bg=BG, padx=16, pady=12)
        tk.Label(f, text="▸ SERVER CRYPTOGRAPHIC KEYS",
                 bg=BG, fg=ACCENT2, font=mono(0, bold=True)).pack(anchor="w", pady=(0, 4))
        tk.Label(f, text="These are the server's RSA public/private keys. "
                         "A new DH session key is generated per client connection and is not shown here.",
                 bg=BG, fg=TEXT_DIM, font=mono(-2), wraplength=800).pack(anchor="w", pady=(0, 12))

        styled_btn(f, "⬡ LOAD / REFRESH KEYS", self._load_keys, ACCENT, 22).pack(anchor="w", pady=(0, 12))

        def key_block(label, var_name):
            tk.Label(f, text=label, bg=BG, fg=ACCENT2, font=mono(-1, bold=True)).pack(anchor="w", pady=(8, 2))
            row = tk.Frame(f, bg=BG)
            row.pack(fill="x", pady=(0, 6))
            txt = tk.Text(row, bg=BG3, fg=ACCENT, font=("Courier New", 8),
                          relief="flat", height=4, wrap=tk.WORD,
                          highlightthickness=1, highlightbackground=DIM,
                          state="disabled")
            txt.pack(side="left", fill="x", expand=True)
            def copy_fn(t=txt):
                content = t.get("1.0", tk.END).strip()
                f.clipboard_clear()
                f.clipboard_append(content)
                messagebox.showinfo("Copied", "Key copied to clipboard.")
            styled_btn(row, "⎘ COPY", copy_fn, ACCENT2, 6).pack(side="left", padx=(8, 0))
            setattr(self, var_name, txt)

        key_block("RSA PUBLIC KEY  (n, e)", "_key_pub")
        key_block("RSA PRIVATE KEY  (d)  — KEEP SECRET", "_key_priv")
        key_block("CURRENT SESSION DH PUBLIC KEY", "_key_dh")

        return f

    # ══════════════════════════════════════════════════════════════
    #  SERVER ACTIONS
    # ══════════════════════════════════════════════════════════════

    def _start_server(self):
        if self._server and self._server._running:
            return
        self._server = BlackBoxServer()
        self._server.log_callback = lambda msg: self._live_log.append(msg, "info")
        self._server_thread = threading.Thread(target=self._server.start, daemon=True)
        self._server_thread.start()
        time.sleep(0.4)
        self._srv_status.config(text="● SERVER: ONLINE", fg=ACCENT)
        self._live_log.append("Server started on 127.0.0.1:9999", "ok")
        self._live_log.append("DH key exchange: READY", "ok")
        self._live_log.append("Nonce registry: ACTIVE", "ok")
        self._live_log.append("Rate limiter: ACTIVE (capacity=20, refill=2/s)", "ok")
        self._live_log.append("Audit blockchain: ACTIVE", "ok")

    def _stop_server(self):
        if self._server:
            self._server.stop()
            self._server = None
        self._srv_status.config(text="● SERVER: OFFLINE", fg=DANGER)
        self._live_log.append("Server stopped by admin", "warn")

    def _refresh_users(self):
        if not self._server:
            self._users_log.append("Server not running", "error"); return
        users = self._server.db.get_all_users()
        self._users_log.clear()
        self._users_log.append(f"── {len(users)} REGISTERED AGENT(S) ──", "heading")
        for u in users:
            last = datetime.fromtimestamp(u["last_seen"]).strftime("%Y-%m-%d %H:%M") \
                if u.get("last_seen") else "never"
            self._users_log.append(
                f"  ID : {u['user_id'][:24]}...", "dim")
            self._users_log.append(
                f"  NAME : {u['username']:<20}  LAST SEEN : {last}", "info")
            self._users_log.append("  " + "─" * 60, "dim")

    def _refresh_drops(self):
        if not self._server:
            self._drops_log.append("Server not running", "error"); return
        stats = self._server.db.get_drop_stats()
        self._drops_log.clear()
        self._drops_log.append(f"Total drops stored : {stats['total_drops']}", "info")
        self._drops_log.append(f"Pending (unretrieved) : {stats['pending_drops']}", "warn")
        self._drops_log.append(f"Registered users : {stats['users']}", "info")
        # List drops from DB directly
        with self._server.db._lock:
            cur = self._server.db._conn.execute(
                "SELECT drop_id, sender_id, recipient_id, created_at, retrieved, self_destruct "
                "FROM drops ORDER BY created_at DESC LIMIT 30"
            )
            rows = cur.fetchall()
        self._drops_log.append(f"\n── LAST {len(rows)} DROP(S) ──", "heading")
        for r in rows:
            ts = datetime.fromtimestamp(r[3]).strftime("%Y-%m-%d %H:%M:%S")
            status = "RETRIEVED" if r[4] else "PENDING"
            sd = "SELF-DESTRUCT" if r[5] else "PERSISTENT"
            self._drops_log.append(
                f"  [{ts}]  {r[0][:16]}...  {status}  {sd}", "ok" if not r[4] else "dim")

    def _refresh_rate(self):
        if not self._server:
            self._rate_log.append("Server not running", "error"); return
        buckets = self._server.rate_limiter._buckets
        self._rate_log.clear()
        if not buckets:
            self._rate_log.append("No IPs have made requests yet.", "dim")
            return
        self._rate_log.append(
            f"{'IP ADDRESS':<18} {'TOKENS':>8} / {'CAPACITY':>8}  {'STATUS':>10}", "heading")
        for ip, data in buckets.items():
            tokens = round(data["tokens"], 1)
            cap = self._server.rate_limiter._capacity
            status = "OK" if tokens > 2 else "LIMITED"
            color = "ok" if status == "OK" else "error"
            self._rate_log.append(
                f"  {ip:<18} {tokens:>8} / {cap:>8}  {status:>10}", color)

    def _verify_audit(self):
        if not self._server:
            self._chain_status.config(text="⚠ Server not running", fg=WARN); return
        valid, msg = self._server.db.audit.verify_integrity()
        self._chain_status.config(
            text=f"{'✓' if valid else '✗'} {msg}",
            fg=ACCENT if valid else DANGER)
        self._audit_log.append(f"INTEGRITY CHECK: {msg}", "ok" if valid else "error")

    def _refresh_audit(self):
        if not self._server:
            self._audit_log.append("Server not running", "error"); return
        self._audit_log.clear()
        for b in self._server.db.audit.get_recent(40):
            ts = datetime.fromtimestamp(b["timestamp"]).strftime("%H:%M:%S")
            self._audit_log.append(f"[{b['index']:04d}] {ts}  {b['event']}", "info")
            self._audit_log.append(f"         hash={b['hash'][:40]}...", "dim")

    def _load_keys(self):
        if not self._server:
            messagebox.showwarning("BlackBox", "Start the server first to load keys.")
            return
        rsa = self._server.rsa
        dh  = self._server._last_dh if hasattr(self._server, "_last_dh") else None

        def set_text(widget, content):
            widget.config(state="normal")
            widget.delete("1.0", tk.END)
            widget.insert(tk.END, content)
            widget.config(state="disabled")

        set_text(self._key_pub,
                 f"n = {str(rsa.public_key['n'])}\n\ne = {rsa.public_key['e']}")
        set_text(self._key_priv,
                 f"d = {str(rsa._private_key['d'])}")
        set_text(self._key_dh,
                 f"DH Public Key = {str(rsa.public_key['n'])[:80]}...\n(New key generated per client session)")

    def _on_close(self):
        if self._server:
            self._server.stop()
        self.root.destroy()

    def run(self):
        self.root.mainloop()


# ══════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ══════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    def launch_dashboard():
        dash = ServerDashboard()
        dash.run()

    login = AdminLogin(on_success=launch_dashboard)
    login.run()