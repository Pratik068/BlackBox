"""
BlackBox — Client
=================
Run this file to connect to the BlackBox server as a user.
Shows a login/register screen first.
After authentication, the full messaging interface is unlocked.

Usage:
    python run_client.py
"""

import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext, filedialog
import threading
import time
import sys
import os
import base64
import io
from pathlib import Path
from datetime import datetime

# PIL is optional — used for thumbnail previews in the inbox
try:
    from PIL import Image, ImageTk
    _PIL_OK = True
except ImportError:
    _PIL_OK = False

sys.path.insert(0, str(Path(__file__).parent))

from client.client_lib import BlackBoxClient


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
TEXT     = "#c8d0e0"
TEXT_DIM = "#5a6070"
BORDER   = "#1a1a2e"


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


def styled_entry(parent, show=None, width=26):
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
        self.tag_config("message", foreground=TEXT)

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
#  LOGIN / REGISTER SCREEN
# ══════════════════════════════════════════════════════════════════

class LoginScreen:
    def __init__(self, on_success):
        self.on_success = on_success   # called with (client, username)
        self.root = tk.Tk()
        self.root.title("BlackBox — Agent Authentication")
        self.root.configure(bg=BG)
        self.root.geometry("480x560")
        self.root.resizable(False, False)
        self._mode = tk.StringVar(value="login")  # "login" or "register"
        self._client = BlackBoxClient()
        self._build()
        self.root.bind("<Return>", lambda e: self._submit())

    def _build(self):
        r = self.root

        # ASCII logo
        tk.Label(r, text="██████╗ ██╗      █████╗  ██████╗██╗  ██╗",
                 bg=BG, fg=ACCENT, font=("Courier New", 9, "bold")).pack(pady=(22, 0))
        tk.Label(r, text="██╔══██╗██║     ██╔══██╗██╔════╝██║ ██╔╝",
                 bg=BG, fg=ACCENT, font=("Courier New", 9, "bold")).pack()
        tk.Label(r, text="██████╔╝██║     ███████║██║     █████╔╝ ",
                 bg=BG, fg="#00cc66", font=("Courier New", 9, "bold")).pack()
        tk.Label(r, text="██╔══██╗██║     ██╔══██║██║     ██╔═██╗ ",
                 bg=BG, fg="#009944", font=("Courier New", 9, "bold")).pack()
        tk.Label(r, text="██████╔╝███████╗██║  ██║╚██████╗██║  ██╗",
                 bg=BG, fg="#006622", font=("Courier New", 9, "bold")).pack()
        tk.Label(r, text="S E C U R E   D E A D   D R O P   S Y S T E M",
                 bg=BG, fg=TEXT_DIM, font=mono(-1)).pack(pady=(4, 18))

        tk.Frame(r, bg=BORDER, height=1).pack(fill="x", padx=28)

        # Card
        card = tk.Frame(r, bg=BG2, padx=28, pady=22)
        card.pack(fill="x", padx=28, pady=16)

        # Mode toggle
        toggle_frame = tk.Frame(card, bg=BG2)
        toggle_frame.pack(fill="x", pady=(0, 16))

        def make_tab(text, value):
            def select():
                self._mode.set(value)
                self._update_mode()
            return tk.Button(toggle_frame, text=text, command=select,
                             bg=BG3, fg=TEXT_DIM, relief="flat",
                             font=mono(-1, bold=True), cursor="hand2",
                             width=12, pady=5,
                             highlightthickness=1, highlightbackground=DIM)

        self._login_tab    = make_tab("► LOGIN",    "login")
        self._register_tab = make_tab("⬡ REGISTER", "register")
        self._login_tab.pack(side="left", padx=(0, 6))
        self._register_tab.pack(side="left")

        tk.Label(card, text="CODENAME", bg=BG2, fg=TEXT_DIM, font=mono(-2)).pack(anchor="w")
        self._user_entry = styled_entry(card, width=28)
        self._user_entry.pack(anchor="w", pady=(2, 10))

        tk.Label(card, text="PASSPHRASE", bg=BG2, fg=TEXT_DIM, font=mono(-2)).pack(anchor="w")
        self._pass_entry = styled_entry(card, show="●", width=28)
        self._pass_entry.pack(anchor="w", pady=(2, 14))

        self._err_label = tk.Label(card, text="", bg=BG2, fg=DANGER, font=mono(-1))
        self._err_label.pack(anchor="w", pady=(0, 8))

        self._submit_btn = styled_btn(card, "► LOGIN", self._submit, ACCENT, 22)
        self._submit_btn.pack(anchor="w")

        # Connection status
        self._conn_label = tk.Label(r, text="● NOT CONNECTED TO SERVER",
                                    bg=BG, fg=DANGER, font=mono(-2))
        self._conn_label.pack(pady=(8, 4))
        tk.Label(r, text="Make sure run_server.py is running first.",
                 bg=BG, fg=TEXT_DIM, font=mono(-3)).pack()

        self._update_mode()

    def _update_mode(self):
        mode = self._mode.get()
        if mode == "login":
            self._login_tab.config(fg=ACCENT, highlightbackground=ACCENT)
            self._register_tab.config(fg=TEXT_DIM, highlightbackground=DIM)
            self._submit_btn.config(text="► LOGIN")
        else:
            self._register_tab.config(fg=ACCENT, highlightbackground=ACCENT)
            self._login_tab.config(fg=TEXT_DIM, highlightbackground=DIM)
            self._submit_btn.config(text="⬡ REGISTER")

    def _submit(self):
        username = self._user_entry.get().strip()
        password = self._pass_entry.get().strip()
        if not username or not password:
            self._err_label.config(text="✗  Codename and passphrase required")
            return
        if "," in username:
            self._err_label.config(text="✗  Username cannot contain a comma (,)")
            return
        if self._mode.get() == "register" and len(password) < 8:
            self._err_label.config(text="✗  Passphrase must be at least 8 characters")
            return

        self._err_label.config(text="  Connecting to server...", fg=ACCENT2)
        self.root.update()

        def do():
            # Connect
            if not self._client._sock:
                ok = self._client.connect()
                if not ok:
                    self._err_label.config(
                        text="✗  Cannot reach server — is run_server.py running?",
                        fg=DANGER)
                    return
                self.root.after(0, lambda: self._conn_label.config(
                    text="● CONNECTED  |  DH handshake complete", fg=ACCENT))

            if self._mode.get() == "register":
                result = self._client.register(username, password)
                if result.get("status") == "ok":
                    # Auto-login after register
                    result = self._client.login(username, password)
                else:
                    self.root.after(0, lambda: self._err_label.config(
                        text=f"✗  {result.get('message', 'Registration failed')}",
                        fg=DANGER))
                    return
            else:
                result = self._client.login(username, password)

            if result.get("status") == "ok":
                self.root.after(0, lambda: self._launch_main(username))
            else:
                self.root.after(0, lambda: self._err_label.config(
                    text=f"✗  {result.get('message', 'Authentication failed')}",
                    fg=DANGER))

        threading.Thread(target=do, daemon=True).start()

    def _launch_main(self, username):
        self.root.destroy()
        app = ClientApp(self._client, username)
        app.run()

    def run(self):
        self.root.mainloop()


# ══════════════════════════════════════════════════════════════════
#  MAIN CLIENT APP  (shown after login)
# ══════════════════════════════════════════════════════════════════

class ClientApp:
    def __init__(self, client: BlackBoxClient, username: str):
        self.client   = client
        self.username = username
        self.root = tk.Tk()
        self.root.title(f"BlackBox — Agent: {username}")
        self.root.configure(bg=BG)
        self.root.geometry("1050x700")
        self.root.minsize(800, 560)
        self.root.resizable(True, True)

        self._drop_id_cache = []

        self.root.bind("<Control-equal>",       lambda e: _rescale(self.root, +1))
        self.root.bind("<Control-plus>",        lambda e: _rescale(self.root, +1))
        self.root.bind("<Control-KP_Add>",      lambda e: _rescale(self.root, +1))
        self.root.bind("<Control-minus>",       lambda e: _rescale(self.root, -1))
        self.root.bind("<Control-KP_Subtract>", lambda e: _rescale(self.root, -1))

        self._build()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _build(self):
        r = self.root

        # Header
        hdr = tk.Frame(r, bg=BG, pady=10)
        hdr.pack(fill="x", padx=16)
        tk.Label(hdr, text="BLACKBOX  //  SECURE DEAD DROP",
                 bg=BG, fg=ACCENT, font=mono(4, bold=True)).pack(side="left")
        # Status + logout
        right_hdr = tk.Frame(hdr, bg=BG)
        right_hdr.pack(side="right")
        self._status_lbl = tk.Label(
            right_hdr,
            text=f"● AGENT: {self.username.upper()}  |  AES-256 ACTIVE",
            bg=BG, fg=ACCENT2, font=mono(-1))
        self._status_lbl.pack(side="left", padx=(0, 12))
        styled_btn(right_hdr, "⏏ LOGOUT", self._logout, DANGER, 8).pack(side="left")

        tk.Frame(r, bg=BORDER, height=1).pack(fill="x", padx=8)

        # Notebook
        style = ttk.Style(r)
        style.theme_use("default")
        style.configure("C.TNotebook", background=BG, borderwidth=0, tabmargins=0)
        style.configure("C.TNotebook.Tab", background=BG3, foreground=TEXT_DIM,
                        font=mono(-1, bold=True), padding=[14, 6], borderwidth=0)
        style.map("C.TNotebook.Tab",
                  background=[("selected", BG2)], foreground=[("selected", ACCENT)])

        nb = ttk.Notebook(r, style="C.TNotebook")
        nb.pack(fill="both", expand=True, padx=8, pady=6)

        nb.add(self._build_tab_drop(),  text=" ✦ DEAD DROP ")
        nb.add(self._build_tab_inbox(), text=" ▼ INBOX ")
        nb.add(self._build_tab_keys(),  text=" 🔑 MY KEYS ")

    # ── TAB: DEAD DROP ────────────────────────────────────────────

    def _build_tab_drop(self):
        f = tk.Frame(None, bg=BG)

        left = tk.Frame(f, bg=BG, width=360)
        left.pack(side="left", fill="y", padx=20, pady=16)
        left.pack_propagate(False)

        right = tk.Frame(f, bg=BG)
        right.pack(side="left", fill="both", expand=True, pady=16, padx=(0, 20))

        tk.Label(left, text="▸ COMPOSE DEAD DROP",
                 bg=BG, fg=ACCENT2, font=mono(0, bold=True)).pack(anchor="w", pady=(0, 10))

        tk.Label(left, text="TARGET CODENAME(S)  —  separate multiple with commas",
                 bg=BG, fg=TEXT_DIM, font=mono(-2)).pack(anchor="w")
        tk.Label(left, text="e.g.  alice , bob , charlie   |   blank = open drop",
                 bg=BG, fg="#3a4a3a", font=mono(-3)).pack(anchor="w")
        self._drop_recipient = styled_entry(left, width=28)
        self._drop_recipient.pack(anchor="w", pady=(2, 8))

        self._self_destruct_var = tk.BooleanVar(value=True)
        tk.Checkbutton(left, text="SELF-DESTRUCT AFTER RETRIEVAL",
                       variable=self._self_destruct_var,
                       bg=BG, fg=WARN, activebackground=BG, activeforeground=WARN,
                       selectcolor=BG3, font=mono(-2), cursor="hand2").pack(anchor="w", pady=(0, 8))

        tk.Label(left, text="MESSAGE BODY",
                 bg=BG, fg=TEXT_DIM, font=mono(-2)).pack(anchor="w")
        self._drop_body = tk.Text(
            left, bg=BG3, fg=ACCENT, insertbackground=ACCENT,
            relief="flat", font=mono(-1), width=32, height=7,
            highlightthickness=1, highlightcolor=ACCENT,
            highlightbackground=DIM, wrap=tk.WORD)
        self._drop_body.pack(anchor="w", pady=(2, 8))

        # ── Image attachment section ──────────────────────────────
        tk.Label(left, text="ATTACH IMAGES  (max 2 — PNG / JPG / GIF / BMP / WEBP)",
                 bg=BG, fg=TEXT_DIM, font=mono(-2)).pack(anchor="w")

        self._image_paths = []          # list of file paths, max 2
        self._image_labels = []         # list of Label widgets showing filenames

        img_btn_row = tk.Frame(left, bg=BG)
        img_btn_row.pack(anchor="w", pady=(2, 4))
        styled_btn(img_btn_row, "⊕ ADD IMAGE", self._add_image, ACCENT2, 12).pack(side="left", padx=(0,6))
        styled_btn(img_btn_row, "⊘ CLEAR ALL", self._clear_images, DANGER, 10).pack(side="left")

        # Thumbnails panel
        self._thumb_frame = tk.Frame(left, bg=BG2,
                                     highlightthickness=1, highlightbackground=DIM)
        self._thumb_frame.pack(fill="x", pady=(2, 8))
        self._no_img_lbl = tk.Label(self._thumb_frame,
                                    text="  No images attached",
                                    bg=BG2, fg=TEXT_DIM, font=mono(-3))
        self._no_img_lbl.pack(anchor="w", padx=6, pady=4)
        # Keep references so GC doesn't kill PhotoImage objects
        self._thumb_refs = []

        styled_btn(left, "⬆ ENCRYPT & DEPOSIT", self._deposit_drop, ACCENT, 22).pack(anchor="w", pady=4)

        tk.Frame(left, bg=BORDER, height=1).pack(fill="x", pady=10)

        tk.Label(left, text="▸ ENCRYPTION STATUS",
                 bg=BG, fg=ACCENT2, font=mono(0, bold=True)).pack(anchor="w", pady=(0, 4))
        tk.Label(left,
                 text="AES-256-CBC + HMAC-SHA256\nImages: AES-encrypted per-file\nDH Forward Secrecy: ENABLED",
                 bg=BG, fg=TEXT_DIM, font=mono(-2), justify="left").pack(anchor="w")

        tk.Label(right, text="▸ TRANSMISSION LOG",
                 bg=BG, fg=ACCENT2, font=mono(0, bold=True)).pack(anchor="w", pady=(0, 6))
        self._drop_log = TerminalLog(right, height=30)
        self._drop_log.pack(fill="both", expand=True)

        return f

    # ── Image helpers ─────────────────────────────────────────────

    def _add_image(self):
        if len(self._image_paths) >= 2:
            messagebox.showwarning("BlackBox", "Maximum 2 images per drop.")
            return
        path = filedialog.askopenfilename(
            title="Select image to attach",
            filetypes=[
                ("Image files", "*.png *.jpg *.jpeg *.gif *.bmp *.webp"),
                ("All files", "*.*")
            ]
        )
        if not path:
            return
        # Size check — warn if over 5MB
        size_mb = os.path.getsize(path) / (1024 * 1024)
        if size_mb > 5:
            messagebox.showwarning("BlackBox", f"Image is {size_mb:.1f} MB. Large images may be slow to encrypt/send.")
        self._image_paths.append(path)
        self._update_thumb_panel()

    def _clear_images(self):
        self._image_paths = []
        self._update_thumb_panel()

    def _update_thumb_panel(self):
        # Clear existing widgets
        for w in self._thumb_frame.winfo_children():
            w.destroy()
        self._thumb_refs = []

        if not self._image_paths:
            tk.Label(self._thumb_frame, text="  No images attached",
                     bg=BG2, fg=TEXT_DIM, font=mono(-3)).pack(anchor="w", padx=6, pady=4)
            return

        for i, path in enumerate(self._image_paths):
            row = tk.Frame(self._thumb_frame, bg=BG2)
            row.pack(fill="x", padx=6, pady=3)

            if _PIL_OK:
                try:
                    img = Image.open(path)
                    img.thumbnail((48, 48))
                    photo = ImageTk.PhotoImage(img)
                    self._thumb_refs.append(photo)
                    tk.Label(row, image=photo, bg=BG2).pack(side="left", padx=(0, 6))
                except Exception:
                    pass

            fname = os.path.basename(path)
            size_kb = os.path.getsize(path) // 1024
            tk.Label(row, text=f"[{i+1}] {fname}  ({size_kb} KB)",
                     bg=BG2, fg=ACCENT, font=mono(-2),
                     anchor="w").pack(side="left", fill="x", expand=True)

            def remove(p=path):
                if p in self._image_paths:
                    self._image_paths.remove(p)
                self._update_thumb_panel()

            tk.Button(row, text="✕", command=remove,
                      bg=BG2, fg=DANGER, relief="flat",
                      font=mono(-2, bold=True), cursor="hand2",
                      highlightthickness=0).pack(side="right")

    # ── TAB: INBOX ────────────────────────────────────────────────

    def _build_tab_inbox(self):
        f = tk.Frame(None, bg=BG)

        left = tk.Frame(f, bg=BG, width=360)
        left.pack(side="left", fill="y", padx=20, pady=16)
        left.pack_propagate(False)

        right = tk.Frame(f, bg=BG)
        right.pack(side="left", fill="both", expand=True, pady=16, padx=(0, 20))

        tk.Label(left, text="▸ PENDING DEAD DROPS",
                 bg=BG, fg=ACCENT2, font=mono(0, bold=True)).pack(anchor="w", pady=(0, 8))

        lf = tk.Frame(left, bg=BG2, highlightthickness=1, highlightbackground=DIM)
        lf.pack(fill="both", expand=True, pady=(0, 8))
        self._drops_listbox = tk.Listbox(
            lf, bg=BG2, fg=ACCENT, selectbackground=DIM,
            selectforeground=ACCENT2, font=mono(-1), relief="flat",
            activestyle="none", cursor="hand2")
        self._drops_listbox.pack(fill="both", expand=True)

        br = tk.Frame(left, bg=BG)
        br.pack(fill="x", pady=4)
        styled_btn(br, "↻ REFRESH",  self._refresh_drops,    ACCENT2, 12).pack(side="left", padx=(0, 6))
        styled_btn(br, "⬇ RETRIEVE", self._retrieve_selected, ACCENT,  12).pack(side="left")

        tk.Frame(left, bg=BORDER, height=1).pack(fill="x", pady=10)

        tk.Label(left, text="RETRIEVE BY DROP ID",
                 bg=BG, fg=TEXT_DIM, font=mono(-2)).pack(anchor="w")
        idf = tk.Frame(left, bg=BG)
        idf.pack(anchor="w", pady=4)
        self._manual_drop_id = styled_entry(idf, width=22)
        self._manual_drop_id.pack(side="left", padx=(0, 6))
        styled_btn(idf, "GET", self._retrieve_manual, WARN, 4).pack(side="left")

        tk.Label(right, text="▸ DECRYPTED MESSAGE",
                 bg=BG, fg=ACCENT2, font=mono(0, bold=True)).pack(anchor="w", pady=(0, 6))
        self._inbox_log = TerminalLog(right, height=30, fg=TEXT)
        self._inbox_log.pack(fill="both", expand=True)

        return f

    # ── TAB: MY KEYS ──────────────────────────────────────────────

    def _build_tab_keys(self):
        f = tk.Frame(None, bg=BG, padx=20, pady=16)

        tk.Label(f, text="▸ YOUR CRYPTOGRAPHIC IDENTITY",
                 bg=BG, fg=ACCENT2, font=mono(0, bold=True)).pack(anchor="w", pady=(0, 4))
        tk.Label(f,
                 text="These keys are generated fresh every time you connect. "
                      "The RSA key pair identifies you. The DH session key encrypts all traffic.",
                 bg=BG, fg=TEXT_DIM, font=mono(-2), wraplength=800).pack(anchor="w", pady=(0, 14))

        def key_block(label, getter, copy_label="⎘ COPY"):
            tk.Label(f, text=label, bg=BG, fg=ACCENT2,
                     font=mono(-1, bold=True)).pack(anchor="w", pady=(8, 2))
            row = tk.Frame(f, bg=BG)
            row.pack(fill="x", pady=(0, 6))
            txt = tk.Text(row, bg=BG3, fg=ACCENT, font=("Courier New", 8),
                          relief="flat", height=3, wrap=tk.WORD,
                          highlightthickness=1, highlightbackground=DIM,
                          state="normal")
            content = getter()
            txt.insert("1.0", content)
            txt.config(state="disabled")
            txt.pack(side="left", fill="x", expand=True)

            def copy_fn(t=txt):
                c = t.get("1.0", tk.END).strip()
                f.clipboard_clear()
                f.clipboard_append(c)
                messagebox.showinfo("Copied", "Key copied to clipboard.")

            styled_btn(row, copy_label, copy_fn, ACCENT2, 6).pack(side="left", padx=(8, 0))

        rsa = self.client.rsa
        key_block(
            "RSA PUBLIC KEY  (share this with others to receive encrypted messages)",
            lambda: f"n = {str(rsa.public_key['n'])}\ne = {rsa.public_key['e']}"
        )
        key_block(
            "RSA PRIVATE KEY  (NEVER share this — used to decrypt messages for you)",
            lambda: f"d = {str(rsa._private_key['d'])}"
        )
        key_block(
            "SESSION AES KEY  (derived from DH handshake — unique per connection)",
            lambda: self.client._aes._enc_key.hex() if self.client._aes else "Not yet established"
        )
        key_block(
            "SESSION HMAC KEY  (derived from AES key — used for message authentication)",
            lambda: self.client._aes._mac_key.hex() if self.client._aes else "Not yet established"
        )

        return f

    # ══════════════════════════════════════════════════════════════
    #  ACTIONS
    # ══════════════════════════════════════════════════════════════

    def _run_in_thread(self, fn, *args):
        threading.Thread(target=fn, args=args, daemon=True).start()

    def _deposit_drop(self):
        message         = self._drop_body.get("1.0", tk.END).strip()
        recipient_field = self._drop_recipient.get().strip()
        self_destruct   = self._self_destruct_var.get()
        image_paths     = list(self._image_paths)   # snapshot

        if not message and not image_paths:
            messagebox.showwarning("BlackBox", "Message body is empty and no images attached.")
            return

        def do():
            if message:
                self._drop_log.append(f"Encrypting {len(message)} bytes of text...", "info")
            if image_paths:
                self._drop_log.append(f"Encrypting {len(image_paths)} image(s)...", "info")
            self._drop_log.append("AES-256-CBC + HMAC-SHA256 applied...", "dim")
            result = self.client.drop_message(
                message, recipient_field, self_destruct, image_paths=image_paths
            )
            if result.get("status") == "ok":
                drop_ids = result.get("drop_ids", [])
                self._drop_log.append(result.get("message", "Drop stored"), "ok")
                for did in drop_ids:
                    self._drop_log.append(f"  DROP ID: {did}", "info")
                self._drop_log.append(
                    f"Self-destruct: {'ENABLED' if self_destruct else 'DISABLED'}",
                    "warn" if self_destruct else "dim")
                self._drop_log.append("All content AES-encrypted at rest in DB", "dim")
                # Clear images after successful send
                self.root.after(0, self._clear_images)
            else:
                self._drop_log.append(f"FAILED: {result.get('message')}", "error")

        self._run_in_thread(do)

    def _refresh_drops(self):
        def do():
            result = self.client.list_drops()
            drops  = result.get("drops", [])
            self._drops_listbox.delete(0, tk.END)
            self._drop_id_cache = []
            if drops:
                for d in drops:
                    ts = datetime.fromtimestamp(d["created_at"]).strftime("%m/%d %H:%M")
                    self._drops_listbox.insert(tk.END, f"  [{ts}]  {d['drop_id'][:14]}...")
                    self._drop_id_cache.append(d["drop_id"])
                self._inbox_log.append(f"{len(drops)} pending drop(s) found", "ok")
            else:
                self._inbox_log.append("No pending drops", "dim")

        self._run_in_thread(do)

    def _retrieve_selected(self):
        sel = self._drops_listbox.curselection()
        if not sel:
            messagebox.showwarning("BlackBox", "Select a drop from the list")
            return
        self._run_in_thread(self._do_retrieve, self._drop_id_cache[sel[0]])

    def _retrieve_manual(self):
        did = self._manual_drop_id.get().strip()
        if did:
            self._run_in_thread(self._do_retrieve, did)

    def _do_retrieve(self, drop_id):
        self._inbox_log.append(f"Retrieving {drop_id[:16]}...", "info")
        result = self.client.retrieve_drop(drop_id)
        if result.get("status") == "ok":
            self._inbox_log.append("══════ DECRYPTED MESSAGE ══════", "heading")
            text = result.get("decrypted_message", "")
            if text:
                self._inbox_log.append(text, "message")
            images_b64 = result.get("images", [])
            if images_b64:
                self._inbox_log.append(f"{len(images_b64)} encrypted image(s) decrypted:", "info")
                self._show_decrypted_images(images_b64, drop_id)
            elif not text:
                self._inbox_log.append("[empty drop]", "dim")
            self._inbox_log.append("══════════════════════════════", "heading")
            self._inbox_log.append(f"Drop {drop_id[:16]}... destroyed after retrieval", "warn")
        else:
            self._inbox_log.append(f"RETRIEVE FAILED: {result.get('message')}", "error")

    def _show_decrypted_images(self, images_b64: list, drop_id: str):
        """Open a popup window showing the decrypted images with save option."""
        win = tk.Toplevel(self.root)
        win.title(f"BlackBox — Decrypted Images [{drop_id[:10]}...]")
        win.configure(bg=BG)
        win.geometry("600x500")
        win.resizable(True, True)

        tk.Label(win, text=f"▸ DECRYPTED IMAGES  ({len(images_b64)} file(s))",
                 bg=BG, fg=ACCENT2, font=mono(0, bold=True)).pack(pady=(12, 6), padx=16, anchor="w")
        tk.Label(win, text="These images were AES-256 encrypted at rest. Save before closing.",
                 bg=BG, fg=TEXT_DIM, font=mono(-2)).pack(padx=16, anchor="w", pady=(0, 8))

        canvas_frame = tk.Frame(win, bg=BG)
        canvas_frame.pack(fill="both", expand=True, padx=16)

        # Keep references
        win._photo_refs = []

        for i, b64_str in enumerate(images_b64):
            img_bytes = base64.b64decode(b64_str)
            frame = tk.Frame(canvas_frame, bg=BG2,
                             highlightthickness=1, highlightbackground=DIM)
            frame.pack(fill="x", pady=6)

            header = tk.Frame(frame, bg=BG2)
            header.pack(fill="x", padx=8, pady=4)
            tk.Label(header, text=f"IMAGE {i+1}  ({len(img_bytes)//1024} KB)",
                     bg=BG2, fg=ACCENT, font=mono(-1, bold=True)).pack(side="left")

            # Save button — save raw bytes, ask for filename
            def save_img(data=img_bytes, idx=i):
                save_path = filedialog.asksaveasfilename(
                    title=f"Save image {idx+1}",
                    defaultextension=".png",
                    filetypes=[("PNG", "*.png"), ("JPEG", "*.jpg"),
                               ("All files", "*.*")]
                )
                if save_path:
                    with open(save_path, "wb") as sf:
                        sf.write(data)
                    messagebox.showinfo("Saved", f"Image saved to:\n{save_path}")

            styled_btn(header, "⬇ SAVE", save_img, ACCENT2, 8).pack(side="right")

            if _PIL_OK:
                try:
                    img = Image.open(io.BytesIO(img_bytes))
                    # Scale to fit width ~560px
                    max_w = 560
                    if img.width > max_w:
                        ratio = max_w / img.width
                        img = img.resize((max_w, int(img.height * ratio)), Image.LANCZOS)
                    photo = ImageTk.PhotoImage(img)
                    win._photo_refs.append(photo)
                    tk.Label(frame, image=photo, bg=BG2).pack(pady=(0, 6))
                except Exception as e:
                    tk.Label(frame, text=f"[Preview unavailable: {e}]",
                             bg=BG2, fg=WARN, font=mono(-2)).pack(pady=6)
            else:
                tk.Label(frame,
                         text=f"[Install Pillow for preview: pip install Pillow]\nImage ready to save.",
                         bg=BG2, fg=WARN, font=mono(-2)).pack(pady=6)

        tk.Button(win, text="✕ CLOSE", command=win.destroy,
                  bg=BG3, fg=DANGER, relief="flat",
                  font=mono(-1, bold=True), cursor="hand2",
                  pady=4).pack(pady=10)

    def _logout(self):
        if messagebox.askyesno("BlackBox", "Disconnect and return to login screen?"):
            self.client.disconnect()
            self.root.destroy()
            login = LoginScreen(on_success=None)
            login.run()

    def _on_close(self):
        self.client.disconnect()
        self.root.destroy()

    def run(self):
        self.root.mainloop()


# ══════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ══════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    login = LoginScreen(on_success=None)
    login.run()