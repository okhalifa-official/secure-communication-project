"""
Connect tab. Name this device, choose the cipher + key to use BEFORE you call,
become visible, see who else is on the network, and open / answer a call.
Drives the shared CallSession.
"""

import hashlib

import customtkinter as ctk

from core import session as S
from core.objectives import crypto
from ui import components as c
from ui import theme as t


class ConnectTab(ctk.CTkFrame):
    def __init__(self, master, session, key_var):
        super().__init__(master, fg_color="transparent")
        self.s = session
        self.key_var = key_var
        self._build()

    def _build(self):
        self.columnconfigure(0, weight=1)
        self.rowconfigure(2, weight=1)

        # ---- identity card ----
        ident = c.Card(self)
        ident.grid(row=0, column=0, sticky="ew", pady=(12, 10))
        ident.columnconfigure(1, weight=1)

        c.field_label(ident, "Device name").grid(row=0, column=0, sticky="w",
                                                 padx=14, pady=(14, 0))
        self.name_var = ctk.StringVar(value=self.s.name)
        self.name_var.trace_add("write", lambda *_: self.s.set_name(self.name_var.get()))
        ctk.CTkEntry(ident, textvariable=self.name_var, font=t.font(13), height=36,
                     fg_color=t.FIELD, border_color=t.BORDER, text_color=t.TEXT
                     ).grid(row=0, column=1, sticky="ew", padx=(10, 14), pady=(14, 0))

        c.field_label(ident, "This device IP").grid(row=1, column=0, sticky="w",
                                                    padx=14, pady=(10, 0))
        ctk.CTkLabel(ident, text=self.s.local_ip(), font=t.mono(12), text_color=t.TEXT,
                     anchor="w").grid(row=1, column=1, sticky="w", padx=(10, 14), pady=(10, 0))

        self.ready = ctk.CTkSwitch(ident, text="Ready to pair (visible on the network)",
                                   command=self._toggle_ready, font=t.font(12),
                                   progress_color=t.GREEN, text_color=t.TEXT)
        self.ready.grid(row=2, column=0, columnspan=2, sticky="w", padx=14, pady=(12, 14))

        # ---- cipher + key (chosen before the call) ----
        enc = c.Card(self)
        enc.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        enc.columnconfigure(0, weight=1)
        c.caption(enc, "ENCRYPTION — SET THIS BEFORE YOU CONNECT", 11, t.FAINT).grid(
            row=0, column=0, sticky="w", padx=14, pady=(12, 6))

        c.field_label(enc, "Cipher").grid(row=1, column=0, sticky="w", padx=14)
        self.algo_seg = ctk.CTkSegmentedButton(
            enc, values=["AES", "DES"], command=self._set_algo,
            fg_color=t.FIELD, selected_color=t.ACCENT, selected_hover_color=t.ACCENT_HI,
            unselected_color=t.FIELD, unselected_hover_color=t.FIELD_HI,
            text_color=t.TEXT)
        self.algo_seg.set(self.s.algorithm)
        self.algo_seg.grid(row=2, column=0, sticky="ew", padx=14, pady=(2, 8))

        c.field_label(enc, "Key (passphrase)").grid(row=3, column=0, sticky="w", padx=14)
        c.KeyField(enc, self.key_var, placeholder="e.g.  river-otter-2025").grid(
            row=4, column=0, sticky="ew", padx=14, pady=(2, 6))
        # keep the preview live as the user types / switches cipher
        self.key_var.trace_add("write", lambda *_: self._update_preview())

        ctk.CTkLabel(
            enc,
            text=("Type a passphrase like entering a password — e.g. “river-otter-2025”. "
                  "Both devices must enter the SAME passphrase (it's hashed to the cipher's "
                  "key size: AES 16 bytes, DES 8). A short or common phrase is the WEAK key "
                  "the attacker can brute-force. Leave it BLANK for a strong random key — the "
                  "two devices still agree on it automatically over RSA, so they don't need "
                  "to match."),
            font=t.font(11), text_color=t.FAINT, wraplength=430, justify="left",
            anchor="w").grid(row=5, column=0, sticky="w", padx=14, pady=(0, 6))

        self.preview = ctk.CTkLabel(enc, text="", font=t.mono(11), text_color=t.MUTED,
                                    anchor="w", justify="left", wraplength=430)
        self.preview.grid(row=6, column=0, sticky="w", padx=14, pady=(0, 12))
        self._update_preview()

        # ---- devices card ----
        dev = c.Card(self)
        dev.grid(row=2, column=0, sticky="nsew")
        dev.columnconfigure(0, weight=1)
        dev.rowconfigure(1, weight=1)
        c.caption(dev, "DEVICES ON THE NETWORK", 11, t.FAINT).grid(
            row=0, column=0, sticky="w", padx=14, pady=(12, 6))
        self.devices = c.DeviceList(
            dev, on_select=lambda _: None, on_activate=lambda _: self._connect(),
            accent=t.ACCENT,
            empty_text="No devices yet.\nOpen SecureComm on another device\nand turn on “Ready to pair”.")
        self.devices.grid(row=1, column=0, sticky="nsew", padx=10, pady=(0, 8))

        # ---- incoming request banner (hidden until needed) ----
        self.banner = c.Card(self, fg_color=t.MINT_SOFT, border_color=t.GREEN)
        self.banner.columnconfigure(0, weight=1)
        self.banner_label = ctk.CTkLabel(self.banner, text="", font=t.font(13, "bold"),
                                         text_color=t.HEAD, anchor="w", justify="left")
        self.banner_label.grid(row=0, column=0, sticky="w", padx=14, pady=12)
        bbtns = ctk.CTkFrame(self.banner, fg_color="transparent")
        bbtns.grid(row=0, column=1, padx=(0, 10), pady=8)
        c.danger_button(bbtns, "Decline", self.s.decline_incoming, width=86).pack(side="left", padx=4)
        c.success_button(bbtns, "Accept", self.s.accept_incoming, width=86).pack(side="left", padx=4)

        # ---- call controls ----
        controls = ctk.CTkFrame(self, fg_color="transparent")
        controls.grid(row=4, column=0, sticky="ew", pady=(10, 6))
        controls.columnconfigure((0, 1), weight=1)
        self.connect_btn = c.primary_button(controls, "Connect", self._connect)
        self.connect_btn.grid(row=0, column=0, sticky="ew", padx=(0, 5))
        self.hangup_btn = c.danger_button(controls, "Hang up", self.s.hang_up)
        self.hangup_btn.grid(row=0, column=1, sticky="ew", padx=(5, 0))

        self.status = ctk.CTkLabel(self, text="Pick a cipher and key above, turn on "
                                             "“Ready to pair”, then select a device.",
                                   font=t.font(12), text_color=t.MUTED, anchor="w",
                                   justify="left", wraplength=430)
        self.status.grid(row=5, column=0, sticky="ew", pady=(4, 10))

    # -------------------------------------------------------------- actions
    def _toggle_ready(self):
        self.s.set_ready(bool(self.ready.get()))

    def _set_algo(self, name):
        self.s.set_algorithm(name)
        self._update_preview()

    def _update_preview(self):
        algo = self.s.algorithm
        phrase = self.key_var.get() or None
        try:
            if phrase is None:
                length = crypto.ALGO_KEYLEN[algo]
                self.preview.configure(
                    text=f"→ strong random {algo} key · {length} bytes · freshly minted "
                         f"per call (agreed over RSA; devices need not match)",
                    text_color=t.GREEN)
                return
            k = crypto.generate_key(phrase, algo)
        except NotImplementedError:
            self.preview.configure(text="generate_key() not implemented yet.",
                                   text_color=t.AMBER)
            return
        fp = hashlib.sha256(k).hexdigest()[:16]
        self.preview.configure(
            text=f"→ weak {algo} key · {len(k)} bytes · {k.hex()}\n   fingerprint {fp} "
                 f"· the OTHER device must type the same phrase",
            text_color=t.AMBER)

    def _connect(self):
        pid = self.devices.selected
        peer = next((p for p in self.s.peers() if p["id"] == pid), None)
        if peer is not None:
            self.s.connect(peer)

    # -------------------------------------------------------------- events
    def on_status(self, text):
        self.status.configure(text=text)

    def on_incoming(self, info):
        self.banner_label.configure(text=f"\U0001F4DE  {info['name']} ({info['ip']})\n"
                                        f"wants to start a secure call.")
        self.banner.grid(row=3, column=0, sticky="ew", pady=(0, 8))

    def on_request_closed(self):
        self.banner.grid_remove()

    # -------------------------------------------------------------- refresh
    def refresh(self):
        self.devices.update_peers(self.s.peers())
        state = self.s.state
        idle = state == S.IDLE
        has_sel = self.devices.selected is not None
        _set_enabled(self.connect_btn, idle and has_sel, t.ACCENT, t.HEAD)
        busy = state in (S.OUTGOING, S.CONNECTING, S.IN_CALL)
        _set_enabled(self.hangup_btn, busy, t.RED, "#FFFFFF")
        self.hangup_btn.configure(text="Cancel" if state == S.OUTGOING else "Hang up")
        # cipher + key are locked once a call is being set up / is live
        shown = self.s.algorithm if idle else crypto.get_algorithm()
        if self.algo_seg.get() != shown:
            self.algo_seg.set(shown)
        self.algo_seg.configure(state="normal" if idle else "disabled")
        if self.s.ready and not self.ready.get():
            self.ready.select()
        elif not self.s.ready and self.ready.get():
            self.ready.deselect()


def _set_enabled(btn, on, fg, text_color):
    if on:
        btn.configure(state="normal", fg_color=fg, text_color=text_color)
    else:
        btn.configure(state="disabled", fg_color=t.FIELD_HI, text_color=t.FAINT)
