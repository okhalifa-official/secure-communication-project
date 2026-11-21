"""
Tab 1 -- Connect (Objective 1). Name this device, become visible, see who else
is on the network, and open / answer a call. Drives the shared CallSession.
"""

import customtkinter as ctk

from core import session as S
from ui import components as c
from ui import theme as t


class ConnectTab(ctk.CTkFrame):
    def __init__(self, master, session):
        super().__init__(master, fg_color="transparent")
        self.s = session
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

        # ---- objective steps ----
        steps = c.Card(self)
        steps.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        c.caption(steps, "OBJECTIVE 1 · CONNECT TWO DEVICES", 11, t.FAINT).pack(
            anchor="w", padx=14, pady=(12, 6))
        for code, title, status in (
            ("1a", "Get / set IP and name this device", "provided"),
            ("1b", "Open a port on both devices", "provided"),
            ("1c", "Find devices on the LAN / connect by IP", "provided"),
            ("1d", "Handshake", "todo"),
        ):
            c.StepBadge(steps, code, title, status).pack(anchor="w", padx=14, pady=1)
        ctk.CTkFrame(steps, fg_color="transparent", height=6).pack()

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

        self.status = ctk.CTkLabel(self, text="Enter a key in the Encryption tab, then "
                                             "turn on “Ready to pair”.",
                                   font=t.font(12), text_color=t.MUTED, anchor="w",
                                   justify="left", wraplength=520)
        self.status.grid(row=5, column=0, sticky="ew", pady=(4, 10))

    # -------------------------------------------------------------- actions
    def _toggle_ready(self):
        self.s.set_ready(bool(self.ready.get()))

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
        if self.s.ready and not self.ready.get():
            self.ready.select()
        elif not self.s.ready and self.ready.get():
            self.ready.deselect()


def _set_enabled(btn, on, fg, text_color):
    if on:
        btn.configure(state="normal", fg_color=fg, text_color=text_color)
    else:
        btn.configure(state="disabled", fg_color=t.FIELD_HI, text_color=t.FAINT)
