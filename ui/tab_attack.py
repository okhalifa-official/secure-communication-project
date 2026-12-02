"""
Tab 4 -- Attack (Objective 4). The man-in-the-middle tool: advertise under a
chosen name, relay a victim's call to a real target, and listen / alter / spoof
it. Drives its own AttackSession. Use only on your own calls, on your own
network -- this is a teaching tool.
"""

import threading

import customtkinter as ctk

from core.attack_session import ALTER, LISTEN, OFF, RELAY, SPOOF
from ui import components as c
from ui import theme as t

_MODE_LABELS = {
    "Off": OFF,
    "Listen": LISTEN,
    "Transparent (real voice)": RELAY,
    "Alter": ALTER,
    "Spoof": SPOOF,
}
_MODE_BACK = {v: k for k, v in _MODE_LABELS.items()}


class AttackTab(ctk.CTkFrame):
    def __init__(self, master, attack):
        super().__init__(master, fg_color="transparent")
        self.a = attack
        self._build()

    def _build(self):
        self.columnconfigure(0, weight=1)
        self.rowconfigure(4, weight=1)

        warn = ctk.CTkLabel(self, text="⚠  Man-in-the-middle demo — use only on "
                                      "your own calls, on your own network.",
                            font=t.font(12, "bold"), text_color=t.RED, anchor="w",
                            justify="left", wraplength=520)
        warn.grid(row=0, column=0, sticky="ew", pady=(12, 8))

        # ---- config card ----
        cfg = c.Card(self)
        cfg.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        cfg.columnconfigure(1, weight=1)
        c.field_label(cfg, "Appear as").grid(row=0, column=0, sticky="w", padx=14, pady=(14, 0))
        self.name_var = ctk.StringVar(value=self.a.spoof_name)
        self.name_var.trace_add("write", lambda *_: self.a.set_spoof_name(self.name_var.get()))
        ctk.CTkEntry(cfg, textvariable=self.name_var, font=t.font(13), height=36,
                     fg_color=t.FIELD, border_color=t.BORDER, text_color=t.TEXT
                     ).grid(row=0, column=1, sticky="ew", padx=(10, 14), pady=(14, 0))

        c.field_label(cfg, "Attacker key").grid(row=1, column=0, sticky="w", padx=14, pady=(10, 0))
        self.key_var = ctk.StringVar(value="")
        self.key_var.trace_add("write", lambda *_: self.a.set_attacker_key(self.key_var.get()))
        kf = c.KeyField(cfg, self.key_var, placeholder="Key to try (listen / alter / spoof)")
        kf.grid(row=1, column=1, sticky="ew", padx=(10, 14), pady=(10, 0))

        self.advertise = ctk.CTkSwitch(cfg, text="Advertise on the network",
                                       command=self._toggle_adv, font=t.font(12),
                                       progress_color=t.RED, text_color=t.TEXT)
        self.advertise.grid(row=2, column=0, columnspan=2, sticky="w", padx=14, pady=(12, 14))

        # ---- network crack (join gate) ----
        net = c.Card(self)
        net.grid(row=2, column=0, sticky="ew", pady=(0, 10))
        net.columnconfigure(1, weight=1)
        c.caption(net, "NETWORK ACCESS", 11, t.FAINT).grid(
            row=0, column=0, columnspan=3, sticky="w", padx=14, pady=(12, 6))
        c.field_label(net, "Network password").grid(row=1, column=0, sticky="w", padx=14)
        self.netpw_var = ctk.StringVar(value="")
        self.netpw_var.trace_add("write", lambda *_: self.a.set_network_password(self.netpw_var.get()))
        ctk.CTkEntry(net, textvariable=self.netpw_var, font=t.font(13), height=36,
                     fg_color=t.FIELD, border_color=t.BORDER, text_color=t.TEXT,
                     placeholder_text="leave blank to try the default"
                     ).grid(row=1, column=1, sticky="ew", padx=(10, 10))
        self.crack_btn = c.ghost_button(net, "Join network (brute force)",
                                        self._crack_network)
        self.crack_btn.grid(row=1, column=2, sticky="e", padx=(0, 14))
        self.joined_label = ctk.CTkLabel(net, text="not joined", font=t.font(12, "bold"),
                                         text_color=t.RED, anchor="w")
        self.joined_label.grid(row=2, column=0, columnspan=3, sticky="w", padx=14, pady=(8, 0))
        ctk.CTkLabel(net, text="The attacker cannot relay a victim until it joins the "
                               "network (cracks the password) — every victim is refused "
                               "until then.",
                     font=t.font(11), text_color=t.FAINT, wraplength=500, justify="left",
                     anchor="w").grid(row=3, column=0, columnspan=3, sticky="w",
                                       padx=14, pady=(2, 14))

        # ---- mode ----
        mode = c.Card(self)
        mode.grid(row=3, column=0, sticky="ew", pady=(0, 10))
        c.caption(mode, "INTERCEPTION MODE", 11, t.FAINT).pack(anchor="w", padx=14, pady=(12, 6))
        self.seg = ctk.CTkSegmentedButton(
            mode, values=list(_MODE_LABELS.keys()), command=self._set_mode,
            fg_color=t.FIELD, selected_color=t.RED, selected_hover_color=t.RED_HI,
            unselected_color=t.FIELD, unselected_hover_color=t.FIELD_HI,
            text_color=t.TEXT)
        self.seg.set("Off")
        self.seg.pack(fill="x", padx=14, pady=(0, 6))
        ctk.CTkLabel(mode, text="Off: relay untouched · Listen: decrypt a copy (passive) "
                               "· Transparent: real relayed voice once key-spoof keys "
                               "exist (arm it below) · Alter: tamper (4e) · Spoof: "
                               "replace (4b). Right key → real voice; wrong key → noise.",
                     font=t.font(11), text_color=t.FAINT, wraplength=500, justify="left",
                     anchor="w").pack(anchor="w", padx=14, pady=(0, 6))
        self.arm_spoof = ctk.CTkSwitch(mode, text="Arm key-spoof before relay (4g)",
                                       command=self._toggle_arm_spoof, font=t.font(12),
                                       progress_color=t.RED, text_color=t.TEXT)
        self.arm_spoof.pack(anchor="w", padx=14, pady=(0, 10))
        acts = ctk.CTkFrame(mode, fg_color="transparent")
        acts.pack(fill="x", padx=14, pady=(0, 12))
        acts.columnconfigure((0, 1), weight=1)
        c.ghost_button(acts, "Terminate receiver (4c)", self.a.run_terminate_receiver
                       ).grid(row=0, column=0, sticky="ew", padx=(0, 4), pady=3)
        c.ghost_button(acts, "Terminate sender (4d)", self.a.run_terminate_sender
                       ).grid(row=0, column=1, sticky="ew", padx=(4, 0), pady=3)
        c.ghost_button(acts, "Brute force key (4f)", self.a.run_brute_force
                       ).grid(row=1, column=0, sticky="ew", padx=(0, 4), pady=3)
        c.ghost_button(acts, "Spoof key (4g)", self.a.run_key_spoof
                       ).grid(row=1, column=1, sticky="ew", padx=(4, 0), pady=3)

        # ---- targets ----
        tgt = c.Card(self)
        tgt.grid(row=4, column=0, sticky="nsew", pady=(0, 10))
        tgt.columnconfigure(0, weight=1)
        tgt.rowconfigure(1, weight=1)
        c.caption(tgt, "FORWARD VICTIMS TO — REAL TARGET", 11, t.FAINT).grid(
            row=0, column=0, sticky="w", padx=14, pady=(12, 6))
        self.targets = c.DeviceList(
            tgt, on_select=self._pick_target, accent=t.RED, height=140,
            empty_text="No devices seen yet.\nStart a call elsewhere and\nturn on "
                       "“Ready to pair”.")
        self.targets.grid(row=1, column=0, sticky="nsew", padx=10, pady=(0, 8))

        # ---- stats + log ----
        self.stats = ctk.CTkLabel(self, text="packets intercepted: 0", font=t.mono(11),
                                  text_color=t.MUTED, anchor="w")
        self.stats.grid(row=5, column=0, sticky="ew", pady=(0, 4))
        self.log = c.LogPanel(self, height=120)
        self.log.grid(row=6, column=0, sticky="ew", pady=(0, 10))

    # -------------------------------------------------------------- actions
    def _toggle_adv(self):
        self.a.set_advertising(bool(self.advertise.get()))

    def _set_mode(self, label):
        self.a.set_mode(_MODE_LABELS[label])

    def _toggle_arm_spoof(self):
        self.a.arm_key_spoof(bool(self.arm_spoof.get()))

    def _crack_network(self):
        # crack_network() iterates a wordlist and must not block the UI thread;
        # progress/result arrive through the usual session.events log stream.
        # Disable the button while the crack is in-flight so a double-click can't
        # spawn two daemon threads; re-enable it from the worker's finally,
        # scheduled back onto the UI thread via after().
        self.crack_btn.configure(state="disabled")

        def worker():
            try:
                self.a.crack_network()
            finally:
                self.after(0, lambda: self.crack_btn.configure(state="normal"))

        threading.Thread(target=worker, daemon=True).start()

    def _pick_target(self, pid):
        peer = next((p for p in self.a.peers() if p["id"] == pid), None)
        self.a.set_target(peer)

    # -------------------------------------------------------------- events
    def on_log(self, line):
        self.log.append(line)

    def on_key_found(self, key):
        try:
            text = key.decode("utf-8")
            self.key_var.set(text)
        except (UnicodeDecodeError, AttributeError):
            self.log.append(f"recovered key (hex): {key.hex()}")

    # -------------------------------------------------------------- refresh
    def refresh(self):
        self.targets.update_peers(self.a.peers())
        if self.targets.selected is None:
            self.a.set_target(None)
        note = ""
        if self.a.mode != OFF and self.a.intercepted:
            note = f"   |   decoded with key: {self.a.decoded_ok}"
        self.stats.configure(text=f"packets intercepted: {self.a.intercepted}{note}")
        if self.a.joined:
            self.joined_label.configure(text="joined ✓", text_color=t.GREEN)
        else:
            self.joined_label.configure(text="not joined", text_color=t.RED)
