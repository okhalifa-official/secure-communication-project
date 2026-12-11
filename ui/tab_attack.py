"""
Attack tab. The man-in-the-middle tool: advertise under a chosen name, relay a
victim's call to a real target, and listen / alter / spoof it. Drives its own
AttackSession. Use only on your own calls, on your own network -- this is a
teaching tool.
"""

import threading

import customtkinter as ctk

from core.attack_session import ALTER, LISTEN, OFF, RELAY, SPOOF
from ui import components as c
from ui import theme as t

_MODE_LABELS = {
    "Off": OFF,
    "Listen": LISTEN,
    "Transparent": RELAY,
    "Alter": ALTER,
    "Spoof": SPOOF,
}
_MODE_BACK = {v: k for k, v in _MODE_LABELS.items()}


class AttackTab(ctk.CTkScrollableFrame):
    def __init__(self, master, attack):
        super().__init__(master, fg_color="transparent")
        self.a = attack
        self._build()

    def _build(self):
        self.columnconfigure(0, weight=1)
        self._menu_values = []
        self._peer_by_display = {}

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

        # ---- mode ----
        mode = c.Card(self)
        mode.grid(row=2, column=0, sticky="ew", pady=(0, 10))
        c.caption(mode, "INTERCEPTION MODE", 11, t.FAINT).pack(anchor="w", padx=14, pady=(12, 6))
        self.seg = ctk.CTkSegmentedButton(
            mode, values=list(_MODE_LABELS.keys()), command=self._set_mode,
            fg_color=t.FIELD, selected_color=t.RED, selected_hover_color=t.RED_HI,
            unselected_color=t.FIELD, unselected_hover_color=t.FIELD_HI,
            text_color=t.TEXT)
        self.seg.set("Off")
        self.seg.pack(fill="x", padx=14, pady=(0, 6))
        ctk.CTkLabel(
            mode,
            text=("Off — forward untouched: the recipient hears the real sender, you "
                  "can't read it.\n"
                  "Listen — passively decrypt a copy and play it. Needs the call key: "
                  "brute-force a weak one, type it above, or arm key-spoof.\n"
                  "Transparent — active relay; the recipient still hears the real "
                  "sender. Arm key-spoof below to also read the call (without it, "
                  "same as Off).\n"
                  "Alter / Spoof — change or replace the audio with the Attacker key. "
                  "The recipient hears it only if that key is the real call key."),
            font=t.font(11), text_color=t.FAINT, wraplength=500, justify="left",
            anchor="w").pack(anchor="w", padx=14, pady=(0, 6))
        self.arm_spoof = ctk.CTkSwitch(mode, text="Arm key-spoof before relay",
                                       command=self._toggle_arm_spoof, font=t.font(12),
                                       progress_color=t.RED, text_color=t.TEXT)
        self.arm_spoof.pack(anchor="w", padx=14, pady=(0, 10))
        acts = ctk.CTkFrame(mode, fg_color="transparent")
        acts.pack(fill="x", padx=14, pady=(0, 12))
        acts.columnconfigure((0, 1), weight=1)
        c.ghost_button(acts, "Terminate call", self.a.run_terminate_call
                       ).grid(row=0, column=0, columnspan=2, sticky="ew", pady=3)
        c.ghost_button(acts, "Brute force key", self.a.run_brute_force
                       ).grid(row=1, column=0, columnspan=2, sticky="ew", pady=3)

        # ---- REAL ARP man-in-the-middle (needs sudo + scapy) ----
        real = c.Card(self)
        real.grid(row=3, column=0, sticky="ew", pady=(0, 10))
        real.columnconfigure((1, 3), weight=1)
        c.caption(real, "REAL INTERCEPTION — ARP POISONING (needs sudo)", 11, t.FAINT).grid(
            row=0, column=0, columnspan=4, sticky="w", padx=14, pady=(12, 6))
        c.field_label(real, "Between").grid(row=1, column=0, sticky="w", padx=(14, 4), pady=(0, 2))
        self.victim_a = ctk.CTkOptionMenu(real, values=["—"], width=150,
                                          fg_color=t.FIELD, button_color=t.RED,
                                          button_hover_color=t.RED_HI, text_color=t.TEXT)
        self.victim_a.grid(row=1, column=1, sticky="ew", padx=4, pady=(0, 2))
        c.field_label(real, "and").grid(row=1, column=2, sticky="w", padx=4, pady=(0, 2))
        self.victim_b = ctk.CTkOptionMenu(real, values=["—"], width=150,
                                          fg_color=t.FIELD, button_color=t.RED,
                                          button_hover_color=t.RED_HI, text_color=t.TEXT)
        self.victim_b.grid(row=1, column=3, sticky="ew", padx=(4, 14), pady=(0, 2))
        c.ghost_button(real, "Scan network", self.a.scan_network).grid(
            row=1, column=4, sticky="ew", padx=(4, 14), pady=(0, 2))
        self.mitm_btn = c.danger_button(real, "Poison & intercept", self._toggle_mitm)
        self.mitm_btn.grid(row=2, column=0, columnspan=4, sticky="ew", padx=14, pady=(8, 4))
        self.mitm_status = ctk.CTkLabel(real, text="", font=t.font(11), text_color=t.FAINT,
                                        anchor="w", justify="left", wraplength=500)
        self.mitm_status.grid(row=3, column=0, columnspan=4, sticky="w", padx=14, pady=(0, 12))

        # ---- targets ----
        tgt = c.Card(self)
        tgt.grid(row=4, column=0, sticky="nsew", pady=(0, 10))
        tgt.columnconfigure(0, weight=1)
        tgt.rowconfigure(1, weight=1)
        c.heading(tgt, "Forward victims to — real target").grid(
            row=0, column=0, sticky="w", padx=14, pady=(12, 6))
        self.targets = c.DeviceList(
            tgt, on_select=self._pick_target, accent=t.RED, height=300,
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

    def _pick_target(self, pid):
        peer = next((p for p in self.a.peers() if p["id"] == pid), None)
        self.a.set_target(peer)

    def _toggle_mitm(self):
        if self.a.real_mitm_running():
            self.a.stop_real_mitm()
            return
        a = self._peer_by_display.get(self.victim_a.get())
        b = self._peer_by_display.get(self.victim_b.get())
        if a is None or b is None:
            self.a.log("pick two devices to intercept between"); return
        # MAC resolution can block for a moment -> run off the UI thread
        threading.Thread(target=lambda: self.a.start_real_mitm(a["ip"], b["ip"]),
                         daemon=True).start()

    # -------------------------------------------------------------- events
    def on_log(self, line):
        self.log.append(line)

    def on_key_found(self, word):
        # `word` is the cracked passphrase (str). Fill the Attacker key field with
        # it; its trace re-derives the same key, ready for listen/alter/spoof.
        if word:
            self.key_var.set(word)
            self.log.append(f"recovered passphrase: {word!r} — auto-filled 'Attacker key'")
        else:
            self.log.append("recovered a key with no matching wordlist passphrase")

    # -------------------------------------------------------------- refresh
    def refresh(self):
        peers = self.a.peers()
        self.targets.update_peers(peers)
        if self.targets.selected is None:
            self.a.set_target(None)
        note = ""
        if self.a.mode != OFF and self.a.intercepted:
            note = f"   |   decoded with key: {self.a.decoded_ok}"
        self.stats.configure(text=f"packets intercepted: {self.a.intercepted}{note}")
        self._refresh_mitm(peers)

    def _refresh_mitm(self, peers):
        # keep the two victim dropdowns in sync with discovered devices
        self._peer_by_display = {f"{p['name']} ({p['ip']})": p for p in peers}
        # also offer any host found by a raw network scan (no app required) that
        # isn't already represented by an app peer's IP
        known_ips = {p["ip"] for p in self._peer_by_display.values()}
        for h in self.a.scanned_hosts:
            if h["ip"] in known_ips:
                continue
            self._peer_by_display[f"{h['ip']}  ({h['mac']})"] = {"ip": h["ip"]}
        values = list(self._peer_by_display.keys()) or ["—"]
        if values != self._menu_values:
            self._menu_values = values
            for menu in (self.victim_a, self.victim_b):
                cur = menu.get()
                menu.configure(values=values)
                if cur not in values:
                    menu.set(values[0])

        running = self.a.real_mitm_running()
        ready = self.a.real_mitm_readiness()
        if running:
            self.mitm_btn.configure(text="Stop intercept", state="normal", fg_color=t.RED)
            self.mitm_status.configure(text="REAL ARP MITM running — capturing traffic. "
                                            "Use “Brute force key” on a weak key.",
                                       text_color=t.RED)
        elif ready == "ready":
            self.mitm_btn.configure(text="Poison & intercept", state="normal", fg_color=t.RED)
            self.mitm_status.configure(text="Ready. Pick the two devices in the call and "
                                            "start. Real ARP poisoning on your own LAN.",
                                       text_color=t.FAINT)
        else:
            self.mitm_btn.configure(text="Poison & intercept", state="disabled",
                                    fg_color=t.FIELD_HI)
            self.mitm_status.configure(text=ready, text_color=t.AMBER)
