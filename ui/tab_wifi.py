"""
Wi-Fi tab. Loads a captured WPA2 4-way handshake (.pcap), pick the target
network, pick a wordlist, and dictionary-attack the Wi-Fi passphrase with
live progress. Self-contained -- no controller object, like the login gate.

Authorized / educational use ONLY, against your own hotspot.
"""

import os
import threading
import tkinter.filedialog as filedialog

import customtkinter as ctk

from core.objectives import wifi_crack
from ui import components as c
from ui import theme as t


class WifiTab(ctk.CTkScrollableFrame):
    def __init__(self, master):
        super().__init__(master, fg_color="transparent")
        self._pcap_path = None
        self._handshakes = []     # every network found in the capture
        self._handshake = None    # the one the user picked
        self._wordlist_path = None
        self._stop_flag = False
        self._cracking = False
        self._net_by_display = {}
        self._build()

    # ------------------------------------------------------------- layout
    def _build(self):
        self.columnconfigure(0, weight=1)

        warn = ctk.CTkLabel(
            self,
            text="⚠  WPA2 handshake cracker -- use only on your own hotspot, "
                 "in an authorized lab.",
            font=t.font(12, "bold"), text_color=t.RED, anchor="w",
            justify="left", wraplength=520)
        warn.grid(row=0, column=0, sticky="ew", pady=(12, 8))

        # ---- step 1: capture ----
        cap = c.Card(self)
        cap.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        cap.columnconfigure(0, weight=1)
        c.caption(cap, "STEP 1 -- CAPTURE", 11, t.FAINT).grid(
            row=0, column=0, sticky="w", padx=14, pady=(14, 6))
        c.ghost_button(cap, "Choose capture (.pcap)", self._choose_pcap).grid(
            row=1, column=0, sticky="ew", padx=14, pady=(0, 6))
        self.pcap_label = ctk.CTkLabel(cap, text="No capture loaded.", font=t.font(12),
                                       text_color=t.MUTED, anchor="w", justify="left",
                                       wraplength=500)
        self.pcap_label.grid(row=2, column=0, sticky="w", padx=14, pady=(0, 6))
        self.net_menu = ctk.CTkOptionMenu(cap, values=["—"], command=self._select_network,
                                          fg_color=t.FIELD, button_color=t.RED,
                                          button_hover_color=t.RED_HI, text_color=t.TEXT)
        self.net_menu.grid(row=3, column=0, sticky="ew", padx=14, pady=(0, 14))

        # ---- step 2: wordlist ----
        wl = c.Card(self)
        wl.grid(row=2, column=0, sticky="ew", pady=(0, 10))
        wl.columnconfigure(0, weight=1)
        c.caption(wl, "STEP 2 -- WORDLIST", 11, t.FAINT).grid(
            row=0, column=0, sticky="w", padx=14, pady=(14, 6))
        c.ghost_button(wl, "Choose wordlist", self._choose_wordlist).grid(
            row=1, column=0, sticky="ew", padx=14, pady=(0, 6))
        self.wordlist_label = ctk.CTkLabel(wl, text="No wordlist chosen.", font=t.font(12),
                                           text_color=t.MUTED, anchor="w", justify="left",
                                           wraplength=500)
        self.wordlist_label.grid(row=2, column=0, sticky="w", padx=14, pady=(0, 14))

        # ---- step 3: crack ----
        crk = c.Card(self)
        crk.grid(row=3, column=0, sticky="ew", pady=(0, 10))
        crk.columnconfigure((0, 1), weight=1)
        c.caption(crk, "STEP 3 -- CRACK", 11, t.FAINT).grid(
            row=0, column=0, columnspan=2, sticky="w", padx=14, pady=(14, 6))
        self.crack_btn = c.danger_button(crk, "Crack", self._start_crack)
        self.crack_btn.grid(row=1, column=0, sticky="ew", padx=(14, 4), pady=(0, 6))
        self.stop_btn = c.ghost_button(crk, "Stop", self._stop_crack)
        self.stop_btn.grid(row=1, column=1, sticky="ew", padx=(4, 14), pady=(0, 6))
        self.progress_label = ctk.CTkLabel(crk, text="idle", font=t.mono(12),
                                           text_color=t.MUTED, anchor="w")
        self.progress_label.grid(row=2, column=0, columnspan=2, sticky="ew",
                                 padx=14, pady=(0, 6))
        self.log = c.LogPanel(crk, height=160)
        self.log.grid(row=3, column=0, columnspan=2, sticky="ew", padx=14, pady=(0, 14))

    # ------------------------------------------------------------- step 1
    def _choose_pcap(self):
        path = filedialog.askopenfilename(
            title="Choose the captured handshake (.pcap)",
            filetypes=[("Captures", "*.pcap *.pcapng *.cap"), ("All", "*")])
        if not path:
            return
        self._pcap_path = path
        self._handshakes = []
        self._handshake = None
        self.pcap_label.configure(text=f"Reading {os.path.basename(path)} ...",
                                  text_color=t.MUTED)
        self.net_menu.configure(values=["—"])
        self.net_menu.set("—")
        threading.Thread(target=self._load_pcap_worker, args=(path,), daemon=True).start()

    def _load_pcap_worker(self, path):
        try:
            hss = wifi_crack.all_handshakes(path)
        except Exception as e:
            self.after(0, lambda: self._on_pcap_error(str(e)))
            return
        self.after(0, lambda: self._on_pcap_loaded(path, hss))

    def _on_pcap_error(self, err):
        self.pcap_label.configure(text=f"Could not read capture: {err}", text_color=t.RED)

    def _on_pcap_loaded(self, path, hss):
        if not hss:
            self.pcap_label.configure(
                text="No complete 4-way handshake found in this capture. "
                     "You need both EAPOL message 1 (from the AP) and message 2 "
                     "(from the client) -- re-capture while a device reconnects "
                     "on the hotspot's channel.",
                text_color=t.AMBER)
            return
        self._handshakes = hss
        self._net_by_display = {}
        values = []
        for h in hss:
            display = f"{h['ssid']} ({h['bssid']})"
            self._net_by_display[display] = h
            values.append(display)
        self.net_menu.configure(values=values)
        self.net_menu.set(values[0])
        self._handshake = self._net_by_display[values[0]]
        self.pcap_label.configure(
            text=f"Loaded {os.path.basename(path)} -- found {len(hss)} network(s). "
                 "Pick your target network above.",
            text_color=t.GREEN)
        self.log.append(f"Found {len(hss)} network(s) with a complete handshake.")

    def _select_network(self, display):
        hs = self._net_by_display.get(display)
        if hs is not None:
            self._handshake = hs
            self.log.append(f"Target set: '{hs['ssid']}' ({hs['bssid']}).")

    # ------------------------------------------------------------- step 2
    def _choose_wordlist(self):
        path = filedialog.askopenfilename(
            title="Choose a password wordlist",
            filetypes=[("Wordlists", "*.txt *.lst"), ("All", "*")])
        if not path:
            return
        self._wordlist_path = path
        self.wordlist_label.configure(text=os.path.basename(path), text_color=t.MUTED)

    # ------------------------------------------------------------- step 3
    def _start_crack(self):
        if self._cracking:
            return
        if not self._handshake:
            self.log.append("Choose a capture with a complete handshake first.")
            return
        if not self._wordlist_path:
            self.log.append("Choose a wordlist first.")
            return
        self._stop_flag = False
        self._cracking = True
        self.crack_btn.configure(state="disabled")
        self.progress_label.configure(text="starting ...", text_color=t.MUTED)
        hs = self._handshake
        self.log.append(f"Cracking '{hs['ssid']}' with {os.path.basename(self._wordlist_path)} ...")
        threading.Thread(target=self._crack_worker, daemon=True).start()

    def _stop_crack(self):
        self._stop_flag = True

    def _should_stop(self):
        return self._stop_flag

    def _crack_worker(self):
        def progress_cb(tried, speed, last):
            self.after(0, lambda: self.progress_label.configure(
                text=f"tried {tried:,} · {speed}/s · last: {last}", text_color=t.MUTED))

        try:
            result = wifi_crack.crack(self._handshake, self._wordlist_path,
                                      progress_cb=progress_cb,
                                      should_stop=self._should_stop)
        except Exception as e:
            self.after(0, lambda: self._on_crack_error(str(e)))
            return
        self.after(0, lambda: self._on_crack_done(result))

    def _on_crack_error(self, err):
        self._cracking = False
        self.crack_btn.configure(state="normal")
        self.progress_label.configure(text=f"error: {err}", text_color=t.RED)
        self.log.append(f"Error while cracking: {err}")

    def _on_crack_done(self, result):
        self._cracking = False
        self.crack_btn.configure(state="normal")
        if result["found"]:
            pw = result["password"]
            self.progress_label.configure(
                text=f"KEY FOUND: {pw}  (after {result['tried']:,} candidates)",
                text_color=t.GREEN)
            self.log.append(f"KEY FOUND: {pw!r}  (after {result['tried']:,} candidates)")
        elif result["stopped"]:
            self.progress_label.configure(
                text=f"stopped after {result['tried']:,} candidates", text_color=t.AMBER)
            self.log.append(f"Stopped after {result['tried']:,} candidates.")
        else:
            self.progress_label.configure(
                text=f"not found ({result['tried']:,} tried)", text_color=t.AMBER)
            self.log.append(
                f"Not in this wordlist (expected for a strong password). "
                f"Tried {result['tried']:,} candidates.")
