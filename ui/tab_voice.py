"""
Voice tab. Shows the live call status, the mute control, and the packet
geometry the audio plumbing uses. Reflects the shared CallSession.
"""

import os
from tkinter import filedialog

import customtkinter as ctk

from core import session as S
from core.objectives import voice
from ui import components as c
from ui import theme as t


class VoiceTab(ctk.CTkFrame):
    def __init__(self, master, session):
        super().__init__(master, fg_color="transparent")
        self.s = session
        self._build()

    def _build(self):
        self.columnconfigure(0, weight=1)

        # ---- live call card ----
        call = c.Card(self)
        call.grid(row=0, column=0, sticky="ew", pady=(12, 10))
        call.columnconfigure(0, weight=1)
        c.caption(call, "LIVE CALL", 11, t.FAINT).grid(row=0, column=0, sticky="w",
                                                       padx=14, pady=(12, 4))
        self.call_label = ctk.CTkLabel(call, text="No active call.", font=t.font(15, "bold"),
                                       text_color=t.HEAD, anchor="w")
        self.call_label.grid(row=1, column=0, sticky="w", padx=14, pady=(0, 2))
        self.sub_label = ctk.CTkLabel(call, text="Start a call from the Connect tab.",
                                      font=t.font(12), text_color=t.MUTED, anchor="w")
        self.sub_label.grid(row=2, column=0, sticky="w", padx=14, pady=(0, 10))
        self.mute = ctk.CTkSwitch(call, text="Microphone on", command=self._toggle_mute,
                                  font=t.font(12), progress_color=t.GREEN, text_color=t.TEXT)
        self.mute.select()
        self.mute.grid(row=3, column=0, sticky="w", padx=14, pady=(0, 14))

        # ---- packet geometry ----
        info = c.Card(self)
        info.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        c.caption(info, "VOICE PACKET FORMAT", 11, t.FAINT).pack(anchor="w", padx=14, pady=(12, 6))
        rows = (
            ("Codec", "16-bit PCM, mono"),
            ("Sample rate", f"{voice.SAMPLE_RATE:,} Hz"),
            ("Packet length", f"{voice.PACKET_MS} ms"),
            ("Payload / packet", f"{voice.PAYLOAD_BYTES} bytes PCM"),
            ("Packet header", "4-byte sequence number (ordering + replay check)"),
            ("Transport", "UDP (late / duplicate packets dropped)"),
        )
        for k, v in rows:
            line = ctk.CTkFrame(info, fg_color="transparent")
            line.pack(fill="x", padx=14, pady=1)
            ctk.CTkLabel(line, text=k, font=t.font(12, "bold"), text_color=t.MUTED,
                         width=150, anchor="w").pack(side="left")
            ctk.CTkLabel(line, text=v, font=t.mono(12), text_color=t.TEXT,
                         anchor="w", justify="left").pack(side="left")
        ctk.CTkFrame(info, fg_color="transparent", height=8).pack()

        # ---- voice changer (SeedVC) ----
        self._ref_path = None
        vc = c.Card(self)
        vc.grid(row=2, column=0, sticky="ew", pady=(0, 10))
        vc.columnconfigure(0, weight=1)
        c.caption(vc, "VOICE CHANGER — AI CLONE (SeedVC)", 11, t.FAINT).grid(
            row=0, column=0, sticky="w", padx=14, pady=(12, 4))
        ctk.CTkLabel(
            vc, text="Speak normally and the other side hears your words in a cloned voice.\n"
                     "Pick a short reference .wav of the target voice, then arm the changer.",
            font=t.font(12), text_color=t.MUTED, anchor="w", justify="left",
            wraplength=500).grid(row=1, column=0, sticky="w", padx=14, pady=(0, 8))

        self.ref_label = ctk.CTkLabel(vc, text="No reference voice chosen.",
                                      font=t.mono(11), text_color=t.FAINT, anchor="w")
        self.ref_label.grid(row=2, column=0, sticky="w", padx=14, pady=(0, 4))
        c.ghost_button(vc, "Choose reference voice (.wav)", self._choose_reference).grid(
            row=3, column=0, sticky="ew", padx=14, pady=(0, 8))

        self.vc_toggle = ctk.CTkSwitch(vc, text="Clone my voice", command=self._toggle_clone,
                                       font=t.font(12), progress_color=t.RED,
                                       text_color=t.TEXT)
        self.vc_toggle.grid(row=4, column=0, sticky="w", padx=14, pady=(0, 6))
        self.vc_status = ctk.CTkLabel(vc, text="", font=t.font(11), text_color=t.FAINT,
                                      anchor="w", justify="left", wraplength=500)
        self.vc_status.grid(row=5, column=0, sticky="w", padx=14, pady=(0, 12))

        ok, reason = self.s.voice_clone_available()
        self._vc_available = ok
        if not ok:
            self.vc_toggle.configure(state="disabled")
            self.vc_status.configure(text=reason, text_color=t.AMBER)

    # ---- voice changer handlers ----
    def _choose_reference(self):
        path = filedialog.askopenfilename(
            title="Choose the voice to clone (.wav recommended)",
            filetypes=[("Audio", "*.wav *.mp3 *.flac *.ogg"), ("All files", "*")])
        if not path:
            return
        self._ref_path = path
        self.ref_label.configure(text=f"reference: {os.path.basename(path)}",
                                 text_color=t.TEXT)

    def _toggle_clone(self):
        if not self.vc_toggle.get():
            self.s.stop_voice_clone()
            self.vc_status.configure(text="Voice changer off — using your real microphone.",
                                     text_color=t.FAINT)
            return
        if not self._ref_path:
            self.vc_toggle.deselect()
            self.vc_status.configure(text="Choose a reference voice first.", text_color=t.AMBER)
            return
        ok = self.s.start_voice_clone(self._ref_path)
        if ok:
            where = ("Live now." if self.s.state == S.IN_CALL
                     else "Armed — takes effect on your next call.")
            self.vc_status.configure(
                text=f"Cloning {os.path.basename(self._ref_path)} (model warming up). {where}",
                text_color=t.GREEN)
        else:
            self.vc_toggle.deselect()
            reason = getattr(self.s.cloner, "last_error", None) or "could not start voice changer"
            self.vc_status.configure(text=reason, text_color=t.RED)

    def _toggle_mute(self):
        # switch ON  = mic on  = not muted
        self.s.set_muted(not bool(self.mute.get()))
        self.mute.configure(text="Microphone on" if self.mute.get() else "Muted")

    def refresh(self):
        in_call = self.s.state == S.IN_CALL
        self.mute.configure(state="normal" if in_call else "disabled")
        if in_call:
            self.call_label.configure(text="\U0001F7E2  In call", text_color=t.GREEN)
            self.sub_label.configure(text="Audio is streaming. Use headphones to avoid echo.")
        elif self.s.state in (S.CONNECTING, S.OUTGOING):
            self.call_label.configure(text="Connecting…", text_color=t.AMBER)
            self.sub_label.configure(text="Handshake and key exchange in progress.")
        else:
            self.call_label.configure(text="No active call.", text_color=t.HEAD)
            self.sub_label.configure(text="Start a call from the Connect tab.")
