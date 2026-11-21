"""
Tab 2 -- Voice (Objective 2). Shows the live call status, the mute control, and
the packet geometry the audio plumbing uses. Reflects the shared CallSession.
"""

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

        # ---- objective steps ----
        steps = c.Card(self)
        steps.grid(row=2, column=0, sticky="ew")
        c.caption(steps, "OBJECTIVE 2 · SEND & RECEIVE VOICE PACKETS", 11, t.FAINT).pack(
            anchor="w", padx=14, pady=(12, 6))
        for code, title, status in (
            ("2a", "Divide live audio into packets", "provided"),
            ("2b", "Send packets in order (A → B)", "provided"),
            ("2c", "Receive packets in the same order", "provided"),
            ("2d", "Turn the packets back into voice", "provided"),
        ):
            c.StepBadge(steps, code, title, status).pack(anchor="w", padx=14, pady=1)
        ctk.CTkLabel(steps, text="All four steps are device-I/O plumbing, provided in "
                                "core/net/audio_io.py. The encrypt/decrypt step between "
                                "capture and the network is Objective 3.",
                     font=t.font(11), text_color=t.FAINT, wraplength=520, justify="left",
                     anchor="w").pack(anchor="w", padx=14, pady=(6, 12))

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
