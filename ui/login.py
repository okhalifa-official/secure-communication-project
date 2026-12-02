"""
Network login gate. Shown before the main app: you must be ON the network to
proceed.

  - A legitimate user KNOWS the network password and types it in.
  - The man-in-the-middle does NOT know it, so the normal login refuses them --
    but they can brute-force it from a wordlist and get in that way.

Either way, once you're in you see every device on the network and have the
full app. The only hard secret here is the network password
(sim_network.NETWORK_PASSWORD, hard-coded to "MSA LOVES YOU").
"""

import threading

import customtkinter as ctk

from core.net import sim_network
from ui import components as c
from ui import theme as t


class LoginGate(ctk.CTkFrame):
    """Fills the window until the user joins the network. Calls
    on_success(via_bruteforce: bool) once, on the Tk thread, when they're in."""

    def __init__(self, master, on_success):
        super().__init__(master, fg_color=t.BG)
        self._on_success = on_success
        self._network = sim_network.SimNetwork(sim_network.NETWORK_PASSWORD)
        self._done = False
        self._build()

    def _build(self):
        # center a single card in the window
        self.columnconfigure(0, weight=1)
        self.rowconfigure(0, weight=1)
        self.rowconfigure(2, weight=1)

        card = c.Card(self, width=500)
        card.grid(row=1, column=0)
        card.grid_propagate(False)
        card.columnconfigure(0, weight=1)

        ctk.CTkLabel(card, text="SecureComm", font=t.font(24, "bold"),
                     text_color=t.HEAD).grid(row=0, column=0, sticky="w",
                                             padx=24, pady=(24, 2))
        ctk.CTkLabel(card, text="Join the network to continue.",
                     font=t.font(13), text_color=t.MUTED, anchor="w").grid(
            row=1, column=0, sticky="w", padx=24, pady=(0, 16))

        # ---- legitimate login ----
        c.field_label(card, "Network password").grid(row=2, column=0, sticky="w",
                                                     padx=24)
        self.pw_var = ctk.StringVar(value="")
        self.pw_field = c.KeyField(card, self.pw_var, placeholder="Network password")
        self.pw_field.grid(row=3, column=0, sticky="ew", padx=24, pady=(4, 8))
        # Enter key submits
        for child in self.pw_field.winfo_children():
            if isinstance(child, ctk.CTkEntry):
                child.bind("<Return>", lambda _=None: self._try_login())

        c.primary_button(card, "Enter network", self._try_login).grid(
            row=4, column=0, sticky="ew", padx=24, pady=(0, 6))
        self.msg = ctk.CTkLabel(card, text="", font=t.font(12), text_color=t.RED,
                                anchor="w", justify="left", wraplength=400)
        self.msg.grid(row=5, column=0, sticky="w", padx=24, pady=(0, 14))

        # ---- divider ----
        ctk.CTkFrame(card, fg_color=t.BORDER, height=1).grid(
            row=6, column=0, sticky="ew", padx=24, pady=(0, 14))

        # ---- attacker path ----
        ctk.CTkLabel(card, text="Don't know the password?",
                     font=t.font(13, "bold"), text_color=t.HEAD, anchor="w").grid(
            row=7, column=0, sticky="w", padx=24)
        ctk.CTkLabel(card, text="Then you're not a member of this network — that's the "
                              "man-in-the-middle's position. A MITM can still get in by "
                              "brute-forcing the password from a wordlist (no device IPs "
                              "needed).",
                     font=t.font(11), text_color=t.FAINT, anchor="w", justify="left",
                     wraplength=400).grid(row=8, column=0, sticky="w", padx=24, pady=(2, 8))
        self.brute_btn = c.danger_button(card, "Brute-force the password (enter as MITM)",
                                         self._start_bruteforce)
        self.brute_btn.grid(row=9, column=0, sticky="ew", padx=24, pady=(0, 8))
        self.brute_log = c.LogPanel(card, height=110)
        self.brute_log.grid(row=10, column=0, sticky="ew", padx=24, pady=(0, 24))

        card.configure(height=600)

    # ---------------------------------------------------------- legit login
    def _try_login(self):
        if self._done:
            return
        guess = self.pw_var.get().strip()
        if self._network.attempt_join(guess):
            self._enter(via_bruteforce=False)
        else:
            self.msg.configure(text="Wrong network password. If you're not a member, "
                                    "brute-force it below.")

    # ------------------------------------------------------------ brute force
    def _start_bruteforce(self):
        if self._done:
            return
        self.brute_btn.configure(state="disabled")
        self.brute_log.clear()
        threading.Thread(target=self._bruteforce_worker, daemon=True).start()

    def _bruteforce_worker(self):
        def on_try(candidate, n):
            self.after(0, lambda: self.brute_log.append(f"try #{n}: {candidate!r}"))

        found = sim_network.brute_force_network_password(self._network, on_try=on_try)
        if found is not None:
            self.after(0, lambda: self.brute_log.append(f"✓ cracked: {found!r} — joining…"))
            self.after(500, lambda: self._enter(via_bruteforce=True))
        else:
            self.after(0, lambda: self.brute_log.append("✗ password not in wordlist — "
                                                        "could not join"))
            self.after(0, lambda: self.brute_btn.configure(state="normal"))

    # ------------------------------------------------------------------ enter
    def _enter(self, via_bruteforce):
        if self._done:
            return
        self._done = True
        self._on_success(via_bruteforce)
