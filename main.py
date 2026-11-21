"""
SecureComm -- entry point.

A single window with four tabs, one per objective:

    1 Connect      find devices and open a secure call
    2 Voice        the live audio stream
    3 Encryption   the shared key and the cipher
    4 Attack       the man-in-the-middle demo tool

Run:

    python main.py                # device name defaults to this computer's name
    python main.py --name Alice   # choose the name other devices see

Both devices must enter the SAME passphrase (Encryption tab) for the simple
pre-shared scheme. The security functions you implement live in
core/objectives/ -- see TODO.md for the checklist.
"""

import argparse

from core.objectives import connection
from ui.app_window import AppWindow


def main():
    parser = argparse.ArgumentParser(description="SecureComm -- secure LAN voice + MITM demo")
    parser.add_argument("--name", default=connection.suggest_device_name(),
                        help="name other devices see (default: this computer's name)")
    args = parser.parse_args()

    app = AppWindow(args.name)
    app.mainloop()


if __name__ == "__main__":
    main()
