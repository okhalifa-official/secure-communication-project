"""
SecureComm -- entry point.

A single window with four tabs and a live activity-log sidebar:

    Connect      find devices, choose the cipher + key, and open a call
    Voice        the live audio stream
    Encryption   the session key status and key preview
    Attack       the man-in-the-middle demo tool

Run:

    python main.py                # device name defaults to this computer's name
    python main.py --name Alice   # choose the name other devices see

Choose the cipher and key on the Connect tab before calling. For a passphrase
key, both devices must enter the SAME passphrase; leave it blank for a strong
random key the two devices agree over RSA.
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
