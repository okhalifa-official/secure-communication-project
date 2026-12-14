# -*- mode: python ; coding: utf-8 -*-
"""
PyInstaller spec for SecureComm (macOS .app).

Key point vs a bare `pyinstaller main.py`: the BUNDLE below sets
NSMicrophoneUsageDescription and a proper reverse-DNS bundle id. Without the
usage description macOS denies microphone access to the packaged app and the
mic callback receives silence -- so the call connects but no voice is heard.

Build with:  pyinstaller --noconfirm packaging/SecureComm.spec
(run from the project root; see packaging/build_macos.sh)
"""

from PyInstaller.utils.hooks import collect_all

datas, binaries, hiddenimports = [], [], []
# scapy: needed by the Wi-Fi WPA2 cracker (ui/tab_wifi -> core.objectives.wifi_crack)
# and the ARP MITM. It is imported eagerly via the Wi-Fi tab, so it must be bundled
# or the frozen app would fail to import it at launch.
# zeroconf: Bonjour/mDNS discovery (core/net/bonjour.py) so the iOS/iPad endpoints
# and the Mac app can see each other. It uses dynamic imports, so collect it whole.
for pkg in ("customtkinter", "sounddevice", "scapy", "zeroconf"):
    d, b, h = collect_all(pkg)
    datas += d
    binaries += b
    hiddenimports += h

# attack_audio.wav is loaded at runtime via Path(__file__).parents[2]/"attack_audio.wav",
# which resolves to the bundle's _MEIPASS root -> ship it at ".".
datas += [("../attack_audio.wav", ".")]

a = Analysis(
    ["../main.py"],
    pathex=[".."],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz, a.scripts, [],
    exclude_binaries=True,
    name="SecureComm",
    console=False,          # windowed GUI app
    disable_windowed_traceback=False,
    argv_emulation=False,
)
coll = COLLECT(exe, a.binaries, a.datas, name="SecureComm")

app = BUNDLE(
    coll,
    name="SecureComm.app",
    icon=None,
    bundle_identifier="com.securecomm.app",
    info_plist={
        "CFBundleName": "SecureComm",
        "CFBundleDisplayName": "SecureComm",
        "CFBundleShortVersionString": "1.0.0",
        "CFBundleVersion": "1.0.0",
        "NSHighResolutionCapable": True,
        # THE fix: without this key macOS never grants the mic and capture is silent.
        "NSMicrophoneUsageDescription":
            "SecureComm uses the microphone to send your voice during a secure call.",
        # Harmless on the receiving side; present for completeness.
        "NSLocalNetworkUsageDescription":
            "SecureComm finds and connects to other devices on your local network.",
    },
)
