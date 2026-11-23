# -*- mode: python ; coding: utf-8 -*-
"""
PyInstaller spec for SecureComm (Windows, single-file SecureComm.exe).

Mirrors packaging/SecureComm.spec (macOS) but produces a onefile, windowed
executable: no COLLECT and no BUNDLE. sounddevice ships its PortAudio DLL in
the _sounddevice_data package, so collect_all pulls it in explicitly.

Build with:  pyinstaller --noconfirm --distpath dist --workpath build packaging/SecureComm_windows.spec
(run from the project root; see packaging/build_windows.ps1)
"""

from PyInstaller.utils.hooks import collect_all

datas, binaries, hiddenimports = [], [], []
for pkg in ("customtkinter", "sounddevice", "_sounddevice_data"):
    d, b, h = collect_all(pkg)
    datas += d
    binaries += b
    hiddenimports += h

# attack_audio.wav is loaded at runtime via Path(__file__).parents[2]/"attack_audio.wav",
# which resolves to the onefile extraction dir (_MEIPASS) -> ship it at ".".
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
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="SecureComm",
    debug=False,
    strip=False,
    upx=False,
    console=False,          # windowed GUI app
    disable_windowed_traceback=False,
    icon=None,
)
