"""
Voice cloning / voice-changer (SeedVC) -- optional, graceful-degradation add-on.

This turns your live microphone into *someone else's* voice in real time: you
speak, and the person on the other end of the call hears the SAME words in the
voice sampled from a short reference .wav. It is the "AI voice clone" step of the
MITM scenario, here wired as a caller-side voice changer so it is easy to demo on
one machine (your mic -> cloned voice -> the normal encrypted voice link).

How it works (nothing heavy lives in THIS process):
    The actual model (Seed-VC: a DiT voice-conversion net + content encoder +
    vocoder, ~1.5 GB, Metal/MPS accelerated) is far too heavy to share this app's
    interpreter, and needs its own dependencies. So it runs as a SEPARATE
    subprocess in its own virtualenv ("ai-venv"), exactly as the reference project
    does. We launch:

        ai-venv/bin/python  seed-vc/live_vc.py  --reference VOICE.wav --emit \
            --steps N --block B --out-sr 16000 --frame-bytes 640

    `--emit` makes live_vc.py read the attacker's/your mic, convert it block by
    block, and write raw little-endian int16 PCM frames (640 bytes = one 20 ms
    frame at 16 kHz, matching core.net.audio_io) to its stdout. We read those
    frames off a background thread into a small bounded queue; the audio link
    pulls one per outgoing packet via `next_frame()`.

Because it is a subprocess over a byte pipe, NONE of the AI dependencies touch
this app. If the AI stack is not present, `available()` returns (False, reason),
the Voice tab shows that reason and disables the toggle, and the rest of the app
is completely unaffected -- it always launches.

Authorized / educational use only, on your own calls.
"""

from __future__ import annotations

import collections
import os
import subprocess
import threading

from core import trace
from core.net.audio_io import BYTES_PER_PACKET, SAMPLE_RATE

# One 20 ms frame of int16 PCM at 16 kHz -- identical to the voice link's packet
# payload, so a converted frame drops straight into AudioLink with no resampling.
FRAME_BYTES = BYTES_PER_PACKET          # 640
OUT_SR = SAMPLE_RATE                    # 16000

# How many ready frames we buffer. ~2 s at 20 ms/frame; oldest is dropped so
# latency can never pile up (same policy as the reference engine).
_MAX_FRAMES = 100


def _candidate_ai_dirs():
    """Directories that might hold the AI stack (each containing seed-vc/ + ai-venv/).

    In priority order:
      1. $SECURECOMM_AI_DIR               -- explicit override
      2. the project root                 -- if you copy seed-vc/ + ai-venv/ in
      3. the sibling reference project in ~/Downloads (where it already exists)
    """
    here = os.path.dirname(os.path.abspath(__file__))
    project_root = os.path.abspath(os.path.join(here, "..", ".."))
    dirs = []
    env = os.environ.get("SECURECOMM_AI_DIR")
    if env:
        dirs.append(os.path.expanduser(env))
    dirs.append(project_root)
    dirs.append(os.path.expanduser(
        "~/Downloads/Security Project/Man-In-The-Middle"))
    # de-dup while keeping order
    seen, out = set(), []
    for d in dirs:
        rd = os.path.realpath(d)
        if rd not in seen:
            seen.add(rd)
            out.append(d)
    return out


def locate_ai_stack():
    """Find (python, script) for the first usable AI stack, or (None, None).

    `python` is an ai-venv interpreter; `script` is seed-vc/live_vc.py beside it.
    """
    for base in _candidate_ai_dirs():
        py = os.path.join(base, "ai-venv", "bin", "python")
        script = os.path.join(base, "seed-vc", "live_vc.py")
        if os.path.exists(py) and os.path.isfile(script):
            return py, script
    return None, None


class VoiceCloneEngine:
    """Drives the Seed-VC live-conversion subprocess and buffers its output frames.

    Thread-safe. Methods never raise on a missing AI stack or a dead subprocess;
    they log through `core.trace` and leave the call untouched -- so arming the
    voice changer can never break an in-progress call.
    """

    def __init__(self):
        self._proc = None
        self._stop = None                 # threading.Event while running
        self._frames = None               # collections.deque while running
        self._lock = threading.Lock()
        self._reference = None
        self._last_error = None

    # ------------------------------------------------------------- capability
    @staticmethod
    def available():
        """(ok: bool, reason: str). ok=True means the AI stack is installed here."""
        py, script = locate_ai_stack()
        if py and script:
            return True, f"Seed-VC ready ({os.path.dirname(script)})"
        return (False,
                "AI voice stack not found. Expected an 'ai-venv/' and 'seed-vc/live_vc.py' "
                "in the project, or set SECURECOMM_AI_DIR to the folder that holds them "
                "(first run downloads ~1.5 GB of models).")

    def is_running(self):
        return self._proc is not None and self._proc.poll() is None

    @property
    def reference(self):
        return self._reference

    # --------------------------------------------------------------- lifecycle
    def start(self, reference_wav, steps=6, block=0.5):
        """Launch the converter so your mic comes out in the voice sampled from
        `reference_wav`. Returns True if the subprocess started, False otherwise
        (reason is logged + kept in .last_error). Safe to call when already
        running (no-op) or when the AI stack / reference is missing."""
        if self.is_running():
            trace.emit(trace.VOICE, "voice changer already running")
            return True

        py, script = locate_ai_stack()
        if not (py and script):
            self._last_error = self.available()[1]
            trace.emit(trace.VOICE, f"voice changer unavailable: {self._last_error}")
            return False
        if not reference_wav or not os.path.isfile(reference_wav):
            self._last_error = "reference voice .wav not found"
            trace.emit(trace.VOICE, "voice changer: reference voice .wav not found")
            return False

        cmd = [py, script, "--reference", reference_wav, "--emit",
               "--steps", str(int(steps)), "--block", str(float(block)),
               "--out-sr", str(OUT_SR), "--frame-bytes", str(FRAME_BYTES)]

        # If this process happens to be running as root (it would be for the ARP
        # attack), the GPU (Metal/MPS) and the microphone (macOS TCC) belong to the
        # logged-in user and are usually denied to root. Drop JUST this subprocess
        # back to that user (root -> user needs no password) so the mic + Metal work.
        try:
            if hasattr(os, "geteuid") and os.geteuid() == 0 and os.environ.get("SUDO_USER"):
                cmd = ["sudo", "-u", os.environ["SUDO_USER"]] + cmd
        except Exception:
            pass

        try:
            proc = subprocess.Popen(
                cmd, cwd=os.path.dirname(script),
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        except Exception as e:  # noqa: BLE001
            self._last_error = str(e)
            trace.emit(trace.VOICE, f"voice changer failed to start: {e}")
            return False

        self._proc = proc
        self._reference = reference_wav
        self._last_error = None
        self._stop = threading.Event()
        self._frames = collections.deque(maxlen=_MAX_FRAMES)
        threading.Thread(target=self._reader, args=(proc,), daemon=True).start()
        threading.Thread(target=self._stderr, args=(proc,), daemon=True).start()
        trace.emit(trace.VOICE,
                   f"voice changer ON -> cloning {os.path.basename(reference_wav)} "
                   f"(model warming up; speak into the mic)")
        return True

    def _reader(self, proc):
        """Read raw FRAME_BYTES-sized PCM frames off stdout onto the ready-queue."""
        fb = FRAME_BYTES
        buf = b""
        try:
            while self._stop is not None and not self._stop.is_set():
                chunk = proc.stdout.read(fb)
                if not chunk:
                    break
                buf += chunk
                while len(buf) >= fb:
                    with self._lock:
                        if self._frames is not None:
                            self._frames.append(buf[:fb])
                    buf = buf[fb:]
        except Exception:
            pass

    def _stderr(self, proc):
        """Surface the subprocess's readiness line / errors in the live log,
        filtered so the model's download + progress chatter doesn't flood it."""
        try:
            for raw in iter(proc.stderr.readline, b""):
                line = raw.decode("utf-8", "ignore").strip()
                if line and ("EMIT" in line or "error" in line.lower()
                             or "ERROR" in line):
                    if "error" in line.lower() or "ERROR" in line:
                        self._last_error = line
                    trace.emit(trace.VOICE, f"voice changer: {line}")
        except Exception:
            pass

    def next_frame(self):
        """One ready 640-byte converted frame, or None if none is ready yet
        (model warming up, or converter fell behind). The audio link treats None
        as 'send silence this packet' so your real voice never leaks while armed."""
        with self._lock:
            if self._frames and len(self._frames):
                return self._frames.popleft()
        return None

    @property
    def last_error(self):
        return self._last_error

    def stop(self):
        """Terminate the subprocess and drop the ready-queue. No-op if not running."""
        if self._stop is not None:
            self._stop.set()
        proc, self._proc = self._proc, None
        if proc is not None:
            for finish in (proc.terminate, proc.kill):
                try:
                    finish()
                    proc.wait(timeout=2)
                    break
                except Exception:
                    continue
            for pipe in (proc.stdout, proc.stderr):     # break pipes so nothing orphans
                try:
                    pipe.close()
                except Exception:
                    pass
            trace.emit(trace.VOICE, "voice changer OFF")
        with self._lock:
            self._frames = None
        self._stop = None
