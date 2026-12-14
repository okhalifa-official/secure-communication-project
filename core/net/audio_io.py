"""
Live two-way audio over UDP:

    mic -> encrypt -> network -> decrypt -> speaker

The encrypt/decrypt functions are injected into AudioLink (not imported here).
"""

import os
import queue
import socket
import struct
import threading
import time
import traceback

import sounddevice as sd

from core import trace

SAMPLE_RATE = 16000          # Hz, enough for speech
CHANNELS = 1
DTYPE = "int16"
FRAME_MS = 20
FRAMES_PER_PACKET = SAMPLE_RATE * FRAME_MS // 1000   # 320 samples
BYTES_PER_PACKET = FRAMES_PER_PACKET * CHANNELS * 2  # 640 bytes

MAX_BUFFERED_PACKETS = 6     # ~120 ms; older audio is dropped to keep latency low
HEADER = struct.Struct("!I")  # 4-byte big-endian sequence number


# ==========================================================================
# Audio device selection
#
# The call needs 16 kHz mono input + output. Two problems bite in practice on a
# laptop and both are fixed here:
#   * Using a BLUETOOTH headset as the MICROPHONE forces macOS into the
#     hands-free (SCO) profile -> the whole link drops to low-fi, hissy audio.
#     So by default we never pick a Bluetooth device as the mic: if the system
#     default input looks like a headset and a built-in mic exists, we use the
#     built-in mic. The headset still gets used for OUTPUT (high-quality A2DP),
#     which is exactly what you want -- headphones for sound, laptop mic for voice.
#   * Audio coming out of the wrong device (speakers) -> echo. You can now point
#     output (and input) at a specific device with the env vars below.
#
#   SECURECOMM_AUDIO_OUT   device index or name substring for playback (headphones)
#   SECURECOMM_AUDIO_IN    device index or name substring for the microphone
#
# `list_devices()` prints what's available so you can read the names/indices.
# ==========================================================================

_BLUETOOTH_HINTS = ("freebuds", "airpods", "buds", "headset", "beats",
                    "bluetooth", "wf-", "wh-", "soundcore", "jabra")


def list_devices():
    """[(index, name, 'in'|'out'|'in/out')] for every audio device."""
    out = []
    for i, d in enumerate(sd.query_devices()):
        io = []
        if d.get("max_input_channels", 0) > 0:
            io.append("in")
        if d.get("max_output_channels", 0) > 0:
            io.append("out")
        out.append((i, d["name"], "/".join(io) or "-"))
    return out


def _resolve_device(spec, want_output):
    """Map an env spec (device index, or a case-insensitive name substring) to a
    device index, or None for the system default. Only matches devices with the
    right direction (output vs input)."""
    if not spec:
        return None
    spec = spec.strip()
    try:
        return int(spec)
    except ValueError:
        pass
    key = "max_output_channels" if want_output else "max_input_channels"
    low = spec.lower()
    try:
        for i, d in enumerate(sd.query_devices()):
            if d.get(key, 0) > 0 and low in d["name"].lower():
                return i
    except Exception:
        pass
    return None


def _looks_bluetooth(name):
    n = (name or "").lower()
    return any(h in n for h in _BLUETOOTH_HINTS)


def _builtin_mic_index():
    try:
        for i, d in enumerate(sd.query_devices()):
            n = d["name"].lower()
            if d.get("max_input_channels", 0) > 0 and "microphone" in n and \
                    ("macbook" in n or "built-in" in n or "built in" in n or "imac" in n):
                return i
    except Exception:
        pass
    return None


def output_device():
    """Playback device: the SECURECOMM_AUDIO_OUT override, else system default."""
    return _resolve_device(os.environ.get("SECURECOMM_AUDIO_OUT"), want_output=True)


def input_device():
    """Microphone device: the SECURECOMM_AUDIO_IN override; otherwise the system
    default -- unless that default is a Bluetooth headset (which would force
    noisy SCO), in which case fall back to the built-in mic."""
    dev = _resolve_device(os.environ.get("SECURECOMM_AUDIO_IN"), want_output=False)
    if dev is not None:
        return dev
    try:
        # sd.default.device is an _InputOutputPair (indexable) or a bare int.
        default = sd.default.device
        try:
            default_in = default[0]
        except (TypeError, IndexError):
            default_in = default
        if isinstance(default_in, int) and default_in >= 0:
            if _looks_bluetooth(sd.query_devices()[default_in]["name"]):
                builtin = _builtin_mic_index()
                if builtin is not None:
                    return builtin
    except Exception:
        pass
    return None


def _device_name(index):
    try:
        if index is None:
            return "system default"
        return sd.query_devices()[index]["name"]
    except Exception:
        return f"device {index}"


def make_audio_socket():
    """UDP socket on a free port; its port is sent to the peer during the handshake."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", 0))
    return sock


class AudioLink:
    def __init__(self, sock, peer, encrypt, decrypt):
        self.sock = sock
        self.peer = peer
        self._encrypt = encrypt    # bytes -> bytes
        self._decrypt = decrypt    # bytes -> bytes | None
        self.sock.settimeout(0.5)
        self.muted = False

        # Optional voice changer: a callable () -> bytes | None. When set, each
        # outgoing packet carries the frame it returns (one FRAME = BYTES_PER_PACKET
        # of int16 PCM) INSTEAD of the live mic. None means "not ready yet" and we
        # send silence, so the real voice never leaks while the changer is armed.
        # Left as None, the mic is used exactly as before.
        self.mic_source = None

        self.send_seq = 0
        self.last_recv_seq = -1
        self.playback = queue.Queue(maxsize=MAX_BUFFERED_PACKETS)
        self.running = threading.Event()
        self._receiver = None
        self._mic = None
        self._speaker = None

    # ---- sending: mic -> encrypt -> network ----

    def _on_mic_audio(self, indata, frames, time_info, status):
        if self.muted:
            return
        payload = bytes(indata)
        source = self.mic_source
        if source is not None:
            # Voice changer armed: replace the live mic with a converted frame.
            try:
                frame = source()
            except Exception:
                frame = None
            if frame is None:
                payload = b"\x00" * len(payload)            # warming up -> silence
            elif len(frame) == len(payload):
                payload = frame
            else:                                           # size mismatch -> pad/trim
                payload = (frame + b"\x00" * len(payload))[:len(payload)]
        plaintext = HEADER.pack(self.send_seq) + payload
        self.send_seq = (self.send_seq + 1) & 0xFFFFFFFF
        try:
            self.sock.sendto(self._encrypt(plaintext), self.peer)
        except NotImplementedError:
            return
        except OSError:
            pass
        except Exception:
            traceback.print_exc()

    # ---- receiving: network -> decrypt -> speaker ----

    def _receive_loop(self):
        while self.running.is_set():
            try:
                data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break

            if addr[0] != self.peer[0]:
                continue  # ignore packets not from our peer

            try:
                plaintext = self._decrypt(data)
            except NotImplementedError:
                continue
            except Exception:
                traceback.print_exc()
                continue
            if plaintext is None or len(plaintext) != HEADER.size + BYTES_PER_PACKET:
                continue

            (seq,) = HEADER.unpack_from(plaintext)
            if seq <= self.last_recv_seq and self.last_recv_seq - seq < 1000:
                continue  # late or duplicate packet (UDP can reorder)
            self.last_recv_seq = seq

            if self.playback.full():
                try:
                    self.playback.get_nowait()
                except queue.Empty:
                    pass
            self.playback.put_nowait(plaintext[HEADER.size:])

    def _on_speaker_needs_audio(self, outdata, frames, time_info, status):
        try:
            outdata[:] = self.playback.get_nowait()
        except queue.Empty:
            outdata[:] = b"\x00" * len(outdata)  # silence if nothing arrived

    # ---- lifecycle ----

    def _open_streams(self, in_dev, out_dev):
        """Open mic + speaker at the given devices. On any failure, close
        whatever opened so we never leak a half-open device, then re-raise."""
        stream_args = dict(
            samplerate=SAMPLE_RATE,
            channels=CHANNELS,
            dtype=DTYPE,
            blocksize=FRAMES_PER_PACKET,
        )
        mic = sd.RawInputStream(device=in_dev, callback=self._on_mic_audio,
                                **stream_args)
        try:
            spk = sd.RawOutputStream(device=out_dev,
                                     callback=self._on_speaker_needs_audio,
                                     **stream_args)
        except Exception:
            self._safe_close(mic)
            raise
        try:
            mic.start()
            spk.start()
        except Exception:
            self._safe_close(mic)
            self._safe_close(spk)
            raise
        return mic, spk

    @staticmethod
    def _safe_close(stream):
        try:
            stream.stop()
            stream.close()
        except Exception:
            pass

    def start(self):
        self.running.set()
        self._receiver = threading.Thread(target=self._receive_loop, daemon=True)
        self._receiver.start()

        in_dev, out_dev = input_device(), output_device()
        # PortAudio/CoreAudio can throw a transient internal error (PaErrorCode
        # -9986) if a device appears/disappears (iPhone Continuity mic,
        # headphones (un)plugging) just as a stream opens. Don't let that kill
        # the call: retry, and fall back to the system default device.
        attempts = [(in_dev, out_dev)]
        if (in_dev, out_dev) != (None, None):
            attempts.append((None, None))     # fall back to system default
        attempts.append((None, None))         # one more plain retry
        last_err = None
        for i, (idev, odev) in enumerate(attempts):
            try:
                self._mic, self._speaker = self._open_streams(idev, odev)
                trace.emit(trace.VOICE,
                           f"audio · mic: {_device_name(idev)} · speaker: "
                           f"{_device_name(odev)}  (override: SECURECOMM_AUDIO_IN / "
                           f"SECURECOMM_AUDIO_OUT; use headphones to stop echo)")
                return
            except Exception as e:
                last_err = e
                if i + 1 < len(attempts):
                    time.sleep(0.3)           # let the device graph settle
        self.stop()
        raise last_err

    def stop(self):
        self.running.clear()
        for stream in (self._mic, self._speaker):
            if stream is not None:
                try:
                    stream.stop()
                    stream.close()
                except Exception:
                    pass
        self._mic = self._speaker = None
        self.sock.close()
        if self._receiver is not None and self._receiver is not threading.current_thread():
            self._receiver.join(timeout=1)
