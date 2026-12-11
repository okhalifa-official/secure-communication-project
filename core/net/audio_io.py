"""
Live two-way audio over UDP:

    mic -> encrypt -> network -> decrypt -> speaker

The encrypt/decrypt functions are injected into AudioLink (not imported here).
"""

import queue
import socket
import struct
import threading
import traceback

import sounddevice as sd

SAMPLE_RATE = 16000          # Hz, enough for speech
CHANNELS = 1
DTYPE = "int16"
FRAME_MS = 20
FRAMES_PER_PACKET = SAMPLE_RATE * FRAME_MS // 1000   # 320 samples
BYTES_PER_PACKET = FRAMES_PER_PACKET * CHANNELS * 2  # 640 bytes

MAX_BUFFERED_PACKETS = 10    # ~200 ms; older audio is dropped to keep latency low
HEADER = struct.Struct("!I")  # 4-byte big-endian sequence number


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

    def start(self):
        self.running.set()
        self._receiver = threading.Thread(target=self._receive_loop, daemon=True)
        self._receiver.start()

        stream_args = dict(
            samplerate=SAMPLE_RATE,
            channels=CHANNELS,
            dtype=DTYPE,
            blocksize=FRAMES_PER_PACKET,
        )
        try:
            self._mic = sd.RawInputStream(callback=self._on_mic_audio, **stream_args)
            self._speaker = sd.RawOutputStream(callback=self._on_speaker_needs_audio, **stream_args)
            self._mic.start()
            self._speaker.start()
        except Exception:
            self.stop()
            raise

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
