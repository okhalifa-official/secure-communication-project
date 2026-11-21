"""
Objective 2 -- Send & receive voice packets.

    2a  divide live audio into packets ....... [PROVIDED]
    2b  send packets in order (A -> B) ........ [PROVIDED]
    2c  receive packets in the same order ..... [PROVIDED]
    2d  turn the packets back into voice ...... [PROVIDED]

All four steps are *device I/O plumbing* and are implemented for you in
`core.net.audio_io` (microphone capture, 20 ms packets, a sequence number on
each packet, UDP send/receive, dropping late/duplicate packets, and playback).

This module is a thin, readable wrapper over that plumbing so Objective 2 has
a clear home, plus reference versions of the packetize / reassemble steps so
you can SEE what the live `AudioLink` does internally.

The encrypt/decrypt step that sits between capture and the network is
Objective 3 -- it is injected into `AudioLink` as two callables, so this
module never needs to know how the crypto works.
"""

import struct

from core.net.audio_io import (BYTES_PER_PACKET, FRAMES_PER_PACKET, HEADER,
                               SAMPLE_RATE, AudioLink, make_audio_socket)

# re-export the packet geometry so the UI / attack tools can show it
PACKET_HEADER = HEADER                 # struct("!I") -- 4-byte sequence number
PAYLOAD_BYTES = BYTES_PER_PACKET       # raw PCM bytes per packet (640)
PACKET_MS = FRAMES_PER_PACKET * 1000 // SAMPLE_RATE   # 20 ms


# ==========================================================================
# 2a / 2d -- reference packetize & reassemble                    [PROVIDED]
# (what AudioLink does internally; handy for logs and for Objective 4)
# ==========================================================================

def packetize(pcm: bytes, seq: int) -> bytes:
    """[PROVIDED] One audio packet = 4-byte sequence number + raw PCM samples.
    The sequence number is what lets the receiver restore order (2b/2c)."""
    return PACKET_HEADER.pack(seq & 0xFFFFFFFF) + pcm


def depacketize(packet: bytes):
    """[PROVIDED] Split a packet back into (seq, pcm). Returns None if the
    packet is the wrong size (corrupt / not one of ours)."""
    if len(packet) != PACKET_HEADER.size + PAYLOAD_BYTES:
        return None
    (seq,) = PACKET_HEADER.unpack_from(packet)
    return seq, packet[PACKET_HEADER.size:]


# ==========================================================================
# 2 -- open the voice socket and run the live link               [PROVIDED]
# ==========================================================================

def open_voice_socket():
    """[PROVIDED] A UDP socket on a free port for this call's audio. Its port
    number is exchanged during the handshake (1d) so the peer knows where to
    send voice."""
    return make_audio_socket()


def start_voice_link(sock, peer_ip: str, peer_audio_port: int,
                     encrypt, decrypt) -> AudioLink:
    """[PROVIDED] Build and start the two-way audio link.

        mic -> packetize -> encrypt -> UDP  ...  UDP -> decrypt -> reorder -> speaker

    `encrypt` and `decrypt` are the Objective 3 functions; they are injected
    so the audio plumbing stays independent of the cipher. Returns a running
    AudioLink; call .stop() to end the call, set .muted to mute the mic.
    """
    link = AudioLink(sock, (peer_ip, peer_audio_port), encrypt=encrypt, decrypt=decrypt)
    link.start()
    return link
