import Foundation
import Darwin

/// Encrypted voice: mic -> 640B frames -> seq||CTR -> UDP, and the reverse.
final class MediaSession {
    static let packetBytes = 4 + AudioIO.frameBytes   // 644

    private let udp: AudioUDP
    private let dest: sockaddr_in
    private let km: KeyMaterial
    private let audio = AudioIO()
    private let sendQueue = DispatchQueue(label: "securecomm.media.send")
    private let recvQueue = DispatchQueue(label: "securecomm.media.recv")
    private var seq: UInt32 = 0
    private var lastSeq: UInt32?
    private let mutedLock = NSLock()
    private var _muted = false
    var onDropped: ((Int) -> Void)?

    var muted: Bool {
        get { mutedLock.lock(); defer { mutedLock.unlock() }; return _muted }
        set { mutedLock.lock(); _muted = newValue; mutedLock.unlock() }
    }

    init?(udp: AudioUDP, peerIP: String, peerAudioPort: UInt16, key: KeyMaterial) {
        guard let d = makeSockaddr(ip: peerIP, port: peerAudioPort), !key.key.isEmpty,
              key.key.count == key.algo.keyLen, key.salt.count == 8 else { return nil }
        self.udp = udp; self.dest = d; self.km = key
    }

    func start() throws {
        audio.onFrame = { [weak self] frame in self?.sendFrame(frame) }
        try audio.start()
        udp.startReceiving { [weak self] datagram in
            self?.recvQueue.async { self?.handle(datagram) }
        }
    }

    func stop() {
        udp.stopReceiving()
        audio.onFrame = nil
        audio.stop()
    }

    private func sendFrame(_ frame: [UInt8]) {
        if muted { return }
        sendQueue.async { [self] in
            let s = seq
            seq &+= 1
            let header: [UInt8] = [UInt8(s >> 24 & 0xFF), UInt8(s >> 16 & 0xFF), UInt8(s >> 8 & 0xFF), UInt8(s & 0xFF)]
            let enc = ctrTransform(packet: header + frame, key: km.key, algo: km.algo, salt: km.salt)
            udp.send(enc, to: dest)
        }
    }

    private func handle(_ datagram: [UInt8]) {
        // ctrTransform has no length guard; enforce exactly 644 bytes here.
        guard datagram.count == MediaSession.packetBytes, !km.key.isEmpty else { return }
        let s = datagram[0..<4].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        if let last = lastSeq {
            // drop seq <= last unless the 32-bit counter wrapped
            let wrapped = last > s && last - s > 0x8000_0000
            if !(s > last || wrapped) { return }
        }
        lastSeq = s
        let plain = ctrTransform(packet: datagram, key: km.key, algo: km.algo, salt: km.salt)
        audio.play(Array(plain[4...]))
    }
}
