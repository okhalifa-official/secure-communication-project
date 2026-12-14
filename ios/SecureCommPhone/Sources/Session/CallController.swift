import Foundation
import SwiftUI

/// Per-call resources, torn down exactly once.
final class CallContext {
    private let lock = NSLock()
    private var ended = false
    var conn: ControlConnection?
    var media: MediaSession?
    var udp: AudioUDP?

    var isEnded: Bool { lock.lock(); defer { lock.unlock() }; return ended }

    /// Returns false if already torn down.
    @discardableResult
    func teardown(sendBye: Bool) -> Bool {
        lock.lock()
        if ended { lock.unlock(); return false }
        ended = true
        lock.unlock()
        if sendBye { try? conn?.sendJSON(["type": "bye"]) }
        media?.stop()
        conn?.close()
        return true
    }
}

final class CallController: ObservableObject {
    @Published var deviceName: String { didSet { UserDefaults.standard.set(deviceName, forKey: "deviceName") } }
    @Published var visible = false { didSet { discovery?.setVisible(visible) } }
    @Published var peers: [Peer] = []
    @Published var cipher: CipherChoice = .aes
    @Published var passphrase = ""
    @Published var manualIP = ""
    @Published var manualPort = ""
    @Published var state: CallState = .idle
    @Published var muted = false { didSet { ctx?.media?.muted = muted } }
    @Published var log: [LogLine] = []
    @Published var controlPort: UInt16 = 0
    @Published var localIP = "unknown"

    private let myId = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
    private var server: ControlServer?
    private var discovery: Discovery?
    private var ctx: CallContext?
    private let busyLock = NSLock()
    private var busy = false

    init() {
        deviceName = UserDefaults.standard.string(forKey: "deviceName") ?? "iOS Device"
        localIP = CallController.wifiAddress() ?? "unknown"
    }

    func startServices() {
        guard server == nil else { return }
        let srv = ControlServer { [weak self] conn in self?.handleIncoming(conn) }
        do {
            try srv.start()
            server = srv
            controlPort = srv.port
            addLog("Listening for calls on TCP \(srv.port)")
        } catch {
            addLog("Control server failed: \(error)")
        }
        let d = Discovery(id: myId,
                          name: { [weak self] in self?.currentName() ?? "iOS Device" },
                          port: { [weak self] in self?.currentPort() ?? 0 },
                          onPeers: { [weak self] list in self?.onMain { self?.peers = list } },
                          onLog: { [weak self] msg in self?.addLog(msg) })
        discovery = d
        d.start()
        AudioIO.requestMicPermission { [weak self] ok in
            if !ok { self?.addLog("Microphone permission denied; calls cannot capture audio.") }
        }
    }

    // thread-safe snapshots for the discovery thread
    private func currentName() -> String {
        var n = "iOS Device"
        if Thread.isMainThread { n = deviceName } else { DispatchQueue.main.sync { n = self.deviceName } }
        return n
    }
    private func currentPort() -> UInt16 { server?.port ?? 0 }

    // MARK: helpers

    func onMain(_ f: @escaping () -> Void) {
        if Thread.isMainThread { f() } else { DispatchQueue.main.async(execute: f) }
    }

    func addLog(_ text: String) {
        onMain {
            self.log.append(LogLine(time: Date(), text: text))
            if self.log.count > 300 { self.log.removeFirst(self.log.count - 300) }
        }
    }

    private func setState(_ s: CallState) { onMain { self.state = s } }

    private func tryBegin() -> Bool {
        busyLock.lock(); defer { busyLock.unlock() }
        if busy { return false }
        busy = true; return true
    }
    private func finishBusy() { busyLock.lock(); busy = false; busyLock.unlock() }

    static func wifiAddress() -> String? {
        var ifa: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifa) == 0, let first = ifa else { return nil }
        defer { freeifaddrs(ifa) }
        var best: String?
        for p in sequence(first: first, next: { $0.pointee.ifa_next }) {
            guard let sa = p.pointee.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET) else { continue }
            let name = String(cString: p.pointee.ifa_name)
            guard name.hasPrefix("en") else { continue }
            let a = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
            let ip = ipString(a)
            if !ip.hasPrefix("169.254") { best = best ?? ip; if name == "en0" { return ip } }
        }
        return best
    }

    // MARK: outgoing

    func call(peer: Peer) { startCall(host: peer.ip, port: peer.port, label: peer.name) }

    func callManual() {
        let host = manualIP.trimmingCharacters(in: .whitespaces)
        guard !host.isEmpty, let p = UInt16(manualPort.trimmingCharacters(in: .whitespaces)), p > 0 else {
            addLog("Enter a valid IP and port to connect.")
            return
        }
        startCall(host: host, port: p, label: host)
    }

    private func startCall(host: String, port: UInt16, label: String) {
        guard tryBegin() else { addLog("Already in a call."); return }
        let name = deviceName, cipher = self.cipher, pass = passphrase
        let c = CallContext()
        ctx = c
        muted = false
        setState(.dialing(label))
        addLog("Calling \(label) (\(host):\(port)) with \(cipher.wire)\(pass.isEmpty ? ", strong key" : ", passphrase key")")
        DispatchQueue.global(qos: .userInitiated).async { [self] in
            do {
                let conn = try ControlConnection.connect(host: host, port: port, timeout: 8)
                c.conn = conn
                let udp = try AudioUDP()
                c.udp = udp
                try conn.sendJSON(["type": "request", "name": name, "audio_port": Int(udp.port)])
                let reply = try conn.receiveJSON(timeout: 60)
                switch reply["type"] as? String {
                case "accept":
                    guard let ap = (reply["audio_port"] as? NSNumber)?.intValue, (1...65535).contains(ap) else {
                        throw NetError.msg("peer accepted without a valid audio_port")
                    }
                    setState(.negotiating(label))
                    addLog("Accepted. Handshake...")
                    let hs = try Handshake.run(conn: conn, localName: name, initiator: true)
                    addLog("Key exchange (waiting for peer RSA key)...")
                    let (km, strong) = try KeyExchange.initiator(conn: conn, cipher: cipher, passphrase: pass)
                    try beginMedia(c, conn: conn, udp: udp, km: km, peerName: hs.peerName, sid: hs.sessionId,
                                   peerAudioPort: UInt16(ap), strong: strong, role: "caller")
                case "reject":
                    throw NetError.msg("call rejected: \((reply["reason"] as? String) ?? "no reason")")
                default:
                    throw NetError.msg("unexpected reply to request")
                }
            } catch {
                fail(c, "Call failed: \(error)")
            }
        }
    }

    // MARK: incoming

    private func handleIncoming(_ conn: ControlConnection) {
        do {
            let req = try conn.receiveJSON(timeout: 10)
            guard req["type"] as? String == "request",
                  let peerName = req["name"] as? String,
                  let ap = (req["audio_port"] as? NSNumber)?.intValue, (1...65535).contains(ap) else {
                conn.close(); return
            }
            guard tryBegin() else {
                try? conn.sendJSON(["type": "reject", "reason": "busy"])
                conn.close()
                addLog("Rejected \(peerName): busy")
                return
            }
            let c = CallContext()
            c.conn = conn
            ctx = c
            let incoming = IncomingCall(peerName: String(peerName.prefix(64)), peerIP: conn.peerIP)
            addLog("Incoming call from \(incoming.peerName) (\(conn.peerIP))")
            onMain { self.muted = false; self.state = .ringing(incoming) }
            let ok = incoming.wait(timeout: 45)
            if !ok || c.isEnded {
                try? conn.sendJSON(["type": "reject", "reason": "declined"])
                addLog("Declined call from \(incoming.peerName)")
                c.teardown(sendBye: false)
                finishBusy(); setState(.idle)
                return
            }
            do {
                let udp = try AudioUDP()
                c.udp = udp
                try conn.sendJSON(["type": "accept", "audio_port": Int(udp.port)])
                setState(.negotiating(incoming.peerName))
                let name = currentName()
                let hs = try Handshake.run(conn: conn, localName: name, initiator: false)
                addLog("Generating RSA key (1024-bit)...")
                let km = try KeyExchange.responder(conn: conn)
                try beginMedia(c, conn: conn, udp: udp, km: km, peerName: hs.peerName, sid: hs.sessionId,
                               peerAudioPort: UInt16(ap), strong: nil, role: "callee")
            } catch {
                fail(c, "Call failed: \(error)")
            }
        } catch {
            addLog("Inbound connection error: \(error)")
            conn.close()
        }
    }

    func accept(_ call: IncomingCall) { call.resolve(true) }
    func decline(_ call: IncomingCall) { call.resolve(false) }

    // MARK: media / lifecycle

    private func beginMedia(_ c: CallContext, conn: ControlConnection, udp: AudioUDP, km: KeyMaterial,
                            peerName: String, sid: String, peerAudioPort: UInt16, strong: Bool?, role: String) throws {
        guard let media = MediaSession(udp: udp, peerIP: conn.peerIP, peerAudioPort: peerAudioPort, key: km) else {
            throw NetError.msg("could not initialise the media session")
        }
        c.media = media
        media.muted = DispatchQueue.main.sync { self.muted }
        try media.start()
        if c.isEnded { media.stop(); return }
        let info = CallInfo(peerName: peerName, sessionId: sid, algo: km.algo, strongKey: strong, role: role)
        addLog("Call secured with \(km.algo == .aes ? "AES-128" : "DES")-CTR. Session \(sid.prefix(12))...")
        setState(.active(info))
        // control-channel reader: wait for bye / disconnect
        Thread.detachNewThread { [self] in
            while !c.isEnded {
                do {
                    let msg = try conn.receiveJSON(timeout: nil)
                    if msg["type"] as? String == "bye" {
                        end(c, reason: "Peer hung up", sendBye: false); return
                    }
                } catch {
                    if !c.isEnded { end(c, reason: "Control channel lost: \(error)", sendBye: false) }
                    return
                }
            }
        }
    }

    private func fail(_ c: CallContext, _ msg: String) {
        if c.teardown(sendBye: false) { addLog(msg); finishBusy(); setState(.idle) }
    }

    private func end(_ c: CallContext, reason: String, sendBye: Bool) {
        if c.teardown(sendBye: sendBye) {
            addLog(reason); finishBusy(); setState(.idle)
        }
    }

    /// Hang up / cancel from the UI.
    func hangUp() {
        guard let c = ctx else { setState(.idle); return }
        switch state {
        case .ringing(let inc): inc.resolve(false)
        default: DispatchQueue.global().async { [self] in end(c, reason: "Call ended", sendBye: true) }
        }
    }
}
