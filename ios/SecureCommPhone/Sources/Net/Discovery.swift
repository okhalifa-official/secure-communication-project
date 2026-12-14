import Foundation
import Darwin

/// UDP multicast discovery (239.255.42.99:50000). Every failure path is non-fatal:
/// without the Apple multicast entitlement this simply stays quiet and the
/// connect-by-IP path remains the way in.
final class Discovery {
    static let group = "239.255.42.99"
    static let port: UInt16 = 50000
    static let expiry: TimeInterval = 4.0

    private let myId: String
    private let nameProvider: () -> String
    private let portProvider: () -> UInt16
    private let onPeers: ([Peer]) -> Void
    private let onLog: (String) -> Void

    private let queue = DispatchQueue(label: "securecomm.discovery")
    private var timer: DispatchSourceTimer?
    private var fd: Int32 = -1
    private var running = false
    private var visible = false
    private var peers: [String: Peer] = [:]
    private var sendFailureLogged = false
    private var lastPublished: [Peer] = []

    init(id: String, name: @escaping () -> String, port: @escaping () -> UInt16,
         onPeers: @escaping ([Peer]) -> Void, onLog: @escaping (String) -> Void) {
        self.myId = id; self.nameProvider = name; self.portProvider = port
        self.onPeers = onPeers; self.onLog = onLog
    }

    func start() {
        queue.async { [self] in
            guard !running else { return }
            guard let s = openSocket() else { return }
            fd = s; running = true
            Thread.detachNewThread { [weak self] in self?.receiveLoop(s) }
            let t = DispatchSource.makeTimerSource(queue: queue)
            t.schedule(deadline: .now() + 1, repeating: 1.0)
            t.setEventHandler { [weak self] in self?.tick() }
            t.resume()
            timer = t
        }
    }

    func stop() {
        queue.async { [self] in
            if visible { sendLeave() }
            running = false
            timer?.cancel(); timer = nil
        }
    }

    func setVisible(_ v: Bool) {
        queue.async { [self] in
            let was = visible
            visible = v
            if v { sendHello() } else if was { sendLeave() }
        }
    }

    // MARK: socket

    private func openSocket() -> Int32? {
        let s = socket(AF_INET, SOCK_DGRAM, 0)
        if s < 0 { onLog("Discovery disabled: socket failed"); return nil }
        var one: Int32 = 1
        let sz = socklen_t(MemoryLayout<Int32>.size)
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sz)
        setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &one, sz)
        setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, sz)
        var a = sockaddr_in()
        a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        a.sin_family = sa_family_t(AF_INET)
        a.sin_port = Discovery.port.bigEndian
        a.sin_addr.s_addr = INADDR_ANY
        let b = withUnsafePointer(to: &a) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        if b < 0 {
            onLog("Discovery disabled: bind :50000 failed (\(String(cString: strerror(errno)))). Use connect-by-IP.")
            Darwin.close(s); return nil
        }
        var mreq = ip_mreq(imr_multiaddr: in_addr(s_addr: inet_addr(Discovery.group)),
                           imr_interface: in_addr(s_addr: INADDR_ANY))
        if setsockopt(s, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, socklen_t(MemoryLayout<ip_mreq>.size)) < 0 {
            onLog("Multicast join failed (\(String(cString: strerror(errno)))). Peer list may stay empty; use connect-by-IP.")
        }
        var ttl: UInt8 = 1
        setsockopt(s, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, socklen_t(MemoryLayout<UInt8>.size))
        var loop: UInt8 = 1
        setsockopt(s, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, socklen_t(MemoryLayout<UInt8>.size))
        return s
    }

    private func receiveLoop(_ s: Int32) {
        var buf = [UInt8](repeating: 0, count: 2048)
        while true {
            var alive = false
            queue.sync { alive = running }
            if !alive { break }
            var p = pollfd(fd: s, events: Int16(POLLIN), revents: 0)
            if poll(&p, 1, 250) <= 0 { continue }
            var from = sockaddr_in()
            var len = socklen_t(MemoryLayout<sockaddr_in>.size)
            let n = buf.withUnsafeMutableBytes { raw in
                withUnsafeMutablePointer(to: &from) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        recvfrom(s, raw.baseAddress, raw.count, 0, $0, &len)
                    }
                }
            }
            if n <= 0 { continue }
            let data = Data(buf[0..<n])
            let ip = ipString(from)
            queue.async { [weak self] in self?.handle(data, ip: ip) }
        }
        Darwin.close(s)
    }

    private func handle(_ data: Data, ip: String) {
        guard let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              obj["app"] as? String == "secure-voice",
              let id = obj["id"] as? String, id != myId,
              let type = obj["type"] as? String else { return }
        if type == "leave" {
            if peers.removeValue(forKey: id) != nil { publish() }
        } else if type == "hello" {
            guard let name = obj["name"] as? String,
                  let port = (obj["port"] as? NSNumber)?.intValue, (1...65535).contains(port) else { return }
            peers[id] = Peer(id: id, name: String(name.prefix(64)), ip: ip, port: UInt16(port), lastSeen: Date())
            publish()
        }
    }

    // MARK: send / housekeeping

    private func tick() {
        if visible { sendHello() }
        let now = Date()
        let before = peers.count
        peers = peers.filter { now.timeIntervalSince($0.value.lastSeen) < Discovery.expiry }
        if peers.count != before { publish() }
    }

    private func publish() {
        let list = peers.values.sorted { $0.name.lowercased() < $1.name.lowercased() }
        if list == lastPublished { return }
        lastPublished = list
        onPeers(list)
    }

    private func sendHello() {
        let port = portProvider()
        guard port != 0 else { return }
        let msg: [String: Any] = ["app": "secure-voice", "type": "hello", "id": myId,
                                  "name": String(nameProvider().prefix(64)), "port": Int(port)]
        sendDatagram(msg)
    }

    private func sendLeave() {
        sendDatagram(["app": "secure-voice", "type": "leave", "id": myId])
    }

    private func sendDatagram(_ msg: [String: Any]) {
        guard fd >= 0, let data = try? JSONSerialization.data(withJSONObject: msg),
              var dest = makeSockaddr(ip: Discovery.group, port: Discovery.port) else { return }
        let r = data.withUnsafeBytes { raw in
            withUnsafePointer(to: &dest) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    sendto(fd, raw.baseAddress, raw.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        if r < 0 && !sendFailureLogged {
            sendFailureLogged = true
            onLog("Multicast beacon send failed (\(String(cString: strerror(errno)))). Likely missing multicast entitlement; use connect-by-IP.")
        }
    }
}
