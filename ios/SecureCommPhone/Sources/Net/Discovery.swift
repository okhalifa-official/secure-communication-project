import Foundation
import Darwin

/// Bonjour (mDNS) discovery. Works on a physical iPhone/iPad without the Apple multicast
/// entitlement (needs only NSLocalNetworkUsageDescription + NSBonjourServices).
///
/// Contract shared with the macOS peer:
///   service type `_securecomm._tcp`, domain `local.`, port = control TCP port,
///   TXT `id` = instance uuid-hex, `name` = display name.
///
/// The control server is a plain BSD socket, so we advertise its already-open port with
/// `NetService` and browse with `NetServiceBrowser`. All NetService work runs on the main
/// run loop; the public API is safe to call from any thread. Every failure is non-fatal.
final class Discovery: NSObject {
    static let serviceType = "_securecomm._tcp."
    static let domain = "local."

    private let myId: String
    private let nameProvider: () -> String
    private let portProvider: () -> UInt16
    private let onPeers: ([Peer]) -> Void
    private let onLog: (String) -> Void

    // main-thread state
    private var browser: NetServiceBrowser?
    private var service: NetService?
    private var running = false
    private var visible = false
    private var pending: [ObjectIdentifier: NetService] = [:]   // being resolved
    private var byService: [ObjectIdentifier: String] = [:]     // service -> peer id
    private var peers: [String: Peer] = [:]
    private var lastPublished: [Peer] = []

    init(id: String, name: @escaping () -> String, port: @escaping () -> UInt16,
         onPeers: @escaping ([Peer]) -> Void, onLog: @escaping (String) -> Void) {
        self.myId = id; self.nameProvider = name; self.portProvider = port
        self.onPeers = onPeers; self.onLog = onLog
        super.init()
    }

    // MARK: public API

    func start() {
        onMain { [self] in
            guard !running else { return }
            running = true
            let b = NetServiceBrowser()
            b.delegate = self
            browser = b
            b.searchForServices(ofType: Discovery.serviceType, inDomain: Discovery.domain)
            if visible { publishService() }
        }
    }

    func stop() {
        onMain { [self] in
            running = false
            browser?.stop(); browser = nil
            unpublishService()
            for s in pending.values { s.stop(); s.delegate = nil }
            pending.removeAll(); byService.removeAll()
            peers.removeAll()
            publish()
        }
    }

    func setVisible(_ v: Bool) {
        onMain { [self] in
            visible = v
            guard running else { return }
            if v { publishService() } else { unpublishService() }
        }
    }

    // MARK: advertise

    private func publishService() {
        unpublishService()
        let port = portProvider()
        guard port != 0 else { onLog("Bonjour: control port not ready; not advertising."); return }
        let name = String(nameProvider().prefix(63))
        let svc = NetService(domain: Discovery.domain, type: Discovery.serviceType,
                             name: name.isEmpty ? "iOS Device" : name, port: Int32(port))
        let txt: [String: Data] = [
            "id": Data(myId.utf8),
            "name": Data(String(nameProvider().prefix(64)).utf8),
        ]
        svc.setTXTRecord(NetService.data(fromTXTRecord: txt))
        svc.delegate = self
        service = svc
        svc.publish()
    }

    private func unpublishService() {
        if let s = service { s.stop(); s.delegate = nil; service = nil }
    }

    // MARK: peers

    private func publish() {
        let list = peers.values.sorted { $0.name.lowercased() < $1.name.lowercased() }
        if list == lastPublished { return }
        lastPublished = list
        onPeers(list)
    }

    private func removePeer(for svc: NetService) {
        let key = ObjectIdentifier(svc)
        if let s = pending.removeValue(forKey: key) { s.stop() }
        if let id = byService.removeValue(forKey: key) {
            // Only drop the peer if no other service instance maps to the same id.
            if !byService.values.contains(id), peers.removeValue(forKey: id) != nil { publish() }
        }
    }

    private func ingest(_ svc: NetService) {
        guard let txtData = svc.txtRecordData() else { return }
        let txt = NetService.dictionary(fromTXTRecord: txtData)
        guard let idData = txt["id"], let id = String(data: idData, encoding: .utf8), !id.isEmpty,
              id != myId else { return }
        let name = txt["name"].flatMap { String(data: $0, encoding: .utf8) } ?? svc.name
        guard let ip = Discovery.ipv4(from: svc.addresses ?? []), svc.port > 0, svc.port <= 65535 else { return }
        byService[ObjectIdentifier(svc)] = id
        peers[id] = Peer(id: id, name: String(name.prefix(64)), ip: ip,
                         port: UInt16(svc.port), lastSeen: Date())
        publish()
    }

    private static func ipv4(from addrs: [Data]) -> String? {
        for d in addrs {
            let ip: String? = d.withUnsafeBytes { raw -> String? in
                guard raw.count >= MemoryLayout<sockaddr_in>.size,
                      let base = raw.baseAddress else { return nil }
                let sa = base.assumingMemoryBound(to: sockaddr.self)
                guard sa.pointee.sa_family == sa_family_t(AF_INET) else { return nil }
                let a = base.loadUnaligned(as: sockaddr_in.self)
                return ipString(a)
            }
            if let ip, ip != "0.0.0.0" { return ip }
        }
        return nil
    }

    private func onMain(_ f: @escaping () -> Void) {
        if Thread.isMainThread { f() } else { DispatchQueue.main.async(execute: f) }
    }
}

// MARK: - NetServiceBrowserDelegate

extension Discovery: NetServiceBrowserDelegate {
    func netServiceBrowser(_ browser: NetServiceBrowser, didFind svc: NetService, moreComing: Bool) {
        // Skip our own advertisement quickly by name+port; TXT id check is authoritative.
        let key = ObjectIdentifier(svc)
        guard pending[key] == nil else { return }
        pending[key] = svc
        svc.delegate = self
        svc.resolve(withTimeout: 8)
    }

    func netServiceBrowser(_ browser: NetServiceBrowser, didRemove svc: NetService, moreComing: Bool) {
        // The browser may hand back a different NetService object for the same instance.
        if let existing = pending.values.first(where: { $0.name == svc.name && $0.type == svc.type && $0.domain == svc.domain }) {
            removePeer(for: existing)
        }
        removePeer(for: svc)
    }

    func netServiceBrowser(_ browser: NetServiceBrowser, didNotSearch errorDict: [String: NSNumber]) {
        onLog("Bonjour browse failed (\(errorDict)). Use connect-by-IP.")
    }

    func netServiceBrowserDidStopSearch(_ browser: NetServiceBrowser) {}
}

// MARK: - NetServiceDelegate

extension Discovery: NetServiceDelegate {
    func netServiceDidResolveAddress(_ sender: NetService) {
        if sender === service { return }
        ingest(sender)
        sender.startMonitoring()      // keep TXT current
    }

    func netService(_ sender: NetService, didUpdateTXTRecord data: Data) {
        if sender === service { return }
        ingest(sender)
    }

    func netService(_ sender: NetService, didNotResolve errorDict: [String: NSNumber]) {
        pending.removeValue(forKey: ObjectIdentifier(sender))
    }

    func netServiceDidPublish(_ sender: NetService) {
        if sender === service { onLog("Bonjour: advertising \"\(sender.name)\" on TCP \(sender.port)") }
    }

    func netService(_ sender: NetService, didNotPublish errorDict: [String: NSNumber]) {
        if sender === service { onLog("Bonjour publish failed (\(errorDict)). Use connect-by-IP.") }
    }
}
