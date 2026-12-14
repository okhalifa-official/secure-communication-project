import Foundation

enum CipherChoice: String, CaseIterable, Identifiable {
    case aes = "AES"
    case des = "DES"
    var id: String { rawValue }
    var algo: Algo { self == .aes ? .aes : .des }
    var wire: String { rawValue }
}

struct Peer: Identifiable, Equatable {
    let id: String
    var name: String
    var ip: String
    var port: UInt16
    var lastSeen: Date

    static func == (a: Peer, b: Peer) -> Bool {
        a.id == b.id && a.name == b.name && a.ip == b.ip && a.port == b.port
    }
}

struct KeyMaterial {
    let key: [UInt8]
    let algo: Algo
    let salt: [UInt8]
}

struct CallInfo {
    let peerName: String
    let sessionId: String
    let algo: Algo
    let strongKey: Bool?   // known only on the initiator side
    let role: String
}

/// An inbound call waiting for the user's decision. The network thread blocks on `wait`.
final class IncomingCall: Identifiable {
    let id = UUID()
    let peerName: String
    let peerIP: String
    private let sem = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var decided = false
    private var accepted = false

    init(peerName: String, peerIP: String) { self.peerName = peerName; self.peerIP = peerIP }

    func resolve(_ accept: Bool) {
        lock.lock(); defer { lock.unlock() }
        if decided { return }
        decided = true; accepted = accept
        sem.signal()
    }

    /// Returns true if accepted; false on decline or timeout.
    func wait(timeout: TimeInterval) -> Bool {
        if sem.wait(timeout: .now() + timeout) == .timedOut { resolve(false) }
        lock.lock(); defer { lock.unlock() }
        return accepted
    }
}

enum CallState {
    case idle
    case dialing(String)
    case ringing(IncomingCall)
    case negotiating(String)
    case active(CallInfo)

    var isIdle: Bool { if case .idle = self { return true }; return false }
}

struct LogLine: Identifiable {
    let id = UUID()
    let time: Date
    let text: String
}
