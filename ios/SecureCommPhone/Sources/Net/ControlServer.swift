import Foundation
import Darwin

/// Listens for inbound control connections on an OS-assigned TCP port.
final class ControlServer {
    private(set) var port: UInt16 = 0
    private var fd: Int32 = -1
    private var running = false
    private let onConnection: (ControlConnection) -> Void

    init(onConnection: @escaping (ControlConnection) -> Void) { self.onConnection = onConnection }

    func start() throws {
        let s = socket(AF_INET, SOCK_STREAM, 0)
        if s < 0 { throw errnoString("socket") }
        var one: Int32 = 1
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        var a = sockaddr_in()
        a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        a.sin_family = sa_family_t(AF_INET)
        a.sin_port = 0
        a.sin_addr.s_addr = INADDR_ANY
        let b = withUnsafePointer(to: &a) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        if b < 0 { let e = errnoString("bind"); Darwin.close(s); throw e }
        if listen(s, 4) < 0 { let e = errnoString("listen"); Darwin.close(s); throw e }
        guard let p = localPort(of: s) else { Darwin.close(s); throw NetError.msg("getsockname failed") }
        fd = s; port = p; running = true
        let listener = s
        Thread.detachNewThread { [weak self] in self?.acceptLoop(listener) }
    }

    func stop() {
        running = false
    }

    private func acceptLoop(_ s: Int32) {
        while running {
            var p = pollfd(fd: s, events: Int16(POLLIN), revents: 0)
            let r = poll(&p, 1, 250)
            if r <= 0 { continue }
            var ca = sockaddr_in()
            var len = socklen_t(MemoryLayout<sockaddr_in>.size)
            let c = withUnsafeMutablePointer(to: &ca) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { accept(s, $0, &len) }
            }
            if c < 0 { continue }
            let conn = ControlConnection(fd: c, peerIP: ipString(ca))
            Thread.detachNewThread { [onConnection] in onConnection(conn) }
        }
        Darwin.close(s)
    }
}
