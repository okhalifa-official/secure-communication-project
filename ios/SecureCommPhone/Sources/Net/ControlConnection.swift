import Foundation
import Darwin

/// TCP control channel: 4-byte big-endian length prefix + UTF-8 JSON (max 1 MiB).
final class ControlConnection {
    static let maxFrame = 1 << 20

    let fd: Int32
    let peerIP: String
    private let lock = NSLock()
    private let sendLock = NSLock()
    private var closed = false

    init(fd: Int32, peerIP: String) {
        self.fd = fd
        self.peerIP = peerIP
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, socklen_t(MemoryLayout<Int32>.size))
    }

    deinit { Darwin.close(fd) }

    var isClosed: Bool { lock.lock(); defer { lock.unlock() }; return closed }

    /// Unblocks any reader/writer; the descriptor itself is released in deinit.
    func close() {
        lock.lock(); defer { lock.unlock() }
        if closed { return }
        closed = true
        shutdown(fd, SHUT_RDWR)
    }

    static func connect(host: String, port: UInt16, timeout: TimeInterval) throws -> ControlConnection {
        guard var addr = resolveIPv4(host, port: port) else { throw NetError.msg("Cannot resolve host '\(host)'") }
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        if fd < 0 { throw errnoString("socket") }
        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        let r = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if r < 0 && errno != EINPROGRESS { let e = errnoString("connect"); Darwin.close(fd); throw e }
        if r < 0 {
            var p = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            let pr = poll(&p, 1, Int32(timeout * 1000))
            if pr == 0 { Darwin.close(fd); throw NetError.msg("Connection timed out") }
            if pr < 0 { let e = errnoString("poll"); Darwin.close(fd); throw e }
            var soErr: Int32 = 0
            var len = socklen_t(MemoryLayout<Int32>.size)
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &len)
            if soErr != 0 {
                Darwin.close(fd)
                throw NetError.msg("connect: \(String(cString: strerror(soErr)))")
            }
        }
        _ = fcntl(fd, F_SETFL, flags)
        return ControlConnection(fd: fd, peerIP: ipString(addr))
    }

    // MARK: framing

    func send(payload: Data) throws {
        guard payload.count <= ControlConnection.maxFrame else { throw NetError.msg("frame too large") }
        var len = UInt32(payload.count).bigEndian
        var buf = Data(bytes: &len, count: 4)
        buf.append(payload)
        sendLock.lock(); defer { sendLock.unlock() }
        if isClosed { throw NetError.msg("connection closed") }
        try buf.withUnsafeBytes { raw in
            var off = 0
            while off < raw.count {
                let n = Darwin.send(fd, raw.baseAddress!.advanced(by: off), raw.count - off, 0)
                if n < 0 {
                    if errno == EINTR { continue }
                    throw errnoString("send")
                }
                off += n
            }
        }
    }

    func sendJSON(_ obj: [String: Any]) throws {
        let data = try JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])
        try send(payload: data)
    }

    /// Blocking receive of one frame. `timeout == nil` waits until closed.
    func receive(timeout: TimeInterval?) throws -> Data {
        let deadline = timeout.map { Date().addingTimeInterval($0) }
        let head = try readExactly(4, deadline: deadline)
        let len = head.reduce(0) { ($0 << 8) | Int($1) }
        guard len <= ControlConnection.maxFrame else { throw NetError.msg("peer frame too large") }
        return try readExactly(len, deadline: deadline)
    }

    func receiveJSON(timeout: TimeInterval?) throws -> [String: Any] {
        let data = try receive(timeout: timeout)
        guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw NetError.msg("expected JSON object")
        }
        return obj
    }

    private func readExactly(_ n: Int, deadline: Date?) throws -> Data {
        var out = Data(count: n)
        var off = 0
        while off < n {
            if isClosed { throw NetError.msg("connection closed") }
            if let d = deadline, Date() > d { throw NetError.msg("timed out waiting for peer") }
            var p = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let r = poll(&p, 1, 250)
            if r < 0 { if errno == EINTR { continue }; throw errnoString("poll") }
            if r == 0 { continue }
            let got = out.withUnsafeMutableBytes { Darwin.recv(fd, $0.baseAddress!.advanced(by: off), n - off, 0) }
            if got == 0 { throw NetError.msg("peer closed the connection") }
            if got < 0 {
                if errno == EINTR || errno == EAGAIN { continue }
                throw errnoString("recv")
            }
            off += got
        }
        return out
    }
}
