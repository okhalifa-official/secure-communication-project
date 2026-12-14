import Foundation
import Darwin

/// UDP socket for encrypted voice packets. OS-assigned local port.
final class AudioUDP {
    let fd: Int32
    let port: UInt16
    private var running = false
    private let lock = NSLock()

    init() throws {
        let s = socket(AF_INET, SOCK_DGRAM, 0)
        if s < 0 { throw errnoString("socket") }
        var one: Int32 = 1
        setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var a = sockaddr_in()
        a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        a.sin_family = sa_family_t(AF_INET)
        a.sin_port = 0
        a.sin_addr.s_addr = INADDR_ANY
        let b = withUnsafePointer(to: &a) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        if b < 0 { let e = errnoString("bind"); Darwin.close(s); throw e }
        guard let p = localPort(of: s) else { Darwin.close(s); throw NetError.msg("getsockname failed") }
        fd = s; port = p
    }

    deinit { Darwin.close(fd) }

    func send(_ data: [UInt8], to dest: sockaddr_in) {
        var d = dest
        data.withUnsafeBytes { raw in
            withUnsafePointer(to: &d) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    _ = sendto(fd, raw.baseAddress, raw.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
    }

    func startReceiving(_ handler: @escaping ([UInt8]) -> Void) {
        lock.lock(); running = true; lock.unlock()
        Thread.detachNewThread { [self] in
            var buf = [UInt8](repeating: 0, count: 2048)
            while true {
                lock.lock(); let alive = running; lock.unlock()
                if !alive { break }
                var p = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                if poll(&p, 1, 200) <= 0 { continue }
                let n = buf.withUnsafeMutableBytes { recv(fd, $0.baseAddress, $0.count, 0) }
                if n > 0 { handler(Array(buf[0..<n])) }
            }
        }
    }

    func stopReceiving() {
        lock.lock(); running = false; lock.unlock()
    }
}
