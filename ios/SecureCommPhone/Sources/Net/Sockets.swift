import Foundation
import Darwin

enum NetError: Error, CustomStringConvertible {
    case msg(String)
    var description: String { if case .msg(let s) = self { return s }; return "" }
}

func errnoString(_ what: String) -> NetError {
    NetError.msg("\(what): \(String(cString: strerror(errno)))")
}

func makeSockaddr(ip: String, port: UInt16) -> sockaddr_in? {
    var a = sockaddr_in()
    a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    a.sin_family = sa_family_t(AF_INET)
    a.sin_port = port.bigEndian
    guard inet_pton(AF_INET, ip, &a.sin_addr) == 1 else { return nil }
    return a
}

/// Resolve a dotted IPv4 literal or hostname to an IPv4 address.
func resolveIPv4(_ host: String, port: UInt16) -> sockaddr_in? {
    if let a = makeSockaddr(ip: host, port: port) { return a }
    var hints = addrinfo()
    hints.ai_family = AF_INET
    hints.ai_socktype = SOCK_STREAM
    var res: UnsafeMutablePointer<addrinfo>?
    guard getaddrinfo(host, nil, &hints, &res) == 0, let r = res else { return nil }
    defer { freeaddrinfo(res) }
    guard let sa = r.pointee.ai_addr else { return nil }
    var out = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
    out.sin_port = port.bigEndian
    return out
}

func ipString(_ a: sockaddr_in) -> String {
    var addr = a.sin_addr
    var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
    inet_ntop(AF_INET, &addr, &buf, socklen_t(INET_ADDRSTRLEN))
    return String(cString: buf)
}

func localPort(of fd: Int32) -> UInt16? {
    var a = sockaddr_in()
    var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    let r = withUnsafeMutablePointer(to: &a) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) }
    }
    return r == 0 ? UInt16(bigEndian: a.sin_port) : nil
}

func randomBytes(_ n: Int) -> [UInt8] {
    var out = [UInt8](repeating: 0, count: n)
    if SecRandomCopyBytes(kSecRandomDefault, n, &out) != errSecSuccess {
        var g = SystemRandomNumberGenerator()
        for i in 0..<n { out[i] = UInt8.random(in: 0...255, using: &g) }
    }
    return out
}
