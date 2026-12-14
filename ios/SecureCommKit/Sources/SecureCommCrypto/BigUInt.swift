import Foundation

/// Minimal unsigned big integer (little-endian UInt32 limbs, no trailing zero limbs).
public struct BigUInt: Equatable, Comparable, CustomStringConvertible {
    var limbs: [UInt32]

    public init() { limbs = [] }

    public init(_ value: UInt64) {
        limbs = []
        if value != 0 {
            limbs.append(UInt32(truncatingIfNeeded: value))
            if value >> 32 != 0 { limbs.append(UInt32(value >> 32)) }
        }
    }

    init(limbs: [UInt32]) {
        self.limbs = limbs
        normalize()
    }

    /// From big-endian bytes.
    public init(bytes: [UInt8]) {
        var l = [UInt32]()
        var i = bytes.count
        while i > 0 {
            var w: UInt32 = 0
            let start = max(0, i - 4)
            for k in start..<i { w = (w << 8) | UInt32(bytes[k]) }
            l.append(w)
            i = start
        }
        self.init(limbs: l)
    }

    /// From a decimal string; returns nil on invalid characters.
    public init?(decimal: String) {
        var r = BigUInt()
        guard !decimal.isEmpty else { return nil }
        for ch in decimal.utf8 {
            guard ch >= 48 && ch <= 57 else { return nil }
            r = r.mulSmall(10).addSmall(UInt32(ch - 48))
        }
        self = r
    }

    mutating func normalize() {
        while let last = limbs.last, last == 0 { limbs.removeLast() }
    }

    public var isZero: Bool { limbs.isEmpty }
    public var isOdd: Bool { (limbs.first ?? 0) & 1 == 1 }

    public var bitWidth: Int {
        guard let top = limbs.last else { return 0 }
        return (limbs.count - 1) * 32 + (32 - top.leadingZeroBitCount)
    }

    public func bit(_ i: Int) -> Bool {
        let w = i / 32
        if w >= limbs.count { return false }
        return (limbs[w] >> UInt32(i % 32)) & 1 == 1
    }

    /// Minimal big-endian bytes (empty for zero).
    public func toBytes() -> [UInt8] {
        var out = [UInt8]()
        for l in limbs.reversed() {
            out.append(UInt8(l >> 24)); out.append(UInt8((l >> 16) & 0xff))
            out.append(UInt8((l >> 8) & 0xff)); out.append(UInt8(l & 0xff))
        }
        var start = 0
        while start < out.count && out[start] == 0 { start += 1 }
        return Array(out[start...])
    }

    /// Fixed-width big-endian bytes, left-padded with zeros. Returns the low `width` bytes if too large.
    public func toBytes(width: Int) -> [UInt8] {
        let m = toBytes()
        if m.count >= width { return Array(m[(m.count - width)...]) }
        return [UInt8](repeating: 0, count: width - m.count) + m
    }

    public var description: String {
        if isZero { return "0" }
        var digits = [UInt8]()
        var cur = self
        while !cur.isZero {
            let (q, r) = cur.divModSmall(1_000_000_000)
            var rr = r
            for _ in 0..<9 {
                digits.append(UInt8(rr % 10) + 48)
                rr /= 10
                if q.isZero && rr == 0 { break }
            }
            cur = q
        }
        while digits.count > 1 && digits.last == 48 { digits.removeLast() }
        return String(decoding: digits.reversed(), as: UTF8.self)
    }

    // MARK: Comparison
    public static func < (a: BigUInt, b: BigUInt) -> Bool { compare(a, b) < 0 }

    static func compare(_ a: BigUInt, _ b: BigUInt) -> Int {
        if a.limbs.count != b.limbs.count { return a.limbs.count < b.limbs.count ? -1 : 1 }
        var i = a.limbs.count - 1
        while i >= 0 {
            if a.limbs[i] != b.limbs[i] { return a.limbs[i] < b.limbs[i] ? -1 : 1 }
            i -= 1
        }
        return 0
    }

    // MARK: Small ops
    func mulSmall(_ m: UInt32) -> BigUInt {
        var out = [UInt32](); out.reserveCapacity(limbs.count + 1)
        var carry: UInt64 = 0
        for l in limbs {
            let p = UInt64(l) * UInt64(m) + carry
            out.append(UInt32(truncatingIfNeeded: p)); carry = p >> 32
        }
        if carry != 0 { out.append(UInt32(carry)) }
        return BigUInt(limbs: out)
    }

    func addSmall(_ a: UInt32) -> BigUInt { self + BigUInt(UInt64(a)) }

    func divModSmall(_ d: UInt32) -> (BigUInt, UInt32) {
        var out = [UInt32](repeating: 0, count: limbs.count)
        var rem: UInt64 = 0
        var i = limbs.count - 1
        while i >= 0 {
            let cur = (rem << 32) | UInt64(limbs[i])
            out[i] = UInt32(cur / UInt64(d)); rem = cur % UInt64(d)
            i -= 1
        }
        return (BigUInt(limbs: out), UInt32(rem))
    }

    // MARK: Arithmetic
    public static func + (a: BigUInt, b: BigUInt) -> BigUInt {
        let n = max(a.limbs.count, b.limbs.count)
        var out = [UInt32](); out.reserveCapacity(n + 1)
        var carry: UInt64 = 0
        for i in 0..<n {
            let s = UInt64(i < a.limbs.count ? a.limbs[i] : 0) + UInt64(i < b.limbs.count ? b.limbs[i] : 0) + carry
            out.append(UInt32(truncatingIfNeeded: s)); carry = s >> 32
        }
        if carry != 0 { out.append(UInt32(carry)) }
        return BigUInt(limbs: out)
    }

    /// a - b; requires a >= b.
    public static func - (a: BigUInt, b: BigUInt) -> BigUInt {
        precondition(a >= b, "BigUInt subtraction underflow")
        var out = [UInt32](); out.reserveCapacity(a.limbs.count)
        var borrow: Int64 = 0
        for i in 0..<a.limbs.count {
            var t = Int64(a.limbs[i]) - Int64(i < b.limbs.count ? b.limbs[i] : 0) - borrow
            if t < 0 { t += 1 << 32; borrow = 1 } else { borrow = 0 }
            out.append(UInt32(t))
        }
        return BigUInt(limbs: out)
    }

    public static func * (a: BigUInt, b: BigUInt) -> BigUInt {
        if a.isZero || b.isZero { return BigUInt() }
        var out = [UInt32](repeating: 0, count: a.limbs.count + b.limbs.count)
        for i in 0..<a.limbs.count {
            var carry: UInt64 = 0
            let ai = UInt64(a.limbs[i])
            for j in 0..<b.limbs.count {
                let t = ai * UInt64(b.limbs[j]) + UInt64(out[i + j]) + carry
                out[i + j] = UInt32(truncatingIfNeeded: t); carry = t >> 32
            }
            out[i + b.limbs.count] = UInt32(carry)
        }
        return BigUInt(limbs: out)
    }

    func shiftedLeft(_ s: Int) -> BigUInt {
        if isZero || s == 0 { return self }
        let w = s / 32, b = UInt32(s % 32)
        var out = [UInt32](repeating: 0, count: w)
        if b == 0 { out += limbs } else {
            var carry: UInt32 = 0
            for l in limbs { out.append((l << b) | carry); carry = l >> (32 - b) }
            if carry != 0 { out.append(carry) }
        }
        return BigUInt(limbs: out)
    }

    func shiftedRight(_ s: Int) -> BigUInt {
        let w = s / 32, b = UInt32(s % 32)
        if w >= limbs.count { return BigUInt() }
        let src = Array(limbs[w...])
        if b == 0 { return BigUInt(limbs: src) }
        var out = [UInt32](repeating: 0, count: src.count)
        for i in 0..<src.count {
            let hi: UInt32 = i + 1 < src.count ? src[i + 1] << (32 - b) : 0
            out[i] = (src[i] >> b) | hi
        }
        return BigUInt(limbs: out)
    }

    /// Quotient and remainder (Knuth algorithm D).
    public func divMod(_ divisor: BigUInt) -> (quotient: BigUInt, remainder: BigUInt) {
        precondition(!divisor.isZero, "division by zero")
        if self < divisor { return (BigUInt(), self) }
        if divisor.limbs.count == 1 {
            let (q, r) = divModSmall(divisor.limbs[0])
            return (q, BigUInt(UInt64(r)))
        }
        let s = divisor.limbs.last!.leadingZeroBitCount
        let vN = divisor.shiftedLeft(s)
        var u = self.shiftedLeft(s).limbs
        while u.count < limbs.count + 1 { u.append(0) }
        let v = vN.limbs
        let n = v.count
        let m = u.count - n - 1
        var q = [UInt32](repeating: 0, count: m + 1)
        let b32: UInt64 = 1 << 32
        var j = m
        while j >= 0 {
            let num = (UInt64(u[j + n]) << 32) | UInt64(u[j + n - 1])
            var qhat = num / UInt64(v[n - 1])
            var rhat = num % UInt64(v[n - 1])
            while qhat >= b32 || qhat * UInt64(v[n - 2]) > ((rhat << 32) | UInt64(u[j + n - 2])) {
                qhat -= 1; rhat += UInt64(v[n - 1])
                if rhat >= b32 { break }
            }
            var borrow: Int64 = 0
            var carry: UInt64 = 0
            for i in 0..<n {
                let p = qhat * UInt64(v[i]) + carry
                carry = p >> 32
                let t = Int64(u[i + j]) - borrow - Int64(p & 0xffff_ffff)
                u[i + j] = UInt32(truncatingIfNeeded: t)
                borrow = t < 0 ? 1 : 0
            }
            let t = Int64(u[j + n]) - borrow - Int64(carry)
            u[j + n] = UInt32(truncatingIfNeeded: t)
            if t < 0 {
                qhat -= 1
                var c: UInt64 = 0
                for i in 0..<n {
                    let sum = UInt64(u[i + j]) + UInt64(v[i]) + c
                    u[i + j] = UInt32(truncatingIfNeeded: sum); c = sum >> 32
                }
                u[j + n] = u[j + n] &+ UInt32(truncatingIfNeeded: c)
            }
            q[j] = UInt32(truncatingIfNeeded: qhat)
            j -= 1
        }
        let rem = BigUInt(limbs: Array(u[0..<n])).shiftedRight(s)
        return (BigUInt(limbs: q), rem)
    }

    public static func % (a: BigUInt, b: BigUInt) -> BigUInt { a.divMod(b).remainder }
    public static func / (a: BigUInt, b: BigUInt) -> BigUInt { a.divMod(b).quotient }

    /// Square-and-multiply modular exponentiation.
    public func modPow(_ exp: BigUInt, _ mod: BigUInt) -> BigUInt {
        precondition(!mod.isZero)
        var result = BigUInt(1) % mod
        var base = self % mod
        for i in 0..<exp.bitWidth {
            if exp.bit(i) { result = (result * base) % mod }
            base = (base * base) % mod
        }
        return result
    }

    static func gcd(_ a: BigUInt, _ b: BigUInt) -> BigUInt {
        var (x, y) = (a, b)
        while !y.isZero { (x, y) = (y, x % y) }
        return x
    }

    /// Modular inverse of self mod m, or nil if not coprime.
    func modInverse(_ m: BigUInt) -> BigUInt? {
        var r0 = m, r1 = self % m
        var t0 = BigUInt(), t1 = BigUInt(1)
        while !r1.isZero {
            let (q, r2) = r0.divMod(r1)
            let qt = (q * t1) % m
            let t2 = t0 >= qt ? t0 - qt : t0 + m - qt
            (r0, r1) = (r1, r2)
            (t0, t1) = (t1, t2)
        }
        return r0 == BigUInt(1) ? t0 % m : nil
    }

    static func random(bits: Int) -> BigUInt {
        var bytes = [UInt8](repeating: 0, count: (bits + 7) / 8)
        var g = SystemRandomNumberGenerator()
        for i in 0..<bytes.count { bytes[i] = UInt8.random(in: 0...255, using: &g) }
        let excess = bytes.count * 8 - bits
        if excess > 0 { bytes[0] &= UInt8(0xff >> excess) }
        let r = BigUInt(bytes: bytes)
        return r
    }
}
