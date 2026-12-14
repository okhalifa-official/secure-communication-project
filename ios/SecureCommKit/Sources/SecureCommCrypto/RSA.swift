import Foundation

public struct RSAPublicKey { public let e: BigUInt; public let n: BigUInt
    public init(e: BigUInt, n: BigUInt) { self.e = e; self.n = n } }
public struct RSAPrivateKey { public let d: BigUInt; public let n: BigUInt
    public init(d: BigUInt, n: BigUInt) { self.d = d; self.n = n } }

public enum RSA {
    private static let smallPrimes: [UInt32] = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97]

    static func isProbablePrime(_ n: BigUInt, rounds: Int = 40) -> Bool {
        if n < BigUInt(2) { return false }
        if n == BigUInt(2) || n == BigUInt(3) { return true }
        if !n.isOdd { return false }
        for p in smallPrimes {
            if n == BigUInt(UInt64(p)) { return true }
            if n.divModSmall(p).1 == 0 { return false }
        }
        let one = BigUInt(1)
        let nm1 = n - one
        var d = nm1, r = 0
        while !d.isOdd { d = d.shiftedRight(1); r += 1 }
        for _ in 0..<rounds {
            // base in [2, n-2]
            let a = BigUInt.random(bits: n.bitWidth) % (n - BigUInt(3)) + BigUInt(2)
            var x = a.modPow(d, n)
            if x == one || x == nm1 { continue }
            var composite = true
            if r > 1 {
                for _ in 0..<(r - 1) {
                    x = (x * x) % n
                    if x == nm1 { composite = false; break }
                }
            }
            if composite { return false }
        }
        return true
    }

    static func randomPrime(bits: Int) -> BigUInt {
        while true {
            var c = BigUInt.random(bits: bits)
            // set the top TWO bits (so p*q has exactly 2*bits bits) and the low bit
            for k in [bits - 1, bits - 2] where !c.bit(k) { c = c + BigUInt(1).shiftedLeft(k) }
            if !c.isOdd { c = c + BigUInt(1) }
            if isProbablePrime(c) { return c }
        }
    }

    public static func generateKeypair(bits: Int) -> (RSAPublicKey, RSAPrivateKey) {
        let half = bits / 2
        while true {
            let p = randomPrime(bits: half)
            var q = randomPrime(bits: half)
            while q == p { q = randomPrime(bits: half) }
            let n = p * q
            let phi = (p - BigUInt(1)) * (q - BigUInt(1))
            var e = BigUInt(65537)
            while BigUInt.gcd(e, phi) != BigUInt(1) { e = e + BigUInt(2) }
            guard let d = e.modInverse(phi) else { continue }
            return (RSAPublicKey(e: e, n: n), RSAPrivateKey(d: d, n: n))
        }
    }

    /// m = 0x01 || data (big-endian int); c = m^e mod n; fixed modulus-width output.
    public static func encrypt(_ data: [UInt8], _ pub: RSAPublicKey) -> [UInt8] {
        let m = BigUInt(bytes: [0x01] + data)
        let c = m.modPow(pub.e, pub.n)
        return c.toBytes(width: (pub.n.bitWidth + 7) / 8)
    }

    /// m = c^d mod n, minimal big-endian bytes, first (sentinel) byte dropped.
    public static func decrypt(_ data: [UInt8], _ priv: RSAPrivateKey) -> [UInt8] {
        let m = BigUInt(bytes: data).modPow(priv.d, priv.n)
        return Array(m.toBytes().dropFirst())
    }
}
