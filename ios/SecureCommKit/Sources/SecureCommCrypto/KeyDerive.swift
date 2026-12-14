import Foundation
import CryptoKit

/// sha256(passphrase utf8)[:keyLen]
public func deriveWeakKey(passphrase: String, keyLen: Int) -> [UInt8] {
    Array(SHA256.hash(data: Data(passphrase.utf8)).prefix(keyLen))
}

/// sha256(":".join(sorted([a, b])).utf8).hexdigest()
public func sessionId(nonceA: String, nonceB: String) -> String {
    // Python sorts str by code point; compare unicode scalars, not Swift String ordering.
    let a = Array(nonceA.unicodeScalars.map { $0.value }), b = Array(nonceB.unicodeScalars.map { $0.value })
    let (lo, hi) = a.lexicographicallyPrecedes(b) ? (nonceA, nonceB) : (nonceB, nonceA)
    let joined = lo + ":" + hi
    return SHA256.hash(data: Data(joined.utf8)).map { String(format: "%02x", $0) }.joined()
}
