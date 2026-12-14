import Foundation

/// Handshake (section 3) and RSA key exchange (section 4) of PROTOCOL.md.
enum Handshake {
    static let proto = "1.0"

    /// Initiator sends first then receives; responder receives first then sends.
    static func run(conn: ControlConnection, localName: String, initiator: Bool) throws -> (peerName: String, sessionId: String) {
        let myNonce = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        let mine: [String: Any] = ["name": localName, "nonce": myNonce, "proto": proto]
        var theirs: [String: Any]
        if initiator {
            try conn.sendJSON(mine)
            theirs = try conn.receiveJSON(timeout: 30)
        } else {
            theirs = try conn.receiveJSON(timeout: 30)
            try conn.sendJSON(mine)
        }
        guard let peerName = theirs["name"] as? String,
              let peerNonce = theirs["nonce"] as? String,
              let peerProto = theirs["proto"] as? String else {
            throw NetError.msg("malformed handshake message")
        }
        guard peerProto == proto else { throw NetError.msg("protocol version mismatch (\(peerProto))") }
        return (peerName, sessionId(nonceA: myNonce, nonceB: peerNonce))
    }
}

enum KeyExchange {
    static func b64(_ b: [UInt8]) -> String { Data(b).base64EncodedString() }

    /// Initiator: receives responder's RSA pub, sends wrapped session key. Run OFF the main thread.
    static func initiator(conn: ControlConnection, cipher: CipherChoice, passphrase: String) throws -> (KeyMaterial, strong: Bool) {
        let raw = try conn.receive(timeout: 120)   // responder may be generating its RSA keypair
        let pub = try parseRSAPub(raw)
        guard pub.n.bitWidth >= 256, pub.e.isOdd, pub.e > BigUInt(1) else {
            throw NetError.msg("peer sent an unusable RSA public key")
        }
        let algo = cipher.algo
        let strong = passphrase.isEmpty
        let key = strong ? randomBytes(algo.keyLen) : deriveWeakKey(passphrase: passphrase, keyLen: algo.keyLen)
        let widthBytes = (pub.n.bitWidth + 7) / 8
        guard key.count < widthBytes else { throw NetError.msg("RSA modulus too small for the session key") }
        let wrapped = RSA.encrypt(key, pub)
        let salt = randomBytes(8)
        try conn.sendJSON(["enc_key": b64(wrapped), "algo": cipher.wire, "salt": b64(salt)])
        return (KeyMaterial(key: key, algo: algo, salt: salt), strong)
    }

    /// Responder: generates RSA keypair (slow; off main thread), sends pub, receives wrapped key.
    static func responder(conn: ControlConnection) throws -> KeyMaterial {
        let (pub, priv) = RSA.generateKeypair(bits: 1024)
        // Raw JSON so the big integer n is emitted as an exact JSON number.
        let json = "{\"rsa_pub\":[\(pub.e.description),\(pub.n.description)]}"
        try conn.send(payload: Data(json.utf8))
        let msg = try conn.receiveJSON(timeout: 60)
        guard let encB64 = msg["enc_key"] as? String, let enc = Data(base64Encoded: encB64),
              let algoStr = msg["algo"] as? String,
              let saltB64 = msg["salt"] as? String, let salt = Data(base64Encoded: saltB64) else {
            throw NetError.msg("malformed key-exchange message")
        }
        let algo: Algo
        switch algoStr.uppercased() {
        case "AES": algo = .aes
        case "DES": algo = .des
        default: throw NetError.msg("unsupported algo '\(algoStr)'")
        }
        guard salt.count == 8 else { throw NetError.msg("bad salt length \(salt.count)") }
        let key = RSA.decrypt([UInt8](enc), priv)
        guard key.count == algo.keyLen else { throw NetError.msg("decrypted key has wrong length (\(key.count))") }
        return KeyMaterial(key: key, algo: algo, salt: [UInt8](salt))
    }

    /// Extract the two integer tokens of {"rsa_pub":[e, n]} straight from the bytes,
    /// never via Double, so n keeps all its bits.
    static func parseRSAPub(_ data: Data) throws -> RSAPublicKey {
        let s = String(decoding: data, as: UTF8.self)
        guard let k = s.range(of: "\"rsa_pub\""),
              let open = s[k.upperBound...].firstIndex(of: "["),
              let close = s[open...].firstIndex(of: "]") else {
            throw NetError.msg("missing rsa_pub")
        }
        let inner = s[s.index(after: open)..<close]
        let toks = inner.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        guard toks.count == 2,
              toks.allSatisfy({ !$0.isEmpty && $0.allSatisfy { $0.isASCII && $0.isNumber } }),
              let e = BigUInt(decimal: toks[0]), let n = BigUInt(decimal: toks[1]) else {
            throw NetError.msg("malformed rsa_pub")
        }
        return RSAPublicKey(e: e, n: n)
    }
}
