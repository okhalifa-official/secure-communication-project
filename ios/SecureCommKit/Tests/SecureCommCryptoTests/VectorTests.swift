import XCTest
@testable import SecureCommCrypto

private func hex(_ s: String) -> [UInt8] {
    var out = [UInt8](); var i = s.startIndex
    while i < s.endIndex {
        let j = s.index(i, offsetBy: 2)
        out.append(UInt8(s[i..<j], radix: 16)!); i = j
    }
    return out
}
private func hexStr(_ b: [UInt8]) -> String { b.map { String(format: "%02x", $0) }.joined() }

private func loadVectors() throws -> [String: Any] {
    let url = try XCTUnwrap(Bundle.module.url(forResource: "CryptoVectors", withExtension: "json"))
    return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
}

final class VectorTests: XCTestCase {
    func testAES() throws {
        let v = try loadVectors()
        for name in ["aes_block", "aes_block2"] {
            let t = v[name] as! [String: String]
            let aes = AES128(key: hex(t["key"]!))
            XCTAssertEqual(hexStr(aes.encryptBlock(hex(t["plaintext"]!))), t["ciphertext"]!, name)
            XCTAssertEqual(hexStr(aes.decryptBlock(hex(t["ciphertext"]!))), t["plaintext"]!, name)
        }
    }

    func testDES() throws {
        let t = try loadVectors()["des_block"] as! [String: String]
        let des = DES(key: hex(t["key"]!))
        XCTAssertEqual(hexStr(des.encryptBlock(hex(t["plaintext"]!))), t["ciphertext"]!)
        XCTAssertEqual(hexStr(des.decryptBlock(hex(t["ciphertext"]!))), t["plaintext"]!)
    }

    func testBigUIntBasics() {
        let a = BigUInt(decimal: "123456789012345678901234567890123456789")!
        XCTAssertEqual(a.description, "123456789012345678901234567890123456789")
        let b = BigUInt(decimal: "987654321987654321")!
        let (q, r) = a.divMod(b)
        XCTAssertEqual(q * b + r, a)
        XCTAssertTrue(r < b)
        XCTAssertEqual(BigUInt(bytes: [0, 0, 1, 0]).toBytes(), [1, 0])
        XCTAssertEqual(BigUInt(bytes: [1, 2]).toBytes(width: 4), [0, 0, 1, 2])
    }

    func testModPow() throws {
        let t = try loadVectors()["modpow"] as! [String: String]
        let r = BigUInt(decimal: t["base"]!)!.modPow(BigUInt(decimal: t["exp"]!)!, BigUInt(decimal: t["mod"]!)!)
        XCTAssertEqual(r.description, t["result"]!)
    }

    func testRSAVector() throws {
        let t = try loadVectors()["rsa"] as! [String: Any]
        let n = BigUInt(decimal: t["n"] as! String)!
        let pub = RSAPublicKey(e: BigUInt(UInt64(t["e"] as! Int)), n: n)
        let priv = RSAPrivateKey(d: BigUInt(decimal: t["d"] as! String)!, n: n)
        let data = hex(t["data"] as! String), ct = t["ciphertext"] as! String
        XCTAssertEqual(hexStr(RSA.encrypt(data, pub)), ct)
        XCTAssertEqual(RSA.decrypt(hex(ct), priv), data)
    }

    func testRSAGeneratedRoundTrip() {
        let (pub, priv) = RSA.generateKeypair(bits: 512)
        XCTAssertEqual(pub.n.bitWidth, 512)
        for _ in 0..<3 {
            let data = (0..<16).map { _ in UInt8.random(in: 0...255) }
            XCTAssertEqual(RSA.decrypt(RSA.encrypt(data, pub), priv), data)
        }
    }

    func testCTR() throws {
        let cases = try loadVectors()["ctr"] as! [[String: Any]]
        XCTAssertFalse(cases.isEmpty)
        for c in cases {
            let algo: Algo = (c["algo"] as! String) == "AES" ? .aes : .des
            let seq = UInt32(c["seq"] as! Int)
            let header: [UInt8] = [UInt8(seq >> 24), UInt8((seq >> 16) & 0xff), UInt8((seq >> 8) & 0xff), UInt8(seq & 0xff)]
            let payload = hex(c["payload"] as! String)
            let key = hex(c["key"] as! String), salt = hex(c["salt"] as! String)
            let ct = ctrTransform(packet: header + payload, key: key, algo: algo, salt: salt)
            XCTAssertEqual(hexStr(ct), c["ciphertext"] as! String, "\(c["algo"]!) seq \(seq)")
            XCTAssertEqual(Array(ctrTransform(packet: ct, key: key, algo: algo, salt: salt).dropFirst(4)), payload)
        }
    }

    func testKeyDerive() throws {
        let v = try loadVectors()
        let d = v["derive"] as! [String: [String: String]]
        XCTAssertEqual(hexStr(deriveWeakKey(passphrase: d["aes_pass"]!["passphrase"]!, keyLen: 16)), d["aes_pass"]!["key"]!)
        XCTAssertEqual(hexStr(deriveWeakKey(passphrase: d["des_pass"]!["passphrase"]!, keyLen: 8)), d["des_pass"]!["key"]!)
        let s = v["session_id"] as! [String: String]
        XCTAssertEqual(sessionId(nonceA: s["nonce_a"]!, nonceB: s["nonce_b"]!), s["session_id"]!)
        XCTAssertEqual(sessionId(nonceA: s["nonce_b"]!, nonceB: s["nonce_a"]!), s["session_id"]!)
    }
}
