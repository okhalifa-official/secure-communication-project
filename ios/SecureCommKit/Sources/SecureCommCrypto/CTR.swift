public enum Algo {
    case aes, des
    public var blockSize: Int { self == .aes ? 16 : 8 }
    public var keyLen: Int { self == .aes ? 16 : 8 }
}

public let blocksPerPacket = 128
public let ctrHeaderBytes = 4

/// CTR transform of a packet (4-byte BE seq header left clear + payload). Symmetric.
public func ctrTransform(packet: [UInt8], key: [UInt8], algo: Algo, salt: [UInt8]) -> [UInt8] {
    let header = Array(packet.prefix(ctrHeaderBytes))
    let payload = Array(packet.dropFirst(ctrHeaderBytes))
    var seq: UInt64 = 0
    for b in header { seq = (seq << 8) | UInt64(b) }
    let bs = algo.blockSize
    // base = salt * 2^32 + (seq & 0xFFFFFFFF)
    let base = BigUInt(bytes: salt).shiftedLeft(32) + BigUInt(seq & 0xFFFF_FFFF)
    let scaled = base * BigUInt(UInt64(blocksPerPacket))
    let encryptBlock: ([UInt8]) -> [UInt8]
    switch algo {
    case .aes: let c = AES128(key: key); encryptBlock = c.encryptBlock
    case .des: let c = DES(key: key); encryptBlock = c.encryptBlock
    }
    let nBlocks = (payload.count + bs - 1) / bs
    var keystream = [UInt8](); keystream.reserveCapacity(nBlocks * bs)
    for j in 0..<nBlocks {
        // (base*128 + j) mod 2^(8*bs): low bs bytes, big-endian
        let ctr = (scaled + BigUInt(UInt64(j))).toBytes(width: bs)
        keystream += encryptBlock(ctr)
    }
    var out = header
    out.reserveCapacity(packet.count)
    for i in 0..<payload.count { out.append(payload[i] ^ keystream[i]) }
    return out
}
