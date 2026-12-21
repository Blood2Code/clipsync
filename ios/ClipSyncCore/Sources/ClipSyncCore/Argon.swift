import Foundation

/// Argon2id (RFC 9106), version 1.3, written out in plain Swift so the package has no native dependency
/// (the Argon2Swift package does not build for arm64 CI). Checked against the master keys in tests/vectors/account.json.
enum Argon {
    static func hash(password: Data, salt: Data, kdf: Account.Kdf) throws -> Data {
        Data(argon2id(password: [UInt8](password), salt: [UInt8](salt), t: kdf.iterations, m: kdf.memoryKiB, p: kdf.parallelism, outLen: 32))
    }

    // MARK: BLAKE2b

    private static let iv: [UInt64] = [0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
                                       0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179]
    private static let sigma: [[Int]] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15], [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4], [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13], [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11], [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5], [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    ]

    @inline(__always) private static func rotr(_ x: UInt64, _ n: UInt64) -> UInt64 { (x >> n) | (x << (64 - n)) }

    static func blake2b(_ input: [UInt8], outLen: Int) -> [UInt8] {
        var h = iv
        h[0] ^= 0x01010000 ^ UInt64(outLen)
        var t: UInt64 = 0
        var msg = input
        if msg.isEmpty { msg = [] }
        var offset = 0
        func compress(_ block: ArraySlice<UInt8>, _ counter: UInt64, _ last: Bool) {
            var m = [UInt64](repeating: 0, count: 16)
            var padded = Array(block); padded += [UInt8](repeating: 0, count: 128 - padded.count)
            for i in 0..<16 { for b in 0..<8 { m[i] |= UInt64(padded[i * 8 + b]) << UInt64(8 * b) } }
            var v = h + iv
            v[12] ^= counter
            if last { v[14] = ~v[14] }
            func g(_ a: Int, _ b: Int, _ c: Int, _ d: Int, _ x: UInt64, _ y: UInt64) {
                v[a] = v[a] &+ v[b] &+ x; v[d] = rotr(v[d] ^ v[a], 32)
                v[c] = v[c] &+ v[d]; v[b] = rotr(v[b] ^ v[c], 24)
                v[a] = v[a] &+ v[b] &+ y; v[d] = rotr(v[d] ^ v[a], 16)
                v[c] = v[c] &+ v[d]; v[b] = rotr(v[b] ^ v[c], 63)
            }
            for r in 0..<12 {
                let s = sigma[r % 10]
                g(0, 4, 8, 12, m[s[0]], m[s[1]]); g(1, 5, 9, 13, m[s[2]], m[s[3]]); g(2, 6, 10, 14, m[s[4]], m[s[5]]); g(3, 7, 11, 15, m[s[6]], m[s[7]])
                g(0, 5, 10, 15, m[s[8]], m[s[9]]); g(1, 6, 11, 12, m[s[10]], m[s[11]]); g(2, 7, 8, 13, m[s[12]], m[s[13]]); g(3, 4, 9, 14, m[s[14]], m[s[15]])
            }
            for i in 0..<8 { h[i] ^= v[i] ^ v[i + 8] }
        }
        while msg.count - offset > 128 {
            t += 128
            compress(msg[offset..<offset + 128], t, false)
            offset += 128
        }
        t += UInt64(msg.count - offset)
        compress(msg[offset...], t, true)
        var out = [UInt8]()
        for w in h { for b in 0..<8 { out.append(UInt8((w >> UInt64(8 * b)) & 0xff)) } }
        return Array(out.prefix(outLen))
    }

    private static func le32(_ x: Int) -> [UInt8] { (0..<4).map { UInt8((x >> (8 * $0)) & 0xff) } }

    /// H' from RFC 9106 section 3.3: a hash with an output of any length.
    private static func longHash(_ x: [UInt8], _ outLen: Int) -> [UInt8] {
        if outLen <= 64 { return blake2b(le32(outLen) + x, outLen: outLen) }
        let r = (outLen + 31) / 32 - 2
        var v = blake2b(le32(outLen) + x, outLen: 64)
        var out = Array(v.prefix(32))
        for _ in 1..<r { v = blake2b(v, outLen: 64); out += v.prefix(32) }
        v = blake2b(v, outLen: outLen - 32 * r)
        return out + v
    }

    // MARK: the compression function G

    @inline(__always) private static func gb(_ v: UnsafeMutablePointer<UInt64>, _ a: Int, _ b: Int, _ c: Int, _ d: Int) {
        var va = v[a], vb = v[b], vc = v[c], vd = v[d]
        let mask: UInt64 = 0xffffffff
        va = va &+ vb &+ 2 &* (va & mask) &* (vb & mask); vd = rotr(vd ^ va, 32)
        vc = vc &+ vd &+ 2 &* (vc & mask) &* (vd & mask); vb = rotr(vb ^ vc, 24)
        va = va &+ vb &+ 2 &* (va & mask) &* (vb & mask); vd = rotr(vd ^ va, 16)
        vc = vc &+ vd &+ 2 &* (vc & mask) &* (vd & mask); vb = rotr(vb ^ vc, 63)
        v[a] = va; v[b] = vb; v[c] = vc; v[d] = vd
    }

    private static func permute(_ v: UnsafeMutablePointer<UInt64>) {
        gb(v, 0, 4, 8, 12); gb(v, 1, 5, 9, 13); gb(v, 2, 6, 10, 14); gb(v, 3, 7, 11, 15)
        gb(v, 0, 5, 10, 15); gb(v, 1, 6, 11, 12); gb(v, 2, 7, 8, 13); gb(v, 3, 4, 9, 14)
    }

    /// dst = G(x, y) (xored into dst when `xor`), blocks are 128 words.
    private static func fill(_ dst: UnsafeMutablePointer<UInt64>, _ x: UnsafePointer<UInt64>, _ y: UnsafePointer<UInt64>, xor: Bool) {
        var r = [UInt64](repeating: 0, count: 128), z = [UInt64](repeating: 0, count: 128)
        for i in 0..<128 { r[i] = x[i] ^ y[i]; z[i] = r[i] }
        z.withUnsafeMutableBufferPointer { zb in
            let p = zb.baseAddress!
            for i in 0..<8 { permute(p + 16 * i) }
            var tmp = [UInt64](repeating: 0, count: 16)
            tmp.withUnsafeMutableBufferPointer { tb in
                let t = tb.baseAddress!
                for i in 0..<8 {
                    for k in 0..<8 { t[2 * k] = p[2 * i + 16 * k]; t[2 * k + 1] = p[2 * i + 16 * k + 1] }
                    permute(t)
                    for k in 0..<8 { p[2 * i + 16 * k] = t[2 * k]; p[2 * i + 16 * k + 1] = t[2 * k + 1] }
                }
            }
        }
        for i in 0..<128 { let out = z[i] ^ r[i]; dst[i] = xor ? dst[i] ^ out : out }
    }

    // MARK: Argon2id

    static func argon2id(password: [UInt8], salt: [UInt8], t: Int, m: Int, p: Int, outLen: Int) -> [UInt8] {
        let version = 0x13, type = 2
        var h0in = le32(p) + le32(outLen) + le32(m) + le32(t) + le32(version) + le32(type)
        h0in += le32(password.count) + password + le32(salt.count) + salt + le32(0) + le32(0)
        let h0 = blake2b(h0in, outLen: 64)

        let blocks = 4 * p * (m / (4 * p))
        let laneLen = blocks / p, seg = laneLen / 4
        let mem = UnsafeMutablePointer<UInt64>.allocate(capacity: blocks * 128)
        mem.initialize(repeating: 0, count: blocks * 128)
        defer { mem.initialize(repeating: 0, count: blocks * 128); mem.deallocate() }

        func store(_ bytes: [UInt8], at block: Int) {
            for i in 0..<128 { var w: UInt64 = 0; for b in 0..<8 { w |= UInt64(bytes[i * 8 + b]) << UInt64(8 * b) }; mem[block * 128 + i] = w }
        }
        for lane in 0..<p {
            store(longHash(h0 + le32(0) + le32(lane), 1024), at: lane * laneLen)
            store(longHash(h0 + le32(1) + le32(lane), 1024), at: lane * laneLen + 1)
        }

        var zero = [UInt64](repeating: 0, count: 128), addr = zero, input = zero
        for pass in 0..<t {
            for slice in 0..<4 {
                for lane in 0..<p {
                    let independent = pass == 0 && slice < 2
                    var start = 0
                    if independent {
                        input = [UInt64](repeating: 0, count: 128)
                        input[0] = UInt64(pass); input[1] = UInt64(lane); input[2] = UInt64(slice)
                        input[3] = UInt64(blocks); input[4] = UInt64(t); input[5] = UInt64(type)
                    }
                    func nextAddresses() {
                        input[6] += 1
                        zero.withUnsafeBufferPointer { zp in input.withUnsafeBufferPointer { ip in addr.withUnsafeMutableBufferPointer { ap in fill(ap.baseAddress!, zp.baseAddress!, ip.baseAddress!, xor: false) } } }
                        let copy = addr
                        zero.withUnsafeBufferPointer { zp in copy.withUnsafeBufferPointer { cp in addr.withUnsafeMutableBufferPointer { ap in fill(ap.baseAddress!, zp.baseAddress!, cp.baseAddress!, xor: false) } } }
                    }
                    if pass == 0 && slice == 0 { start = 2; if independent { nextAddresses() } }
                    var cur = lane * laneLen + slice * seg + start
                    for i in start..<seg {
                        let prev = (cur % laneLen == 0) ? cur + laneLen - 1 : cur - 1
                        let pr: UInt64
                        if independent { if i % 128 == 0 { nextAddresses() }; pr = addr[i % 128] } else { pr = mem[prev * 128] }
                        let refLane = (pass == 0 && slice == 0) ? lane : Int((pr >> 32) % UInt64(p))
                        let same = refLane == lane
                        var area: Int
                        if pass == 0 {
                            if slice == 0 { area = i - 1 } else if same { area = slice * seg + i - 1 } else { area = slice * seg + (i == 0 ? -1 : 0) }
                        } else {
                            area = same ? laneLen - seg + i - 1 : laneLen - seg + (i == 0 ? -1 : 0)
                        }
                        var rel = pr & 0xffffffff
                        rel = (rel * rel) >> 32
                        let pos = UInt64(area) - 1 - ((UInt64(area) * rel) >> 32)
                        let base = pass == 0 ? 0 : (slice == 3 ? 0 : (slice + 1) * seg)
                        let ref = refLane * laneLen + (base + Int(pos)) % laneLen
                        fill(mem + cur * 128, mem + prev * 128, mem + ref * 128, xor: pass != 0)
                        cur += 1
                    }
                }
            }
        }
        var last = [UInt64](repeating: 0, count: 128)
        for lane in 0..<p { for i in 0..<128 { last[i] ^= mem[(lane * laneLen + laneLen - 1) * 128 + i] } }
        var bytes = [UInt8]()
        for w in last { for b in 0..<8 { bytes.append(UInt8((w >> UInt64(8 * b)) & 0xff)) } }
        return longHash(bytes, outLen)
    }
}
