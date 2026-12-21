// Ported from the user-owned WatchGPT SwiftRTC stack (5c0d1044f9a6).
// Teamz changes and provenance are documented in docs/rtc.md.
import Foundation
import CryptoKit
import CommonCrypto
import Security

enum RTCCrypto {
    static func sha256(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }
    static func hmac(_ secret: Data, _ data: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: secret)))
    }
    /// TLS 1.2 P_SHA256. All key exchange, signatures and AEAD use Apple APIs.
    static func prf(secret: Data, label: String, seed: Data, count: Int) -> Data {
        precondition(count >= 0 && count <= 4096)
        let seed = Data(label.utf8) + seed
        var a = hmac(secret, seed), output = Data()
        while output.count < count { output.append(hmac(secret, a + seed)); a = hmac(secret, a) }
        return Data(output.prefix(count))
    }
    static func aesBlock(key: Data, block: Data) throws -> Data {
        guard [16, 32].contains(key.count), block.count == 16 else { throw SwiftRTCError("Invalid AES block.") }
        var output = Data(count: 16), written = 0
        let status = key.withUnsafeBytes { key in block.withUnsafeBytes { input in output.withUnsafeMutableBytes { output in
            CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionECBMode),
                key.baseAddress, key.count, nil, input.baseAddress, 16, output.baseAddress, 16, &written)
        } } }
        guard status == kCCSuccess, written == 16 else { throw SwiftRTCError("Apple AES operation failed.") }
        return output
    }
    static func seal(_ plaintext: Data, key: SymmetricKey, nonce: Data, aad: Data) throws -> Data {
        let box = try AES.GCM.seal(plaintext, using: key, nonce: AES.GCM.Nonce(data: nonce), authenticating: aad)
        return box.ciphertext + box.tag
    }
    static func open(_ ciphertext: Data, key: SymmetricKey, nonce: Data, aad: Data) throws -> Data {
        guard ciphertext.count >= 16 else { throw SwiftRTCError("Truncated authenticated packet.") }
        let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce),
            ciphertext: ciphertext.dropLast(16), tag: ciphertext.suffix(16))
        return try AES.GCM.open(box, using: key, authenticating: aad)
    }
}

/// A transient self-signed identity, authenticated by its SDP fingerprint.
struct RTCIdentity {
    let key = P256.Signing.PrivateKey()
    let certificate: Data
    var fingerprint: Data { RTCCrypto.sha256(certificate) }

    init() throws {
        func node(_ tag: UInt8, _ contents: Data) -> Data {
            var result = Data([tag])
            if contents.count < 128 { result.append(UInt8(contents.count)) }
            else if contents.count <= 255 { result.append(contentsOf: [0x81, UInt8(contents.count)]) }
            else { result.append(0x82); result.rtc16(UInt16(contents.count)) }
            result.append(contents); return result
        }
        func sequence(_ contents: Data) -> Data { node(0x30, contents) }
        let signatureAlgorithm = sequence(node(0x06, Data([0x2a,0x86,0x48,0xce,0x3d,0x04,0x03,0x02])))
        let name = sequence(node(0x31, sequence(node(0x06, Data([0x55,0x04,0x03])) + node(0x0c, Data("Teamz".utf8)))))
        let formatter = DateFormatter(); formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0); formatter.dateFormat = "yyMMddHHmmss'Z'"
        let before = formatter.string(from: Date.now.addingTimeInterval(-86400))
        let after = formatter.string(from: Date.now.addingTimeInterval(86400 * 365))
        let validity = sequence(node(0x17, Data(before.utf8)) + node(0x17, Data(after.utf8)))
        let publicAlgorithm = sequence(node(0x06, Data([0x2a,0x86,0x48,0xce,0x3d,0x02,0x01])) +
            node(0x06, Data([0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07])))
        let publicKey = sequence(publicAlgorithm + node(0x03, Data([0]) + key.publicKey.x963Representation))
        var serial = try RTCRandom.bytes(16); serial[0] &= 0x7f; serial[0] |= 1
        let tbs = sequence(node(0xa0, node(0x02, Data([2]))) + node(0x02, serial) +
            signatureAlgorithm + name + validity + name + publicKey)
        let signature = try key.signature(for: tbs).derRepresentation
        certificate = sequence(tbs + signatureAlgorithm + node(0x03, Data([0]) + signature))
        guard SecCertificateCreateWithData(nil, certificate as CFData) != nil else {
            throw SwiftRTCError("Could not create a DTLS identity.")
        }
    }
}

/// A replay window is committed only after authentication succeeds.
struct RTCReplayWindow {
    private(set) var highest: UInt64?
    private var bits: [UInt64]
    private let capacity: Int
    init(capacity: Int = 64) {
        precondition((64...1024).contains(capacity) && capacity % 64 == 0)
        self.capacity = capacity; bits = Array(repeating: 0, count: capacity / 64)
    }
    /// Resume a retired SSRC conservatively: all packet indices up to the
    /// recorded high-water mark are rejected, including previously unseen gaps.
    init(retiredThrough highest: UInt64, capacity: Int = 1024) {
        precondition((64...1024).contains(capacity) && capacity % 64 == 0)
        self.capacity = capacity; self.highest = highest
        bits = Array(repeating: UInt64.max, count: capacity / 64)
    }
    func accepts(_ index: UInt64) -> Bool {
        guard let highest, index <= highest else { return true }
        let distance = highest - index
        return distance < capacity && bits[Int(distance / 64)] & (UInt64(1) << (distance % 64)) == 0
    }
    mutating func commit(_ index: UInt64) {
        if let highest, index <= highest {
            let distance = highest - index
            guard distance < capacity else { return }
            bits[Int(distance / 64)] |= UInt64(1) << (distance % 64)
        } else {
            let shift = highest.map { index - $0 } ?? UInt64(capacity)
            if shift >= capacity { bits = Array(repeating: 0, count: bits.count) }
            else {
                let words = Int(shift / 64), count = Int(shift % 64)
                for destination in stride(from: bits.count - 1, through: 0, by: -1) {
                    let source = destination - words
                    let upper = source >= 0 ? bits[source] << count : 0
                    let lower = count > 0 && source > 0 ? bits[source - 1] >> (64 - count) : 0
                    bits[destination] = upper | lower
                }
            }
            bits[0] |= 1; highest = index
        }
    }
    func extendedRTPIndex(_ sequence: UInt16) -> UInt64 {
        guard let highest else { return UInt64(sequence) }
        let low = Int(highest & 65535), current = Int(sequence), rollover = highest & ~UInt64(65535)
        if current < low && low - current > 32768 { return rollover + 65536 + UInt64(sequence) }
        if current > low && current - low > 32768 && rollover >= 65536 { return rollover - 65536 + UInt64(sequence) }
        return rollover + UInt64(sequence)
    }
}
