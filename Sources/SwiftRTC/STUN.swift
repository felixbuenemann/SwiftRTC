// Ported from the user-owned WatchGPT SwiftRTC stack (5c0d1044f9a6).
// Teamz changes and provenance are documented in docs/rtc.md.
import Foundation
import CryptoKit

/// RFC 8489 short-term authentication, RFC 8445 ICE checks, RFC 5769 vectors.
struct RTCSTUN {
    struct Attribute: Sendable {
        let type: UInt16
        let value: Data
        let offset: Int
        init(_ type: UInt16, _ value: Data, offset: Int = 0) { self.type = type; self.value = value; self.offset = offset }
    }
    let type: UInt16
    let transaction: Data
    let attributes: [Attribute]
    private let packet: Data
    static let cookie = Data([0x21, 0x12, 0xa4, 0x42])

    init(_ data: Data) throws {
        guard data.count >= 20, data.count <= 2000 else { throw SwiftRTCError("Invalid STUN size.") }
        var reader = RTCReader(data)
        type = try reader.u16()
        let length = Int(try reader.u16())
        guard type & 0xc000 == 0, length % 4 == 0, length == reader.remaining - 16,
              try reader.take(4) == Self.cookie else { throw SwiftRTCError("Invalid STUN header.") }
        transaction = try reader.take(12)
        var values: [Attribute] = []
        var integrity = false, fingerprint = false
        while reader.remaining > 0 {
            guard !fingerprint else { throw SwiftRTCError("STUN fingerprint must be last.") }
            let offset = reader.offset
            let kind = try reader.u16(), count = Int(try reader.u16())
            let value = try reader.take(count)
            _ = try reader.take((4 - count % 4) % 4)
            guard !integrity || kind == 0x8028 else { throw SwiftRTCError("Unauthenticated STUN attribute.") }
            if kind == 0x0008 {
                guard !integrity, count == 20 else { throw SwiftRTCError("Invalid STUN integrity.") }
                integrity = true
            }
            if kind == 0x8028 {
                guard count == 4 else { throw SwiftRTCError("Invalid STUN fingerprint.") }
                fingerprint = true
                var crc = Data(); crc.rtc32(RTCCRC.checksum(Data(data.prefix(offset))) ^ 0x5354554e)
                guard value == crc else { throw SwiftRTCError("STUN fingerprint mismatch.") }
            }
            values.append(Attribute(kind, value, offset: offset))
            guard values.count <= 32 else { throw SwiftRTCError("Too many STUN attributes.") }
        }
        attributes = values; packet = Data(data)
    }

    func authenticated(password: String) -> Bool {
        guard let attribute = attributes.first(where: { $0.type == 0x0008 }) else { return false }
        var prefix = Data(packet.prefix(attribute.offset))
        prefix.rtcSet16(attribute.offset + 24 - 20, at: 2)
        return HMAC<Insecure.SHA1>.isValidAuthenticationCode(attribute.value, authenticating: prefix,
            using: SymmetricKey(data: Data(password.utf8)))
    }
    func value(_ type: UInt16) -> Data? { attributes.first { $0.type == type }?.value }

    static func encode(type: UInt16, transaction: Data, attributes: [Attribute], password: String) throws -> Data {
        guard transaction.count == 12 else { throw SwiftRTCError("Invalid STUN transaction.") }
        var result = Data(); result.rtc16(type); result.rtc16(0)
        result.append(cookie); result.append(transaction)
        for attribute in attributes {
            guard attribute.value.count <= 1024, ![0x0008, 0x8028].contains(attribute.type) else {
                throw SwiftRTCError("Invalid STUN attribute.")
            }
            result.rtc16(attribute.type); result.rtc16(UInt16(attribute.value.count)); result.append(attribute.value)
            result.append(Data(repeating: 0, count: (4 - attribute.value.count % 4) % 4))
        }
        guard result.count <= 1900 else { throw SwiftRTCError("STUN packet is too large.") }
        result.rtcSet16(result.count + 24 - 20, at: 2)
        let authentication = HMAC<Insecure.SHA1>.authenticationCode(for: result, using: SymmetricKey(data: Data(password.utf8)))
        result.rtc16(0x0008); result.rtc16(20); result.append(contentsOf: authentication)
        result.rtcSet16(result.count + 8 - 20, at: 2)
        let fingerprint = RTCCRC.checksum(result) ^ 0x5354554e
        result.rtc16(0x8028); result.rtc16(4); result.rtc32(fingerprint)
        return result
    }

    static func bindingRequest(transaction: Data, localUfrag: String, remoteUfrag: String,
                               remotePassword: String, tieBreaker: UInt64, nominate: Bool, isControlling: Bool = true) throws -> Data {
        var priority = Data(); priority.rtc32(1_862_270_975)
        var controlling = Data(); controlling.rtcInteger(tieBreaker, bytes: 8)
        var attributes = [Attribute(0x0006, Data("\(remoteUfrag):\(localUfrag)".utf8)),
                          Attribute(0x0024, priority), Attribute(isControlling ? 0x802a : 0x8029, controlling)]
        if nominate && isControlling { attributes.append(Attribute(0x0025, Data())) }
        return try encode(type: 0x0001, transaction: transaction, attributes: attributes, password: remotePassword)
    }

    static func bindingResponse(transaction: Data, address: Data, port: UInt16, password: String) throws -> Data {
        guard [4, 16].contains(address.count) else { throw SwiftRTCError("Invalid ICE address.") }
        var mapped = Data([0, address.count == 4 ? 1 : 2]); mapped.rtc16(port ^ 0x2112)
        let mask = cookie + transaction
        mapped.append(contentsOf: address.enumerated().map { $0.element ^ mask[$0.offset] })
        return try encode(type: 0x0101, transaction: transaction, attributes: [Attribute(0x0020, mapped)], password: password)
    }
}
