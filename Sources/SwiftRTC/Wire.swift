// Ported from the user-owned WatchGPT SwiftRTC stack (5c0d1044f9a6).
// Teamz changes and provenance are documented in docs/rtc.md.
import Foundation
import Security

public struct SwiftRTCError: LocalizedError, Sendable, Equatable {
    public let message: String
    public let isNetworkFailure: Bool
    public var errorDescription: String? { message }
    init(_ message: String, isNetworkFailure: Bool = false) {
        self.message = message; self.isNetworkFailure = isNetworkFailure
    }
}

/// Bounds-checked network-byte-order parsing, also used by malformed-packet tests.
struct RTCReader {
    let bytes: Data
    private(set) var offset = 0
    var remaining: Int { bytes.count - offset }
    init(_ bytes: Data) { self.bytes = Data(bytes) }
    private mutating func readRange(_ count: Int) throws -> Range<Int> {
        guard count >= 0, count <= remaining else {
            throw SwiftRTCError("Truncated transport packet at \(offset): need \(count), have \(remaining).")
        }
        let start = offset
        offset += count
        return start..<offset
    }
    mutating func take(_ count: Int) throws -> Data {
        let range = try readRange(count)
        return bytes.subdata(in: range)
    }
    mutating func takeView(_ count: Int) throws -> Data {
        bytes[try readRange(count)]
    }
    mutating func integer(_ count: Int) throws -> UInt64 {
        guard (1...8).contains(count) else { throw SwiftRTCError("Invalid integer width.") }
        let range = try readRange(count)
        return range.reduce(UInt64(0)) { ($0 << 8) | UInt64(bytes[$1]) }
    }
    mutating func u8() throws -> UInt8 { UInt8(try integer(1)) }
    mutating func u16() throws -> UInt16 { UInt16(try integer(2)) }
    mutating func u24() throws -> Int { Int(try integer(3)) }
    mutating func u32() throws -> UInt32 { UInt32(try integer(4)) }
}

extension Data {
    mutating func rtcInteger(_ value: UInt64, bytes count: Int) {
        precondition((1...8).contains(count))
        for shift in stride(from: (count - 1) * 8, through: 0, by: -8) {
            append(UInt8(truncatingIfNeeded: value >> shift))
        }
    }
    mutating func rtc16(_ value: UInt16) { rtcInteger(UInt64(value), bytes: 2) }
    mutating func rtc24(_ value: Int) { rtcInteger(UInt64(value), bytes: 3) }
    mutating func rtc32(_ value: UInt32) { rtcInteger(UInt64(value), bytes: 4) }
    mutating func rtcSet16(_ value: Int, at index: Int) {
        precondition(value >= 0 && value <= 65535 && index >= 0 && index + 2 <= count)
        self[index] = UInt8(value >> 8); self[index + 1] = UInt8(value & 255)
    }
}

enum RTCRandom {
    static func bytes(_ count: Int) throws -> Data {
        guard count >= 0, count <= 65536 else { throw SwiftRTCError("Invalid random buffer size.") }
        if count == 0 { return Data() }
        var result = Data(count: count)
        let status = result.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, count, $0.baseAddress!) }
        guard status == errSecSuccess else { throw SwiftRTCError("System random generator unavailable.") }
        return result
    }
    static func text(_ count: Int) throws -> String {
        try bytes(count).map { String(format: "%02x", $0) }.joined()
    }
}

enum RTCCRC {
    private static let ieee = table(polynomial: 0xEDB88320)
    private static let castagnoli = table(polynomial: 0x82F63B78)
    private static func table(polynomial: UInt32) -> [UInt32] {
        (0..<256).map { index in
            var value = UInt32(index)
            for _ in 0..<8 { value = (value >> 1) ^ ((value & 1) == 1 ? polynomial : 0) }
            return value
        }
    }
    static func checksum(_ data: Data, castagnoli useCastagnoli: Bool = false) -> UInt32 {
        let values = useCastagnoli ? castagnoli : ieee
        return ~data.reduce(UInt32.max) { ($0 >> 8) ^ values[Int(($0 ^ UInt32($1)) & 255)] }
    }
}
