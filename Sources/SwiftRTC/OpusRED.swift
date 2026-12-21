import Foundation

/// Bounded RFC 2198 Opus RED, accepting one previous 111/111 block only.
enum OpusRED {
    struct SenderHistory {
        private var previous: (payload: Data, timestamp: UInt32, sourceID: UUID?)?

        mutating func encode(_ primary: Data, timestamp: UInt32, sourceID: UUID?,
                             enabled: Bool, opusPT: UInt8, budget: Int) -> Data? {
            defer { previous = (primary, timestamp, sourceID) }
            // A new presentation audio generation must not carry the sound
            // that belonged to the previous source.
            guard enabled, let previous, previous.sourceID == sourceID else { return nil }
            return OpusRED.encode(primary: primary, previous: previous.payload, offset: timestamp &- previous.timestamp,
                                  opusPT: opusPT, budget: budget)
        }
    }

    struct Packet: Equatable {
        let primary: Data
        let previous: Data?
        let timestampOffset: UInt16?
    }
    static func decode(_ input: Data, opusPT: UInt8) -> Packet? {
        let bytes = [UInt8](input)
        guard !bytes.isEmpty, opusPT <= 127 else { return nil }
        if bytes[0] & 0x80 == 0 {
            guard bytes[0] == opusPT, bytes.count > 1 else { return nil }
            return Packet(primary: Data(bytes.dropFirst()), previous: nil, timestampOffset: nil)
        }
        guard bytes.count >= 6, bytes[0] & 0x7f == opusPT, bytes[4] == opusPT else { return nil }
        let offset = (UInt16(bytes[1]) << 6) | UInt16(bytes[2] >> 2)
        let count = (Int(bytes[2] & 3) << 8) | Int(bytes[3])
        guard offset > 0, count > 0, 5 + count < bytes.count else { return nil }
        return Packet(primary: Data(bytes[(5 + count)...]), previous: Data(bytes[5..<(5 + count)]), timestampOffset: offset)
    }
    static func encode(primary: Data, previous: Data, offset: UInt32, opusPT: UInt8, budget: Int) -> Data? {
        guard opusPT <= 127, !primary.isEmpty, !previous.isEmpty, previous.count <= 1023,
              offset > 0, offset <= 16383, 5 + previous.count + primary.count <= budget else { return nil }
        var result = Data([opusPT | 0x80, UInt8(offset >> 6), UInt8((offset & 63) << 2) | UInt8(previous.count >> 8), UInt8(previous.count & 255), opusPT])
        result.append(previous); result.append(primary); return result
    }
}
