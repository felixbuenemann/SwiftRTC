import Foundation

/// Parses reception reports only after the engine has authenticated SRTCP.
/// No sender or reporter identifiers are retained in the resulting diagnostics.
struct RTCPVideoFeedback: Sendable, Equatable {
    let fractionLost: UInt8
    let extendedHighestSequence: UInt32

    static func parse(type: UInt8, reportCount: Int, body: Data, videoSSRC: UInt32) -> Self? {
        let prefix: Int
        switch type { case 200: prefix = 24; case 201: prefix = 4; default: return nil }
        guard (0...31).contains(reportCount), body.count >= prefix + reportCount * 24 else { return nil }
        let bytes = [UInt8](body)
        for index in 0..<reportCount {
            let offset = prefix + index * 24
            let ssrc = bytes[offset..<(offset + 4)].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
            guard ssrc == videoSSRC else { continue }
            let highest = bytes[(offset + 8)..<(offset + 12)].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
            return Self(fractionLost: bytes[offset + 4], extendedHighestSequence: highest)
        }
        return nil
    }
}
