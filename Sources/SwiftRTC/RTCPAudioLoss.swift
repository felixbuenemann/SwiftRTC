import Foundation

/// Extract an authenticated report block after SRTCP verification by the engine.
/// Reject the entire RTCP packet if its advertised report blocks are truncated.
enum RTCPAudioLoss {
    static func fraction(type: UInt8, reportCount: Int, body: Data, audioSSRC: UInt32) -> UInt8? {
        let prefix: Int
        switch type { case 200: prefix = 24; case 201: prefix = 4; default: return nil }
        guard (0...31).contains(reportCount), body.count >= prefix + reportCount * 24 else { return nil }
        let bytes = [UInt8](body)
        for index in 0..<reportCount {
            let start = prefix + index * 24
            let source = bytes[start..<(start + 4)].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
            if source == audioSSRC { return bytes[start + 4] }
        }
        return nil
    }
}
