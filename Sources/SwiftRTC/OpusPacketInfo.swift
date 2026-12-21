// Ported from the user-owned WatchGPT SwiftRTC stack (5c0d1044f9a6).
// Teamz changes and provenance are documented in docs/rtc.md.
import Foundation

/// RFC 6716 packet framing and SILK LBRR-presence inspection. This does not
/// decode or modify audio. See sections 3 and 4.2.3:
/// https://www.rfc-editor.org/rfc/rfc6716.html#section-4.2.3
struct OpusPacketInfo {
    enum Mode: String { case silk, hybrid, celt }
    let mode: Mode
    let samples: Int
    let hasFEC: Bool

    init?(_ packet: Data) {
        guard !packet.isEmpty, packet.count <= 2000 else { return nil }
        let bytes = [UInt8](packet), toc = bytes[0], configuration = Int(toc >> 3)
        mode = configuration >= 16 ? .celt : (configuration >= 12 ? .hybrid : .silk)
        let perFrame: Int
        if configuration >= 16 { perFrame = 120 << (configuration & 3) }
        else if configuration >= 12 { perFrame = 480 << (configuration & 1) }
        else { perFrame = configuration & 3 == 3 ? 2880 : 480 << (configuration & 3) }
        var offset = 1, end = bytes.count, frameCount = 1, firstSize = 0
        func readLength() -> Int? {
            guard offset < end else { return nil }
            let first = Int(bytes[offset]); offset += 1
            if first < 252 { return first }
            guard offset < end else { return nil }
            let second = Int(bytes[offset]); offset += 1
            return first + 4 * second
        }
        switch toc & 3 {
        case 0: firstSize = end - offset
        case 1:
            frameCount = 2
            guard (end - offset) % 2 == 0 else { return nil }
            firstSize = (end - offset) / 2
        case 2:
            frameCount = 2
            guard let length = readLength(), length <= end - offset else { return nil }
            guard end - offset - length <= 1275 else { return nil }
            firstSize = length
        default:
            guard offset < end else { return nil }
            let flags = bytes[offset]; offset += 1; frameCount = Int(flags & 63)
            guard (1...48).contains(frameCount) else { return nil }
            if flags & 64 != 0 {
                var padding = 0
                while true {
                    guard offset < end else { return nil }
                    let value = Int(bytes[offset]); offset += 1
                    padding += value == 255 ? 254 : value
                    guard padding <= end - offset else { return nil }
                    if value != 255 { break }
                }
                end -= padding
            }
            if flags & 128 != 0 {
                var sum = 0
                for index in 0..<(frameCount - 1) {
                    guard let length = readLength(), length <= 1275 else { return nil }
                    if index == 0 { firstSize = length }
                    sum += length
                }
                guard sum <= end - offset, end - offset - sum <= 1275 else { return nil }
                if frameCount == 1 { firstSize = end - offset }
            } else {
                guard (end - offset) % frameCount == 0 else { return nil }
                firstSize = (end - offset) / frameCount
            }
        }
        samples = perFrame * frameCount
        guard samples <= 5760, firstSize >= 0, firstSize <= 1275, offset + firstSize <= end else { return nil }
        if mode == .celt || firstSize == 0 {
            hasFEC = false
        } else {
            // RFC 6716 section 4.2.3: each channel starts with its VAD
            // flags, then one LBRR flag. Uniform binary coding places these
            // flags at the beginning of the compressed frame's first byte.
            let vadBits = max(1, perFrame / 960)
            let midFlag: UInt8 = 1 << (7 - vadBits)
            let sideFlag: UInt8 = toc & 4 == 0 ? 0 : midFlag >> (vadBits + 1)
            hasFEC = bytes[offset] & (midFlag | sideFlag) != 0
        }
    }
}
