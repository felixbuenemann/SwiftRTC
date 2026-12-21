import Foundation

/// Constant-size counts only. The caller supplies authenticated, negotiated primary
/// Opus payloads; RED redundant copies are deliberately not counted a second time.
struct RTCOpusPacketChannels {
    private(set) var mono: UInt64 = 0
    private(set) var stereo: UInt64 = 0
    private(set) var invalid: UInt64 = 0
    mutating func observe(_ payload: Data) {
        // A packet whose framing parses (RFC 6716 section 3) has its channel count in
        // the TOC byte's stereo flag.
        switch OpusPacketInfo(payload).map({ _ in payload[payload.startIndex] & 0x04 == 0 ? 1 : 2 }) {
        case 1: if mono < .max { mono += 1 }
        case 2: if stereo < .max { stereo += 1 }
        default: if invalid < .max { invalid += 1 }
        }
    }
}
