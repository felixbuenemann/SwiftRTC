import Foundation

/// What the peer reports about the audio and video it receives from us: RFC 3550 report
/// blocks (loss, jitter and, from our last sender report, the round-trip time), and the
/// NACKs and PLIs for our camera. Summarised as one line for a call log.
struct RTCPeerFeedback {
    struct Block { let fractionLost: UInt8; let cumulativeLost: Int32; let jitter: UInt32; let rtt: Double? }
    private var audio: Block?, video: Block?
    private var reports = 0, videoNACKs = 0, videoPLIs = 0
    private var videoOctets: UInt32 = 0, since: UInt64 = 0

    /// Report blocks of a sender (200) or receiver (201) report.
    mutating func observe(type: UInt8, reportCount: Int, body: Data, audioSSRC: UInt32, videoSSRC: UInt32?) {
        guard type == 200 || type == 201 else { return }
        var reader = RTCReader(body)
        guard (try? reader.take(type == 200 ? 24 : 4)) != nil else { return }
        for _ in 0..<reportCount where reader.remaining >= 24 {
            guard let source = try? reader.u32(), let lost = try? reader.u32(), (try? reader.u32()) != nil,
                  let jitter = try? reader.u32(), let lastReport = try? reader.u32(), let delay = try? reader.u32() else { return }
            var rtt: Double?
            if lastReport != 0 {
                let ntp = Date.now.timeIntervalSince1970 + 2_208_988_800
                let middle = UInt32(truncatingIfNeeded: (UInt64(ntp) << 16) | UInt64((ntp - floor(ntp)) * 65536))
                let round = middle &- lastReport &- delay
                if round < 65536 * 10 { rtt = Double(round) * 1000 / 65536 }
            }
            let block = Block(fractionLost: UInt8(lost >> 24), cumulativeLost: Int32(bitPattern: lost << 8) >> 8, jitter: jitter, rtt: rtt)
            if source == audioSSRC { audio = block; reports += 1 }
            else if source == videoSSRC { video = block; reports += 1 }
        }
    }
    mutating func countNACKs(_ count: Int) { videoNACKs += count }
    mutating func countPLI() { videoPLIs += 1 }

    /// One line covering the time since the last one: at once when packets were lost or a
    /// key frame was requested, otherwise once a minute while video is sent. Quiet calls
    /// produce nothing, so a short call log is not crowded out.
    mutating func summary(now: UInt64, videoOctets octets: UInt32, videoActive: Bool) -> String? {
        let trouble = (video?.fractionLost ?? 0) > 0 || (audio?.fractionLost ?? 0) > 0 || videoNACKs > 0 || videoPLIs > 0
        let due = videoActive && now - since >= 60_000
        guard since > 0, trouble || due else {
            if since == 0 || !videoActive { reset(now: now, videoOctets: octets) }
            return nil
        }
        defer { reset(now: now, videoOctets: octets) }
        func percent(_ fraction: UInt8) -> String { String(format: "%.1f%%", Double(fraction) * 100 / 256) }
        func ms(_ value: Double?) -> String { value.map { "\(Int($0.rounded())) ms" } ?? "?" }
        var parts: [String] = []
        if videoActive {
            let seconds = max(Double(now - since) / 1000, 0.001)
            parts.append("video sent \(Int(Double(octets &- videoOctets) * 8 / 1000 / seconds)) kbit/s")
        }
        if let video {
            parts.append("video lost \(percent(video.fractionLost)) (\(video.cumulativeLost) total), jitter \(ms(Double(video.jitter) / 90)), rtt \(ms(video.rtt))")
        }
        parts.append("nacks \(videoNACKs), plis \(videoPLIs)")
        if let audio { parts.append("audio lost \(percent(audio.fractionLost)) (\(audio.cumulativeLost) total), rtt \(ms(audio.rtt))") }
        if reports == 0 { parts.append("no receiver reports") }
        return parts.joined(separator: "; ")
    }
    private mutating func reset(now: UInt64, videoOctets octets: UInt32) {
        self = RTCPeerFeedback(); since = now; videoOctets = octets
    }
}
