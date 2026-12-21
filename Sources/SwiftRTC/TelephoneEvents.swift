import Foundation

/// RFC 4733 named events. Keep digits and packet contents out of diagnostics.
enum RTCTelephoneEvents {
    static let offered = [Format(payloadType: 126, samplesPerMillisecond: 48, events: 0x0fff),
                          Format(payloadType: 125, samplesPerMillisecond: 8, events: 0x0fff)]
    private static let digits = Array("0123456789*#")

    struct Format: Sendable, Equatable {
        let payloadType: UInt8
        let samplesPerMillisecond: UInt16
        let events: UInt16

        var attributes: [String] {
            let supported = events == 0x0fff ? "0-11"
                : (0..<12).filter { accepts(UInt8($0)) }.map(String.init).joined(separator: ",")
            return ["a=rtpmap:\(payloadType) telephone-event/\(samplesPerMillisecond * 1000)",
                    "a=fmtp:\(payloadType) \(supported)"]
        }

        func accepts(_ event: UInt8) -> Bool { event < 12 && events & (1 << event) != 0 }

        func accepts(_ payload: Data) -> Bool {
            guard payload.count == 4, let event = payload.first, accepts(event) else { return false }
            return payload[payload.startIndex + 1] & 0x40 == 0
                && (payload[payload.startIndex + 2] != 0 || payload[payload.startIndex + 3] != 0)
        }
    }

    static func code(_ digit: Character) -> UInt8? { digits.firstIndex(of: digit).map(UInt8.init) }

    static func formats(mappings: [UInt8: String], lines: [String]) -> [Format] {
        return [48, 8].compactMap { (rate: UInt16) -> Format? in
            let codec = "telephone-event/\(rate * 1000)"
            let types = mappings.keys.filter { pt in
                (96...127).contains(pt) && (mappings[pt] == codec || mappings[pt] == codec + "/1")
            }
            guard types.count == 1, let pt = types.first else { return nil }
            let prefix = "a=fmtp:\(pt) "
            let fmtp = lines.filter { $0.hasPrefix(prefix) }
            guard fmtp.count <= 1, let events = eventMask(fmtp.first.map { $0.dropFirst(prefix.count) }),
                  events != 0 else { return nil }
            return Format(payloadType: pt, samplesPerMillisecond: rate, events: events)
        }
    }

    private static func eventMask(_ value: Substring?) -> UInt16? {
        guard let value else { return 0x0fff }
        guard value.utf8.count <= 256,
              let events = value.split(separator: ";", maxSplits: 1, omittingEmptySubsequences: false).first else { return nil }
        var mask: UInt16 = 0
        for item in events.split(separator: ",", omittingEmptySubsequences: false) {
            let bounds = item.split(separator: "-", omittingEmptySubsequences: false)
            guard (1...2).contains(bounds.count), let first = UInt8(bounds[0].trimmingCharacters(in: .whitespaces)),
                  let last = UInt8(bounds[bounds.count - 1].trimmingCharacters(in: .whitespaces)), first <= last else { return nil }
            if first < 12 {
                for code in first...min(last, 11) { mask |= 1 << code }
            }
        }
        return mask
    }

    struct Tone {
        let event: UInt8
        let format: Format
        let timestamp: UInt32
        private(set) var deadline: UInt64
        private var packet = 0

        init(event: UInt8, format: Format, timestamp: UInt32, now: UInt64) {
            self.event = event
            self.format = format
            self.timestamp = timestamp
            deadline = now + 50
        }

        var finished: Bool { packet == 5 }

        mutating func next(now: UInt64) -> (payload: Data, marker: Bool)? {
            guard !finished, now >= deadline else { return nil }
            let marker = packet == 0
            let ended = packet >= 2
            let duration = UInt16(min(packet + 1, 3) * 50) * format.samplesPerMillisecond
            var payload = Data([event, ended ? 0x8a : 0x0a])
            payload.rtc16(duration)
            packet += 1
            deadline = now + 50
            return (payload, marker)
        }
    }
}
