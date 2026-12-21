import Foundation

/// One H.264 access unit. NAL units exclude AVCC length prefixes and Annex-B start codes.
public struct H264AccessUnit: Sendable, Equatable {
    /// A sharp key frame of a large screen with much text can exceed 1 MB.
    public static let maximumBytes = 2_097_152
    public let nalUnits: [Data]
    /// RTP's 90 kHz clock, modulo 2^32. Each stream owns its timestamp origin.
    public let timestamp: UInt32
    public var isKeyFrame: Bool { nalUnits.contains { $0.first.map { $0 & 31 == 5 } == true } }
    public init(nalUnits: [Data], timestamp: UInt32) throws {
        guard !nalUnits.isEmpty, nalUnits.count <= 256,
              nalUnits.reduce(0, { $0 + $1.count }) <= H264AccessUnit.maximumBytes,
              nalUnits.allSatisfy({ unit in unit.first.map { $0 & 0x80 == 0 && (1...23).contains($0 & 31) } ?? false }) else {
            throw SwiftRTCError("Invalid or oversized H.264 access unit.")
        }
        self.nalUnits = nalUnits.map { Data($0) }; self.timestamp = timestamp
    }

    public static func avcc(_ data: Data, lengthFieldBytes: Int = 4, timestamp: UInt32) throws -> Self {
        try data.withUnsafeBytes { try avccBytes($0, lengthFieldBytes: lengthFieldBytes, timestamp: timestamp) }
    }

    static func avccBytes(_ bytes: UnsafeRawBufferPointer, lengthFieldBytes: Int, timestamp: UInt32) throws -> Self {
        guard [1, 2, 4].contains(lengthFieldBytes), bytes.count <= H264AccessUnit.maximumBytes + 4 * 256 else { throw SwiftRTCError("Invalid AVCC data.") }
        var offset = 0
        var units: [Data] = []
        while offset < bytes.count {
            guard lengthFieldBytes <= bytes.count - offset else { throw SwiftRTCError("Truncated AVCC length prefix.") }
            let endOfLength = offset + lengthFieldBytes
            let length = bytes[offset..<endOfLength].reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
            guard length > 0, length <= UInt64(bytes.count - endOfLength), units.count < 256 else { throw SwiftRTCError("Invalid AVCC NAL length.") }
            units.append(Data(bytes: bytes.baseAddress!.advanced(by: endOfLength), count: Int(length)))
            offset = endOfLength + Int(length)
        }
        return try Self(nalUnits: units, timestamp: timestamp)
    }
    public var avcc: Data {
        var result = Data()
        for unit in nalUnits { result.rtc32(UInt32(unit.count)); result.append(unit) }
        return result
    }
}

/// RFC 6184 packetization-mode 1: single NAL, STAP-A, and FU-A. No interleaved mode.
public enum H264Packetizer {
    /// Enough for the largest access unit in packets of about 1.16 KB.
    public static let maximumPackets = 2048
    public struct Payload: Sendable, Equatable {
        public let data: Data
        public let marker: Bool
    }
    /// The caller subtracts RTP headers, extensions and SRTP's 16-byte tag from its MTU.
    public static func packetize(_ accessUnit: H264AccessUnit, maximumPayloadBytes: Int = 1172) throws -> [Payload] {
        guard (3...1400).contains(maximumPayloadBytes) else { throw SwiftRTCError("Invalid H.264 RTP payload budget.") }
        let units = accessUnit.nalUnits
        var packets: [Payload] = []
        var index = 0
        while index < units.count {
            let unit = units[index]
            if unit.count > maximumPayloadBytes {
                let indicator = (unit[0] & 0x60) | 28, type = unit[0] & 31
                let step = maximumPayloadBytes - 2
                let fragmentCount = (unit.count - 2) / step + 1
                guard fragmentCount <= H264Packetizer.maximumPackets - packets.count else {
                    throw SwiftRTCError("H.264 frame exceeds the RTP packet budget.")
                }
                unit.withUnsafeBytes { source in
                    let bytes = source.bindMemory(to: UInt8.self)
                    for offset in stride(from: 1, to: bytes.count, by: step) {
                        let end = min(bytes.count, offset + step)
                        let endsUnit = end == bytes.count
                        let flags: UInt8 = (offset == 1 ? 0x80 : 0) | (endsUnit ? 0x40 : 0)
                        var payload = Data(capacity: 2 + end - offset)
                        payload.append(indicator)
                        payload.append(flags | type)
                        payload.append(bytes.baseAddress!.advanced(by: offset), count: end - offset)
                        packets.append(Payload(data: payload, marker: endsUnit && index == units.count - 1))
                    }
                }
                index += 1
            } else {
                var end = index, bytes = 1, nri: UInt8 = 0
                while end < units.count {
                    let next = units[end]
                    guard next.count <= 65535, bytes + 2 + next.count <= maximumPayloadBytes else { break }
                    bytes += 2 + next.count; nri = max(nri, next[0] & 0x60); end += 1
                }
                if end - index >= 2 {
                    var aggregate = Data(capacity: bytes)
                    aggregate.append(nri | 24)
                    for position in index..<end {
                        aggregate.rtc16(UInt16(units[position].count))
                        aggregate.append(units[position])
                    }
                    packets.append(Payload(data: aggregate, marker: end == units.count))
                    index = end
                } else {
                    index += 1
                    packets.append(Payload(data: unit, marker: index == units.count))
                }
            }
            guard packets.count <= H264Packetizer.maximumPackets else { throw SwiftRTCError("H.264 frame exceeds the RTP packet budget.") }
        }
        return packets
    }

    /// Strict complete-frame reassembly. A missing, reordered or conflicting FU is rejected.
    static func reassemble(_ payloads: [Data], timestamp: UInt32) throws -> H264AccessUnit {
        var units: [Data] = [], fragment: Data?, fragmentHeader: UInt8?
        var byteCount = 0
        for payload in payloads {
            guard let first = payload.first, first & 0x80 == 0 else { throw SwiftRTCError("Invalid H.264 NAL header.") }
            let type = first & 31
            if (1...23).contains(type) {
                guard fragment == nil else { throw SwiftRTCError("Unfinished H.264 fragment.") }
                units.append(payload)
            } else if type == 24 {
                guard fragment == nil else { throw SwiftRTCError("Interleaved H.264 aggregation.") }
                var reader = RTCReader(Data(payload.dropFirst()))
                guard reader.remaining > 0 else { throw SwiftRTCError("Empty STAP-A.") }
                while reader.remaining > 0 {
                    let size = Int(try reader.u16())
                    guard size > 0 else { throw SwiftRTCError("Empty STAP-A NAL unit.") }
                    let unit = try reader.take(size)
                    guard unit[0] & 0x80 == 0, (1...23).contains(unit[0] & 31) else { throw SwiftRTCError("Nested STAP-A or invalid NAL.") }
                    units.append(unit)
                }
            } else if type == 28 {
                guard payload.count >= 3 else { throw SwiftRTCError("Empty FU-A fragment.") }
                let flags = payload[1], start = flags & 0x80 != 0, end = flags & 0x40 != 0
                let header = (first & 0x60) | (flags & 31)
                guard flags & 0x20 == 0, (1...23).contains(flags & 31), !(start && end) else { throw SwiftRTCError("Invalid FU-A header.") }
                if start {
                    guard fragment == nil else { throw SwiftRTCError("Overlapping FU-A starts.") }
                    fragment = Data([header]); fragmentHeader = header
                }
                guard fragment != nil, fragmentHeader == header else { throw SwiftRTCError("Missing or conflicting FU-A start.") }
                fragment!.append(payload.dropFirst(2))
                guard fragment!.count <= 1_048_576 else { throw SwiftRTCError("H.264 fragment budget exhausted.") }
                if end { units.append(fragment!); fragment = nil; fragmentHeader = nil }
            } else { throw SwiftRTCError("Unsupported H.264 RTP packetization type.") }
            byteCount += payload.count
            guard byteCount <= 1_052_672, units.count <= 256 else { throw SwiftRTCError("H.264 reassembly budget exhausted.") }
        }
        guard fragment == nil else { throw SwiftRTCError("Missing FU-A end.") }
        return try H264AccessUnit(nalUnits: units, timestamp: timestamp)
    }
}

/// Authenticated packets only. One instance per SSRC; all memory and repair work are bounded.
final class RTCH264Receiver {
    private struct Assembly {
        let timestamp: UInt32
        let arrived: UInt64
        var packets: [UInt64: Data] = [:]
        var first: UInt64?
        var last: UInt64?
        var bytes = 0
        var end: UInt64?

        func isComplete(from start: UInt64, to end: UInt64) -> Bool {
            // Sequence keys are unique. If they span exactly the expected
            // interval and fill its length, there cannot be a hole.
            end >= start && end - start < 1024 && first == start && last == end
                && packets.count == Int(end - start + 1)
        }
    }
    private struct Missing { var attempts = 0; var next: UInt64 = 0 }
    private var frames: [UInt32: Assembly] = [:]
    private var expected: UInt64?
    private var highest: UInt64?
    private var missing: [UInt64: Missing] = [:]
    private var lastPLI: UInt64?
    private var cachedDeadline: UInt64?
    private var deadlineNeedsUpdate = true
    private var firstPacketAt: UInt64?, lastPacketAt: UInt64?, feedbackCheckedAt: UInt64 = 0
    var lastActivityAt: UInt64? { lastPacketAt ?? firstPacketAt }
    private static let pliRetryMilliseconds: UInt64 = 500
    // Match the reference receiver's bounded recent-packet recovery condition.
    private static let pliRecentPacketMilliseconds: UInt64 = 5000
    private var needsKeyFrame = false
    private var waitingForKeyFrame = true
    private var queuedPackets = 0, queuedBytes = 0
    private var baseSequence: UInt64?, received: UInt64 = 0
    private var expectedPackets: UInt64 {
        guard let highest, let baseSequence else { return 0 }
        return highest - baseSequence + 1
    }
    var reception: RTCMediaHealth.Reception {
        .init(expected: expectedPackets, received: received, jitterMilliseconds: received > 1 ? jitter / 90 : nil)
    }
    private var previousExpected: UInt64 = 0, previousReceived: UInt64 = 0
    private var latestTimestamp: Int64?, previousTransit: Double?, jitter = 0.0
    private var lastSenderReport: UInt32 = 0, senderReportAt: UInt64 = 0
    private(set) var droppedFrames = 0
    private(set) var depacketizationFailures: UInt64 = 0
    struct RecoveryCounters: Sendable {
        var timeout: UInt64 = 0, frameLimit: UInt64 = 0, packetLimit: UInt64 = 0
        var marker: UInt64 = 0, reassembly: UInt64 = 0, sequenceReset: UInt64 = 0
        var invalidEmptyPayload: UInt64 = 0, invalidOversizedPayload: UInt64 = 0
        var maximumPayloadBytes = 0
        var receivedPayloadBytes: UInt64 = 0
        var invalidPayload: UInt64 = 0, idr: UInt64 = 0, gapPackets: UInt64 = 0, largeSequenceJumps: UInt64 = 0
        var nacks: UInt64 = 0, rtx: UInt64 = 0, plis: UInt64 = 0
    }
    private(set) var recovery = RecoveryCounters()
    private(set) var receivedFrames: UInt64 = 0
    let ordinal: UInt64
    var isWaitingForKeyFrame: Bool { waitingForKeyFrame }
    let ssrc: UInt32
    var nackEnabled: Bool { didSet { deadlineNeedsUpdate = true } }
    var pliEnabled: Bool { didSet { deadlineNeedsUpdate = true } }
    init(ssrc: UInt32, nack: Bool, pli: Bool, ordinal: UInt64 = 0) { self.ssrc = ssrc; self.ordinal = ordinal; nackEnabled = nack; pliEnabled = pli }
    convenience init(ssrc: UInt32, video: RTCSDP.Video, ordinal: UInt64 = 0) {
        self.init(ssrc: ssrc, nack: video.receiveNACK, pli: video.receivePLI, ordinal: ordinal)
    }
    private var pliDeadline: UInt64? {
        guard needsKeyFrame, pliEnabled, let lastPacketAt else { return nil }
        let expiry = lastPacketAt + Self.pliRecentPacketMilliseconds
        guard feedbackCheckedAt <= expiry else { return nil }
        let deadline = lastPLI.map { $0 + Self.pliRetryMilliseconds } ?? 0
        return deadline <= expiry ? deadline : nil
    }
    var nextDeadline: UInt64? {
        guard deadlineNeedsUpdate else { return cachedDeadline }
        var deadline = pliDeadline
        if let frame = frames.values.min(by: { ($0.first ?? 0) < ($1.first ?? 0) }) {
            let first = expected ?? frame.first ?? 0
            let complete = frame.end.map { frame.isComplete(from: first, to: $0) } ?? false
            let delay: UInt64 = complete && expected != nil && !waitingForKeyFrame ? 0 : (complete ? 20 : 100)
            let frameDeadline = frame.arrived + delay
            deadline = min(deadline ?? frameDeadline, frameDeadline)
        }
        if nackEnabled {
            for repair in missing.values where repair.attempts < 2 {
                deadline = min(deadline ?? repair.next, repair.next)
            }
        }
        cachedDeadline = deadline
        deadlineNeedsUpdate = false
        return deadline
    }
    var bufferedPackets: Int { queuedPackets }
    func push(_ packet: RTCSRTP.Audio, now: UInt64) {
        guard packet.ssrc == ssrc else { return }
        if firstPacketAt == nil { firstPacketAt = now }
        recovery.maximumPayloadBytes = max(recovery.maximumPayloadBytes, packet.payload.count)
        // The local sender's MTU budget does not constrain a remote sender.
        // Accept the full payload permitted by our existing authenticated wire cap.
        guard !packet.payload.isEmpty, packet.payload.count <= RTCSRTP.maximumIncomingRTPPayloadBytes else {
            depacketizationFailures &+= 1; recovery.invalidPayload &+= 1
            if packet.payload.isEmpty { recovery.invalidEmptyPayload &+= 1 }
            else { recovery.invalidOversizedPayload &+= 1 }
            return
        }
        deadlineNeedsUpdate = true
        lastPacketAt = now
        recovery.receivedPayloadBytes &+= UInt64(packet.payload.count)
        received += 1; baseSequence = min(baseSequence ?? packet.sequence, packet.sequence)
        let timestamp = latestTimestamp.map { $0 + Int64(Int32(bitPattern: packet.timestamp &- UInt32(truncatingIfNeeded: $0))) } ?? Int64(packet.timestamp)
        if packet.sequence >= (highest ?? 0) {
            let transit = Double(now) * 90 - Double(timestamp)
            if let previousTransit { jitter += (abs(transit - previousTransit) - jitter) / 16 }
            latestTimestamp = timestamp; previousTransit = transit
        }
        if let expected, packet.sequence < expected { return }
        if let highest, packet.sequence > highest + 512 {
            recovery.largeSequenceJumps &+= 1
            recovery.sequenceReset &+= UInt64(frames.count)
            droppedFrames += frames.count; frames.removeAll(); missing.removeAll(); queuedPackets = 0; queuedBytes = 0; expected = packet.sequence; needsKeyFrame = true; waitingForKeyFrame = true
        }
        if frames[packet.timestamp] == nil {
            if frames.count >= 4, let oldest = frames.values.min(by: { $0.arrived < $1.arrived }) {
                discard(oldest, reason: .frameLimit)
            }
            frames[packet.timestamp] = Assembly(timestamp: packet.timestamp, arrived: now)
        }
        guard queuedPackets < 1024, queuedBytes + packet.payload.count <= 1_048_576 else {
            if let frame = frames[packet.timestamp] { discard(frame, reason: .packetLimit) }; return
        }
        guard frames[packet.timestamp]?.packets[packet.sequence] == nil, var frame = frames.removeValue(forKey: packet.timestamp) else { return }
        if packet.marker {
            if let end = frame.end, end != packet.sequence { discard(frame, reason: .marker); return }
            frame.end = packet.sequence
        }
        frame.packets[packet.sequence] = packet.payload
        frame.first = min(frame.first ?? packet.sequence, packet.sequence)
        frame.last = max(frame.last ?? packet.sequence, packet.sequence)
        frame.bytes += packet.payload.count
        frames[packet.timestamp] = frame
        queuedPackets += 1; queuedBytes += packet.payload.count
        if let highest, packet.sequence > highest + 1, packet.sequence - highest <= 128, nackEnabled {
            recovery.gapPackets &+= packet.sequence - highest - 1
            for sequence in (highest + 1)..<packet.sequence { missing[sequence] = Missing(next: now + 10) }
        }
        highest = max(highest ?? packet.sequence, packet.sequence); missing.removeValue(forKey: packet.sequence)
    }
    func takeReady(now: UInt64) -> [H264AccessUnit] {
        var output: [H264AccessUnit] = []
        // Only the oldest assembly can unblock ordered playout. Selecting it
        // directly avoids sorting a frame array on every packet.
        while let frame = frames.values.min(by: { ($0.first ?? 0) < ($1.first ?? 0) }), let first = frame.first {
            let start = expected ?? first
            if let end = frame.end,
               (expected != nil && !waitingForKeyFrame || now >= frame.arrived + 20),
               frame.isComplete(from: start, to: end) {
                deadlineNeedsUpdate = true
                do {
                    let unit = try H264Packetizer.reassemble((start...end).map { frame.packets[$0]! }, timestamp: frame.timestamp)
                    if unit.nalUnits.contains(where: { (1...5).contains($0[$0.startIndex] & 31) }) {
                        receivedFrames &+= 1
                    }
                    if unit.isKeyFrame { recovery.idr &+= 1; waitingForKeyFrame = false; needsKeyFrame = false }
                    if !waitingForKeyFrame { output.append(unit) } else { needsKeyFrame = true }
                    expected = end + 1; remove(frame)
                    missing = missing.filter { $0.key > end }
                } catch { depacketizationFailures &+= 1; discard(frame, reason: .reassembly); expected = end + 1 }
            } else if now >= frame.arrived + 100 {
                deadlineNeedsUpdate = true
                discard(frame, reason: .timeout)
            }
            else { break }
        }
        return output
    }
    /// Only repair a known gap in an existing frame. This resolves RTP sequence
    /// rollover using the primary stream rather than the RTX stream's counter.
    func missingSequence(_ original: UInt16, timestamp: UInt32) -> UInt64? {
        guard frames[timestamp] != nil else { return nil }
        let matches = missing.keys.filter { UInt16(truncatingIfNeeded: $0) == original }
        return matches.count == 1 ? matches.first : nil
    }
    func takeNacks(now: UInt64) -> [UInt16] {
        guard nackEnabled, !missing.isEmpty else { return [] }
        var result: [UInt16] = []
        for sequence in missing.keys.sorted() {
            guard result.count < 32, var item = missing[sequence], item.attempts < 2, now >= item.next else { continue }
            result.append(UInt16(truncatingIfNeeded: sequence)); item.attempts += 1; item.next = now + 30; missing[sequence] = item
        }
        if !result.isEmpty { deadlineNeedsUpdate = true }
        recovery.nacks &+= UInt64(result.count)
        return result
    }
    func recordRTX() { recovery.rtx &+= 1 }
    func recordPLI() { recovery.plis &+= 1 }
    func requestKeyFrame() {
        needsKeyFrame = true
        waitingForKeyFrame = true
        deadlineNeedsUpdate = true
    }
    func takePLI(now: UInt64) -> Bool {
        feedbackCheckedAt = now
        deadlineNeedsUpdate = true
        guard let deadline = pliDeadline, now >= deadline else { return false }
        // Keep recovery armed until IDR. If a PLI/response is lost, retry even
        // without another video packet, at most every 500 ms and for 5 seconds.
        lastPLI = now; return true
    }
    func senderReport(ntpMiddle: UInt32, now: UInt64) { lastSenderReport = ntpMiddle; senderReportAt = now }
    func reportBlock(now: UInt64) -> Data? {
        guard let highest else { return nil }
        let expected = expectedPackets
        let intervalExpected = expected >= previousExpected ? expected - previousExpected : 0
        let intervalReceived = received - previousReceived
        let loss = intervalExpected > intervalReceived ? intervalExpected - intervalReceived : 0
        previousExpected = expected; previousReceived = received
        var block = Data(); block.rtc32(ssrc)
        block.append(intervalExpected == 0 ? 0 : UInt8(min(255, loss * 256 / intervalExpected)))
        block.rtc24(Int(min(0x7fffff, expected > received ? expected - received : 0)))
        block.rtc32(UInt32(truncatingIfNeeded: highest)); block.rtc32(UInt32(min(Double(UInt32.max), jitter)))
        block.rtc32(lastSenderReport)
        block.rtc32(lastSenderReport == 0 ? 0 : UInt32(min(UInt64(UInt32.max), (now - senderReportAt) * 65536 / 1000)))
        return block
    }
    private func remove(_ frame: Assembly) {
        frames.removeValue(forKey: frame.timestamp)
        queuedPackets -= frame.packets.count; queuedBytes -= frame.bytes
    }
    private enum DiscardReason { case timeout, frameLimit, packetLimit, marker, reassembly }
    private func discard(_ frame: Assembly, reason: DiscardReason) {
        switch reason {
        case .timeout: recovery.timeout &+= 1
        case .frameLimit: recovery.frameLimit &+= 1
        case .packetLimit: recovery.packetLimit &+= 1
        case .marker: recovery.marker &+= 1
        case .reassembly: recovery.reassembly &+= 1
        }
        remove(frame); droppedFrames += 1; needsKeyFrame = true; waitingForKeyFrame = true
        if let end = frame.end ?? frame.last {
            expected = max(expected ?? 0, end + 1); missing = missing.filter { $0.key > end }
        }
    }
}

/// Replays identical protected bytes. Never re-encrypt an old SRTP index with new headers.
final class RTCVideoRepairCache {
    private struct Entry { let sequence: UInt16; let data: Data; let time: UInt64; var attempts = 0 }
    private var entries: [Entry] = []
    private var budgetAt: UInt64 = 0, budget = 0, byteCount = 0
    var count: Int { entries.count }
    func discardPackets() { entries.removeAll(); byteCount = 0 }
    func remember(sequence: UInt16, packet: Data, now: UInt64) {
        expire(now: now)
        while !entries.isEmpty && (entries.count >= 512 || byteCount + packet.count > 600_000) { byteCount -= entries.removeFirst().data.count }
        guard packet.count <= 1500 else { return }
        entries.append(Entry(sequence: sequence, data: packet, time: now)); byteCount += packet.count
    }
    private func expire(now: UInt64) {
        while let first = entries.first, now >= first.time + 300 { byteCount -= entries.removeFirst().data.count }
    }
    func repairs(_ sequences: [UInt16], now: UInt64) -> [Data] {
        expire(now: now)
        if now >= budgetAt + 1000 { budgetAt = now; budget = 0 }
        var result: [Data] = []
        for sequence in Set(sequences).sorted() {
            guard budget < 128, result.count < 32, let index = entries.firstIndex(where: { $0.sequence == sequence }), entries[index].attempts < 2 else { continue }
            result.append(entries[index].data); entries[index].attempts += 1; budget += 1
        }
        return result
    }
}
