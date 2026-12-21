import Foundation

/// One authenticated Opus stream, bounded by packet count and bytes. The same
/// monotonic transport timer drives playout and timely NACK retries; no polling
/// timer remains active when the queue is empty.
final class RTCAudioReceiver {
    struct Frame {
        let payload: Data
        let timestamp: UInt64
        let sequence: UInt64
        let duration: Int
        let missingPackets: Int
        let missingFrameSamples: Int
        /// The packet did not arrive by its playout time. The payload is empty; `recovery`
        /// is the packet right after it, if waiting, which may carry it as in-band FEC.
        var lost = false
        var recovery: Data?
        /// The sequence number without the telephone events sent in the same stream, so
        /// that a gap in it means lost audio. Set in pass-through mode.
        var mediaSequence: UInt64 = 0
    }
    /// A longer run of missing packets is skipped and concealed with the next packet.
    static let longestReportedGap: UInt64 = 5
    private struct Missing { var nextAttempt: UInt64; var attempts = 0; var noticed: UInt64 = 0 }
    private var frames: [UInt64: Frame] = [:]
    private var missing: [UInt64: Missing] = [:]
    private var telephoneEvents = Set<UInt64>()
    private var expected: UInt64?, highest: UInt64?, baseSequence: UInt64 = 0
    private var anchorTimestamp: Int64 = 0, anchorTime: UInt64 = 0, latestTimestamp: Int64 = 0
    private var previousTransit: Double?, jitter = 0.0
    private var delay: Double = 20
    private var lastArrival: UInt64 = 0, received: UInt64 = 0
    private var lastDeliveredDuration: Int?
    /// Timestamp and duration of the packet after the last one handed out.
    private var following: (timestamp: UInt64, duration: Int)?
    /// The timestamp of the next packet if it is missing while later ones wait: it is
    /// reported as lost at its own playout time, so that it can be concealed in its slot.
    private var pendingLoss: UInt64? {
        guard !passThrough, telephoneEvents.isEmpty, let expected, let following, frames[expected] == nil,
              let first = frames.keys.min(), first > expected, first - expected <= Self.longestReportedGap, let later = frames[first],
              later.timestamp == following.timestamp + (first - expected) * UInt64(following.duration) else { return nil }
        return following.timestamp
    }
    private var needsPlayoutAnchor = false
    private var previousExpected: UInt64 = 0, previousReceived: UInt64 = 0
    private var lastSenderReport: UInt32 = 0, senderReportAt: UInt64 = 0
    private var contributors = RTCAudioContributors()
    private(set) var skippedPackets: UInt64 = 0, latePackets: UInt64 = 0, queueDrops: UInt64 = 0, requestedRepairs: UInt64 = 0
    /// Packets that arrived after a repair of them had been requested.
    private(set) var repairedPackets: UInt64 = 0
    private(set) var ssrc: UInt32?
    /// The app's own jitter buffer orders and times the audio: every packet is handed on
    /// as it arrives, in whatever order, and nothing is reported as lost. Repairs are
    /// still requested, and the reception statistics kept.
    var passThrough = false
    private var arrived: [Frame] = []
    /// Pass-through: sequence numbers heard lately, so a RED copy is only taken for a
    /// packet that did not come, and the telephone events whose numbers are not audio.
    private var heard = Set<UInt64>()
    private var tones: [UInt64] = [], retiredTones: UInt64 = 0
    /// Diagnostics: gaps of at least 80 ms between arriving packets (when each ended, how
    /// long it was), losses reported in their slot, and the largest hold and jitter.
    private var gaps: [(end: Date, milliseconds: UInt64)] = []
    private var gapCount = 0, longestGap: UInt64 = 0, signalledLosses: UInt64 = 0
    private var lastPacketArrival: UInt64?
    private var longestHold = 0.0, highestJitter = 0.0
    var timelineSummary: [String] {
        let head = passThrough
            ? "rx \(received), gaps>=80ms \(gapCount), longest \(longestGap) ms; out of order \(latePackets), repairs requested \(requestedRepairs), arrived \(repairedPackets); jitter max \(Int(highestJitter)) ms"
            : "rx gaps>=80ms \(gapCount), longest \(longestGap) ms; lost in slot \(signalledLosses), skipped \(skippedPackets - min(skippedPackets, signalledLosses)), late \(latePackets), queue drops \(queueDrops); hold now \(Int(delay)) max \(Int(longestHold)) ms, jitter max \(Int(highestJitter)) ms"
        return [head] + DiagnosticTimeline.lines("rx gaps end/ms:", gaps.map { "\(DiagnosticTimeline.clock($0.end))/\($0.milliseconds)" })
    }
    var roundTripMilliseconds: UInt64 = 40
    var nackEnabled = false
    var bufferedCount: Int { frames.count }
    var receivedPackets: UInt64 { received }
    var expectedPackets: UInt64 { highest.map { $0 - baseSequence + 1 } ?? 0 }
    var jitterMilliseconds: Double? { received > 1 ? jitter : nil }
    var contributorDeadline: UInt64? { contributors.nextUpdate }
    func updateContributors(now: UInt64) -> [UInt32]? { contributors.update(now: now) }
    var diagnosticState: String {
        "audioRx=\(received),skipped=\(skippedPackets),late=\(latePackets),queueDrops=\(queueDrops),nacks=\(requestedRepairs),repaired=\(repairedPackets),jitterMs=\(Int(jitter)),holdMs=\(Int(delay))\(passThrough ? ",passThrough" : "")"
    }
    var nextDeadline: UInt64? {
        let playout = pendingLoss.map { deadline($0) } ?? frames.keys.min().flatMap { frames[$0] }.map { deadline($0.timestamp) }
        return ([playout] + missing.values.filter { $0.attempts < 2 }.map { Optional($0.nextAttempt) }).compactMap { $0 }.min()
    }
    func acceptsREDRecovery(sequence: UInt64, source: UInt32) -> Bool {
        guard !needsPlayoutAnchor, let expected, let ssrc else { return false }
        if passThrough {
            // A copy of a packet that did not come is still useful while the jitter buffer
            // has not passed its place; the buffer itself refuses one that is too late.
            guard let highest, ssrc == source, sequence >= expected, sequence + 64 > highest else { return false }
            return !heard.contains(sequence)
        }
        return ssrc == source && sequence >= expected && frames[sequence] == nil && !telephoneEvents.contains(sequence)
    }
    func suspendPlayout() {
        frames.removeAll()
        missing.removeAll()
        telephoneEvents.removeAll()
        expected = highest.map { $0 + 1 }
        lastDeliveredDuration = nil; following = nil
        arrived.removeAll(); heard.removeAll()
        contributors = RTCAudioContributors()
        needsPlayoutAnchor = true
    }

    /// False if the packet was not taken: invalid, from another source, late or a duplicate.
    /// Test only: drop 10 of every 100 packets on arrival, one triple and one pair among them.
    var simulatedLoss = false
    private var simulatedIndex = 0
    @discardableResult
    func push(_ audio: RTCSRTP.Audio, now: UInt64, recoveredRED: Bool = false) -> Bool {
        if simulatedLoss, !recoveredRED {
            simulatedIndex += 1
            if [7, 19, 33, 34, 52, 68, 69, 70, 81, 95].contains(simulatedIndex % 100) { return false }
        }
        guard let info = OpusPacketInfo(audio.payload), info.samples > 0 else { return false }
        if let ssrc, ssrc != audio.ssrc { return false }
        if needsPlayoutAnchor, let expected {
            guard audio.sequence >= expected else { return false }
            self.expected = audio.sequence
            highest = highest.map { max($0, audio.sequence) }
            anchorTimestamp = latestTimestamp + Int64(Int32(bitPattern: audio.timestamp &- UInt32(truncatingIfNeeded: latestTimestamp)))
            latestTimestamp = anchorTimestamp
            anchorTime = now
            previousTransit = nil
            delay = 20
        }
        needsPlayoutAnchor = false
        if expected == nil {
            ssrc = audio.ssrc; expected = audio.sequence; highest = audio.sequence
            baseSequence = audio.sequence; anchorTimestamp = Int64(audio.timestamp)
            latestTimestamp = anchorTimestamp; anchorTime = now
        }
        let extended = latestTimestamp + Int64(Int32(bitPattern: audio.timestamp &- UInt32(truncatingIfNeeded: latestTimestamp)))
        let transit = Double(now) - Double(extended) / 48
        if audio.sequence >= (highest ?? 0) {
            if let previousTransit { jitter += (abs(transit - previousTransit) - jitter) / 16 }
            previousTransit = transit; latestTimestamp = extended
            delay = min(160, max(delay * 0.995, min(80, 20 + 4 * jitter)))
            longestHold = max(longestHold, delay); highestJitter = max(highestJitter, jitter)
        }
        defer { lastArrival = now }
        if !recoveredRED {
            if let previous = lastPacketArrival, now >= previous + 80 {
                let gap = now - previous
                gapCount += 1; longestGap = max(longestGap, gap)
                if gaps.count < 40 { gaps.append((Date(), gap)) }
            }
            lastPacketArrival = now
            received += 1
        }
        guard let expected else { return false }
        if passThrough {
            guard audio.sequence >= expected, heard.insert(audio.sequence).inserted else { return false }
            if let highest, audio.sequence < highest { latePackets += 1 }
            observeSequence(audio.sequence, now: now)
            if heard.count > 512, let highest { heard = heard.filter { $0 + 256 > highest } }
            arrived.append(Frame(payload: audio.payload, timestamp: UInt64(max(0, extended)), sequence: audio.sequence,
                duration: info.samples, missingPackets: 0, missingFrameSamples: 0, mediaSequence: mediaSequence(audio.sequence)))
            if !recoveredRED, !audio.contributingSources.isEmpty { contributors.observe(audio.contributingSources, now: now) }
            return true
        }
        if audio.sequence < expected { latePackets += 1; return false }
        guard frames[audio.sequence] == nil else { return false }
        if audio.sequence - expected >= 128 {
            // A sustained outage must not wedge the stream behind its old
            // sequence window. There is no useful repair for this much old audio.
            frames.removeAll(); missing.removeAll(); telephoneEvents.removeAll(); self.expected = audio.sequence
            anchorTime = now; anchorTimestamp = extended; delay = 20; following = nil
        }
        if frames.isEmpty, now > lastArrival + 500 {
            // Silence/DTX and long outages start a fresh short playout window.
            anchorTime = now; anchorTimestamp = extended; delay = max(20, min(80, 20 + 4 * jitter))
            missing.removeAll()
        }
        guard frames.count < 12,
              frames.values.reduce(0, { $0 + $1.payload.count }) + audio.payload.count <= 16000 else { queueDrops += 1; return false }
        observeSequence(audio.sequence, now: now)
        frames[audio.sequence] = Frame(payload: audio.payload, timestamp: UInt64(max(0, extended)),
            sequence: audio.sequence, duration: info.samples, missingPackets: 0, missingFrameSamples: 0)
        if !recoveredRED, !audio.contributingSources.isEmpty {
            contributors.observe(audio.contributingSources, now: now)
        }
        return true
    }

    func noteTelephoneEvent(_ packet: RTCSRTP.Audio, now: UInt64) {
        if passThrough {
            guard ssrc == packet.ssrc, let expected, packet.sequence >= expected,
                  heard.insert(packet.sequence).inserted else { return }
            received += 1
            observeSequence(packet.sequence, now: now)
            tones.append(packet.sequence)
            if let highest, highest > 1024 {
                let old = tones.filter { $0 + 1024 <= highest }
                retiredTones += UInt64(old.count); tones.removeAll { $0 + 1024 <= highest }
            }
            return
        }
        guard ssrc == packet.ssrc, let expected, packet.sequence >= expected,
              packet.sequence - expected < 128, frames[packet.sequence] == nil,
              telephoneEvents.insert(packet.sequence).inserted else { return }
        received += 1
        observeSequence(packet.sequence, now: now)
    }

    /// The extended sequence number less the telephone events before it.
    private func mediaSequence(_ sequence: UInt64) -> UInt64 {
        sequence - retiredTones - UInt64(tones.lazy.filter { $0 < sequence }.count)
    }

    private func observeSequence(_ sequence: UInt64, now: UInt64) {
        if let highest, sequence > highest + 1 {
            // A short extra hold on a lossy route can make a repair useful.
            if !passThrough { delay = min(160, max(delay, Double(roundTripMilliseconds + 40))) }
            if nackEnabled, sequence - highest <= 16 {
                for gap in (highest + 1)..<sequence {
                    missing[gap] = Missing(nextAttempt: now, noticed: now)
                }
            }
        }
        highest = max(highest ?? sequence, sequence)
        if let repair = missing.removeValue(forKey: sequence), repair.attempts > 0 { repairedPackets += 1 }
    }
    private func deadline(_ timestamp: UInt64) -> UInt64 {
        UInt64(max(0, Double(anchorTime) + Double(Int64(timestamp) - anchorTimestamp) / 48 + delay))
    }
    func takeReady(now: UInt64) -> [Frame] {
        if passThrough { defer { arrived.removeAll(keepingCapacity: true) }; return arrived }
        var output: [Frame] = []
        while true {
            if let lost = pendingLoss, let expected, let following {
                guard deadline(lost) <= now else { break }
                output.append(Frame(payload: Data(), timestamp: lost, sequence: expected, duration: following.duration,
                    missingPackets: 0, missingFrameSamples: following.duration, lost: true, recovery: frames[expected + 1]?.payload))
                skippedPackets += 1; signalledLosses += 1; self.expected = expected + 1
                self.following = (lost + UInt64(following.duration), following.duration)
                continue
            }
            guard let first = frames.keys.min(), let frame = frames[first], deadline(frame.timestamp) <= now else { break }
            frames.removeValue(forKey: first)
            if first >= (expected ?? first) {
                var missing = first - (expected ?? first)
                if !telephoneEvents.isEmpty {
                    let tones = telephoneEvents.count
                    telephoneEvents = telephoneEvents.filter { $0 >= first }
                    missing -= UInt64(tones - telephoneEvents.count)
                }
                skippedPackets += missing
                // Packet sequence gaps denote loss; timestamp gaps alone may be DTX silence.
                // Cap concealment after a long outage to avoid replaying stale audio.
                let samples = lastDeliveredDuration ?? frame.duration
                output.append(Frame(payload: frame.payload, timestamp: frame.timestamp, sequence: frame.sequence,
                    duration: frame.duration, missingPackets: Int(min(missing, 10)), missingFrameSamples: samples))
                lastDeliveredDuration = frame.duration
                following = (frame.timestamp + UInt64(frame.duration), frame.duration)
                expected = first + 1
            }
        }
        if let expected { missing = missing.filter { $0.key >= expected } }
        return output
    }
    func takeNacks(now: UInt64) -> [UInt16] {
        if passThrough {
            guard nackEnabled else { missing.removeAll(); return [] }
            var result: [UInt16] = []
            for sequence in missing.keys.sorted() {
                guard var item = missing[sequence] else { continue }
                // A repair that comes later than this finds its place in the audio passed.
                if now >= item.noticed + 400 { missing.removeValue(forKey: sequence); continue }
                if item.attempts < 2, now >= item.nextAttempt {
                    result.append(UInt16(truncatingIfNeeded: sequence)); item.attempts += 1; requestedRepairs += 1
                    item.nextAttempt = now + max(20, roundTripMilliseconds); missing[sequence] = item
                }
            }
            return result
        }
        guard nackEnabled, let first = frames.values.min(by: { $0.sequence < $1.sequence }) else { missing.removeAll(); return [] }
        var result: [UInt16] = []
        for sequence in missing.keys.sorted() {
            guard var item = missing[sequence] else { continue }
            let remainingFrames = first.sequence > sequence ? first.sequence - sequence : 0
            let missingDuration = remainingFrames * UInt64(first.duration) / 48
            let followingDeadline = deadline(first.timestamp)
            let repairDeadline = followingDeadline > missingDuration ? followingDeadline - missingDuration : 0
            if now + roundTripMilliseconds + 5 >= repairDeadline { missing.removeValue(forKey: sequence); continue }
            if item.attempts < 2 && now >= item.nextAttempt {
                result.append(UInt16(truncatingIfNeeded: sequence)); item.attempts += 1; requestedRepairs += 1
                item.nextAttempt = now + max(20, roundTripMilliseconds); missing[sequence] = item
            }
        }
        return result
    }
    func senderReport(ntpMiddle: UInt32, now: UInt64) { lastSenderReport = ntpMiddle; senderReportAt = now }
    func reportBlock(now: UInt64) -> Data? {
        guard let ssrc, let highest else { return nil }
        let expected = expectedPackets, intervalExpected = expected - previousExpected
        let intervalReceived = received - previousReceived
        let loss = intervalExpected > intervalReceived ? intervalExpected - intervalReceived : 0
        previousExpected = expected; previousReceived = received
        var body = Data(); body.rtc32(ssrc)
        body.append(intervalExpected == 0 ? 0 : UInt8(min(255, loss * 256 / intervalExpected)))
        body.rtc24(Int(min(0x7fffff, expected > received ? expected - received : 0)))
        body.rtc32(UInt32(truncatingIfNeeded: highest)); body.rtc32(UInt32(min(Double(UInt32.max), jitter * 48)))
        body.rtc32(lastSenderReport)
        body.rtc32(lastSenderReport == 0 ? 0 : UInt32(min(UInt64(UInt32.max), (now - senderReportAt) * 65536 / 1000)))
        return body
    }
}

/// Cache the protected wire bytes. Re-encrypting a packet under the original
/// SRTP index after changing header extensions would reuse a GCM nonce.
final class RTCAudioRepairCache {
    private struct Entry { let index: UInt16; let packet: Data; let time: UInt64; var attempts = 0 }
    private var entries: [Entry] = []
    private var budgetStart: UInt64 = 0, budgetUsed = 0
    func discardPackets() { entries.removeAll() }
    func remember(index: UInt16, packet: Data, now: UInt64) {
        entries.removeAll { now >= $0.time + 160 }
        if entries.count == 10 { entries.removeFirst() }
        entries.append(Entry(index: index, packet: packet, time: now))
    }
    func repairs(_ indices: [UInt16], now: UInt64) -> [Data] {
        if now >= budgetStart + 1000 { budgetStart = now; budgetUsed = 0 }
        entries.removeAll { now >= $0.time + 160 }
        var output: [Data] = []
        for index in Set(indices).sorted() {
            guard budgetUsed < 8, output.count < 4,
                  let position = entries.firstIndex(where: { $0.index == index }), entries[position].attempts < 2 else { continue }
            output.append(entries[position].packet); entries[position].attempts += 1; budgetUsed += 1
        }
        return output
    }
}
