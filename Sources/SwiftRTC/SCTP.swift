// Ported from the user-owned WatchGPT SwiftRTC stack (5c0d1044f9a6).
// Teamz changes and provenance are documented in docs/rtc.md.
import Foundation

/// Limited SCTP/DCEP association for one reliable ordered text/binary channel.
/// RFC 9260, 8261, 8831 and 8832. DTLS owns authentication and datagram I/O.
final class RTCSCTP {
    private enum State { case idle, cookieWait, cookieEchoed, established, closed }
    private struct Sent {
        let tsn: UInt32
        let chunk: Data
        var sentAt: UInt64?
        var attempts = 0
        var missingReports = 0
    }
    private struct Received {
        let flags: UInt8
        let stream: UInt16
        let sequence: UInt16
        let ppid: UInt32
        let payload: Data
    }
    private struct Message {
        let unordered: Bool
        let sequence: UInt16
        let ppid: UInt32
        var data: Data
    }
    private var state = State.idle
    private let port: UInt16 = 5000
    private let remotePort: UInt16
    private let channelLabel: Data
    private let maximumMessageSize: Int
    private let tag: UInt32
    private var peerTag: UInt32 = 0
    private var nextTSN: UInt32
    private var highestSent: UInt32?
    private var receivedTSN: UInt32?
    private var streamSequence: UInt16 = 0, expectedStreamSequence: UInt16 = 0
    private var sent: [Sent] = []
    private var received: [UInt32: Received] = [:]
    private var message: Message?
    private var handshakePacket: Data?
    private var handshakeDeadline: UInt64?
    private var handshakeAttempts = 0
    private var sackDeadline: UInt64?
    private var pendingAckCount = 0
    private var congestionWindow = 4380, slowStartThreshold = 65536
    private var remoteWindow = 65536
    private var rto: UInt64 = 1000
    private var smoothedRTT: Double?, rttVariance = 0.0
    private var lastActivity: UInt64 = 0
    private var pendingReset: (request: UInt32, lastTSN: UInt32)?
    private(set) var channelReady = false
    private(set) var closed = false
    private(set) var output: [Data] = []
    enum ApplicationMessage: Equatable { case text(Data), binary(Data) }
    private(set) var messages: [ApplicationMessage] = []
    var nextDeadline: UInt64? {
        var values = [handshakeDeadline, sackDeadline].compactMap { $0 }
        if let oldest = sent.first(where: { $0.sentAt != nil }), let time = oldest.sentAt { values.append(time + rto) }
        if state == .established { values.append(lastActivity + 30000) }
        return values.min()
    }

    init(remotePort: UInt16, channelLabel: String = "teamz-events", maximumMessageSize: Int = 65536) throws {
        guard !channelLabel.isEmpty, channelLabel.utf8.count <= 256, (1...65536).contains(maximumMessageSize) else { throw SwiftRTCError("Invalid SCTP channel configuration.") }
        self.channelLabel = Data(channelLabel.utf8); self.maximumMessageSize = maximumMessageSize
        self.remotePort = remotePort
        var random = RTCReader(try RTCRandom.bytes(8))
        tag = try random.u32() | 1; nextTSN = try random.u32()
    }
    func takeOutput() -> [Data] { defer { output.removeAll(keepingCapacity: true) }; return output }
    func takeMessages() -> [ApplicationMessage] { defer { messages.removeAll(keepingCapacity: true) }; return messages }
    func start(now: UInt64) throws {
        guard state == .idle else { throw SwiftRTCError("SCTP already started.") }
        var body = Data(); body.rtc32(tag); body.rtc32(131072); body.rtc16(1); body.rtc16(1); body.rtc32(nextTSN)
        // Stream reset support. Message interleaving and partial reliability are
        // deliberately not advertised: this channel is reliable and ordered.
        body.append(Self.parameter(0x8008, Data([130])))
        state = .cookieWait
        try sendHandshake(chunk: Self.chunk(1, body: body), tag: 0, now: now)
    }
    func sendJSON(_ data: Data, now: UInt64) throws {
        guard channelReady, !data.isEmpty, data.count <= maximumMessageSize, String(data: data, encoding: .utf8) != nil else {
            throw SwiftRTCError("SCTP event channel is unavailable or message is invalid.")
        }
        try enqueue(data, ppid: 51, unordered: false)
        try pump(now: now)
    }
    func sendBinary(_ data: Data, now: UInt64) throws {
        guard channelReady, data.count <= maximumMessageSize else {
            throw SwiftRTCError("SCTP event channel is unavailable or message is invalid.")
        }
        // RFC 8831: empty messages use PPID 57 with a single ignored byte.
        try enqueue(data.isEmpty ? Data([0]) : data, ppid: data.isEmpty ? 57 : 53, unordered: false)
        try pump(now: now)
    }
    func tick(now: UInt64) throws {
        if let deadline = handshakeDeadline, now >= deadline, let packet = handshakePacket {
            guard handshakeAttempts < 6 else { throw SwiftRTCError("SCTP association timed out.", isNetworkFailure: true) }
            handshakeAttempts += 1; try appendOutput(packet)
            handshakeDeadline = now + min(8000, UInt64(1000) << handshakeAttempts)
        }
        if let sackDeadline, now >= sackDeadline { try acknowledge() }
        if let index = sent.firstIndex(where: { $0.sentAt != nil }), let time = sent[index].sentAt, now >= time + rto {
            slowStartThreshold = max(congestionWindow / 2, 4400); congestionWindow = 1100
            rto = min(8000, rto * 2)
            try retransmit(index: index, now: now)
        }
        if state == .established, now >= lastActivity + 30000 {
            var heartbeat = Data(); heartbeat.rtcInteger(now, bytes: 8)
            try transmit(Self.chunk(4, body: Self.parameter(1, heartbeat)))
            lastActivity = now
        }
        try pump(now: now)
    }
    func receive(_ packet: Data, now: UInt64) throws {
        guard packet.count >= 16, packet.count <= 1200, state != .closed else { return }
        var reader = RTCReader(packet)
        let source = try reader.u16(), destination = try reader.u16(), verification = try reader.u32()
        let checksumBytes = try reader.take(4)
        var crcInput = Data(packet); crcInput.replaceSubrange(8..<12, with: [0,0,0,0])
        let crc = RTCCRC.checksum(crcInput, castagnoli: true)
        let expectedCRC = Data((0..<4).map { UInt8(truncatingIfNeeded: crc >> ($0 * 8)) })
        guard source == remotePort, destination == port, verification == tag, checksumBytes == expectedCRC else { return }
        lastActivity = now
        while reader.remaining > 0 {
            let type = try reader.u8(), flags = try reader.u8(), length = Int(try reader.u16())
            guard length >= 4 else { throw SwiftRTCError("Invalid SCTP chunk.") }
            let body = try reader.take(length - 4)
            _ = try reader.take((4 - length % 4) % 4)
            switch type {
            case 2: try initAck(body, now: now)
            case 11:
                if state == .cookieEchoed {
                    state = .established; handshakePacket = nil; handshakeDeadline = nil
                    var open = Data([3,0]); open.rtc16(256); open.rtc32(0); open.rtc16(UInt16(channelLabel.count)); open.rtc16(0)
                    // RFC 8832 section 6 requires reliable ordered DCEP, even
                    // when a channel's subsequent application data is unordered.
                    open.append(channelLabel); try enqueue(open, ppid: 50, unordered: false)
                }
            case 0: try receiveData(body, flags: flags, now: now)
            case 3: try sack(body, now: now)
            case 4: try transmit(Self.chunk(5, body: body))
            case 5: break
            case 6: throw SwiftRTCError("The peer aborted the SCTP association.")
            case 7:
                guard body.count == 4 else { throw SwiftRTCError("Invalid SCTP shutdown.") }
                if sent.isEmpty { try transmit(Self.chunk(8, body: Data())) }
            case 8: try transmit(Self.chunk(14, flags: 0, body: Data())); finish()
            case 14: finish()
            case 9: throw SwiftRTCError("The peer reported an SCTP protocol error.")
            case 130: try reconfigure(body)
            default:
                if type & 0x80 == 0 { throw SwiftRTCError("Unsupported SCTP chunk \(type).") }
            }
        }
        try pump(now: now)
    }
    private static func chunk(_ type: UInt8, flags: UInt8 = 0, body: Data) -> Data {
        var value = Data([type,flags]); value.rtc16(UInt16(body.count + 4)); value.append(body)
        value.append(Data(repeating: 0, count: (4 - value.count % 4) % 4)); return value
    }
    private static func parameter(_ type: UInt16, _ body: Data) -> Data {
        var result = Data(); result.rtc16(type); result.rtc16(UInt16(body.count + 4)); result.append(body)
        // These builders emit a single final parameter. Its padding belongs to
        // the containing chunk and is excluded from that chunk's length.
        return result
    }
    private func packet(_ chunk: Data, tag: UInt32) -> Data {
        var packet = Data(); packet.rtc16(port); packet.rtc16(remotePort); packet.rtc32(tag); packet.rtc32(0); packet.append(chunk)
        let crc = RTCCRC.checksum(packet, castagnoli: true)
        for index in 0..<4 { packet[8 + index] = UInt8(truncatingIfNeeded: crc >> (index * 8)) }
        return packet
    }
    private func appendOutput(_ data: Data) throws {
        guard output.count < 128 else { throw SwiftRTCError("SCTP send queue exhausted.") }
        output.append(data)
    }
    private func transmit(_ chunk: Data) throws { try appendOutput(packet(chunk, tag: peerTag)) }
    private func sendHandshake(chunk: Data, tag: UInt32, now: UInt64) throws {
        let value = packet(chunk, tag: tag)
        handshakePacket = value; handshakeDeadline = now + 1000; handshakeAttempts = 0
        try appendOutput(value)
    }
    private func initAck(_ body: Data, now: UInt64) throws {
        guard state == .cookieWait || state == .cookieEchoed else { return }
        var reader = RTCReader(body)
        let proposedTag = try reader.u32(), window = try reader.u32()
        let outbound = try reader.u16(), inbound = try reader.u16(), initial = try reader.u32()
        guard proposedTag != 0, outbound > 0, inbound > 0 else { throw SwiftRTCError("Invalid SCTP INIT ACK.") }
        var cookie: Data?
        while reader.remaining > 0 {
            let type = try reader.u16(), length = Int(try reader.u16())
            guard length >= 4 else { throw SwiftRTCError("Invalid SCTP INIT parameter.") }
            let value = try reader.take(length - 4)
            if reader.remaining > 0 { _ = try reader.take((4 - length % 4) % 4) }
            if type == 7 { cookie = value }
        }
        guard let cookie, !cookie.isEmpty, cookie.count <= 1024 else { throw SwiftRTCError("Missing SCTP state cookie.") }
        peerTag = proposedTag; receivedTSN = initial &- 1; remoteWindow = Int(min(window, 131072))
        state = .cookieEchoed
        try sendHandshake(chunk: Self.chunk(10, body: cookie), tag: peerTag, now: now)
    }
    private func enqueue(_ data: Data, ppid: UInt32, unordered: Bool) throws {
        guard sent.reduce(0, { $0 + $1.chunk.count }) + data.count + 1100 <= 131072 else { throw SwiftRTCError("SCTP buffered event budget exhausted.") }
        let sequence = unordered ? 0 : streamSequence
        if !unordered { streamSequence &+= 1 }
        for offset in stride(from: 0, to: data.count, by: 960) {
            let end = min(data.count, offset + 960), tsn = nextTSN; nextTSN &+= 1
            var body = Data(); body.rtc32(tsn); body.rtc16(0); body.rtc16(sequence); body.rtc32(ppid)
            body.append(data.subdata(in: offset..<end))
            let flags: UInt8 = (unordered ? 4 : 0) | (offset == 0 ? 2 : 0) | (end == data.count ? 1 : 0)
            sent.append(Sent(tsn: tsn, chunk: Self.chunk(0, flags: flags, body: body)))
        }
    }
    private func pump(now: UInt64) throws {
        guard state == .established else { return }
        var inFlight = sent.filter { $0.sentAt != nil }.reduce(0) { $0 + $1.chunk.count }
        for index in sent.indices where sent[index].sentAt == nil {
            guard inFlight + sent[index].chunk.count <= min(congestionWindow, max(1100, remoteWindow)) else { break }
            try transmit(sent[index].chunk)
            sent[index].sentAt = now; sent[index].attempts = 1
            highestSent = sent[index].tsn; inFlight += sent[index].chunk.count
        }
    }
    private func retransmit(index: Int, now: UInt64) throws {
        guard sent[index].attempts < 8 else { throw SwiftRTCError("The reliable event channel timed out.", isNetworkFailure: true) }
        try transmit(sent[index].chunk); sent[index].sentAt = now; sent[index].attempts += 1; sent[index].missingReports = 0
    }
    private static func atOrBefore(_ lhs: UInt32, _ rhs: UInt32) -> Bool { Int32(bitPattern: lhs &- rhs) <= 0 }
    private func sack(_ body: Data, now: UInt64) throws {
        guard state == .established else { return }
        var reader = RTCReader(body)
        let cumulative = try reader.u32(), window = try reader.u32(), gapCount = Int(try reader.u16()), duplicateCount = Int(try reader.u16())
        guard gapCount <= 128, duplicateCount <= 128, let highestSent, Self.atOrBefore(cumulative, highestSent) else { return }
        var gaps: [(UInt16,UInt16)] = []
        var previous: UInt16 = 0
        for _ in 0..<gapCount {
            let first = try reader.u16(), last = try reader.u16()
            guard first > previous, last >= first, Self.atOrBefore(cumulative &+ UInt32(last), highestSent) else { throw SwiftRTCError("Invalid SCTP gap ACK.") }
            previous = last; gaps.append((first,last))
        }
        _ = try reader.take(duplicateCount * 4)
        guard reader.remaining == 0 else { throw SwiftRTCError("Invalid SCTP acknowledgment.") }
        remoteWindow = Int(min(window, 131072))
        var acknowledged: Set<UInt32> = [], acknowledgedBytes = 0
        let highestAck = cumulative &+ UInt32(gaps.last?.1 ?? 0)
        for index in sent.indices {
            guard let sentAt = sent[index].sentAt else { continue }
            let tsn = sent[index].tsn, relative = tsn &- cumulative
            if Self.atOrBefore(tsn, cumulative) || gaps.contains(where: { relative >= $0.0 && relative <= $0.1 }) {
                acknowledged.insert(tsn); acknowledgedBytes += sent[index].chunk.count
                if sent[index].attempts == 1 && now >= sentAt { updateRTT(Double(now - sentAt)) }
            } else if Self.atOrBefore(tsn, highestAck) {
                sent[index].missingReports += 1
                if sent[index].missingReports == 3 { try retransmit(index: index, now: now) }
            }
        }
        sent.removeAll { acknowledged.contains($0.tsn) }
        if acknowledgedBytes > 0 {
            let increase = congestionWindow < slowStartThreshold ? min(acknowledgedBytes, 1100) : max(1, 1100 * acknowledgedBytes / congestionWindow)
            congestionWindow = min(65536, congestionWindow + increase)
        }
    }
    private func updateRTT(_ sample: Double) {
        let sample = max(1, sample)
        if let srtt = smoothedRTT {
            rttVariance = 0.75 * rttVariance + 0.25 * abs(srtt - sample)
            smoothedRTT = 0.875 * srtt + 0.125 * sample
        } else { smoothedRTT = sample; rttVariance = sample / 2 }
        rto = UInt64(min(3000, max(200, smoothedRTT! + 4 * rttVariance)))
    }
    private func receiveData(_ body: Data, flags: UInt8, now: UInt64) throws {
        guard state == .established, let cumulative = receivedTSN else { return }
        var reader = RTCReader(body)
        let tsn = try reader.u32(), stream = try reader.u16(), sequence = try reader.u16(), ppid = try reader.u32()
        let payload = try reader.take(reader.remaining)
        guard stream == 0, flags & 0xf8 == 0, [UInt32(50),51,53,56,57].contains(ppid), flags & 4 == 0 || ppid == 50 else {
            throw SwiftRTCError("Unsupported SCTP stream or message mode.")
        }
        if Self.atOrBefore(tsn, cumulative) || received[tsn] != nil { try acknowledge(); return }
        guard tsn &- cumulative <= 128,
              received.values.reduce(0, { $0 + $1.payload.count }) + payload.count <= 131072 else { try acknowledge(); return }
        received[tsn] = Received(flags: flags, stream: stream, sequence: sequence, ppid: ppid, payload: payload)
        while let current = received.removeValue(forKey: receivedTSN! &+ 1) {
            receivedTSN = receivedTSN! &+ 1
            let unordered = current.flags & 4 != 0
            if current.flags & 2 != 0 {
                guard message == nil else { throw SwiftRTCError("Interleaved SCTP messages were not negotiated.") }
                message = Message(unordered: unordered, sequence: current.sequence, ppid: current.ppid, data: Data())
            }
            guard var active = message, active.unordered == unordered, active.ppid == current.ppid,
                  unordered || active.sequence == current.sequence, active.data.count + current.payload.count <= 65536 else {
                throw SwiftRTCError("Invalid or oversized SCTP message fragments.")
            }
            active.data.append(current.payload); message = active
            if current.flags & 1 != 0 {
                message = nil
                if !unordered {
                    guard active.sequence == expectedStreamSequence else { throw SwiftRTCError("SCTP ordered message sequence mismatch.") }
                    expectedStreamSequence &+= 1
                }
                try deliver(active)
            }
        }
        pendingAckCount += 1
        if pendingAckCount >= 2 || tsn != cumulative &+ 1 || ppid == 50 { try acknowledge() }
        else if sackDeadline == nil { sackDeadline = now + 40 }
        if let reset = pendingReset, Self.atOrBefore(reset.lastTSN, receivedTSN!) { try resetResponse(reset.request, result: 1); finish() }
    }
    private func deliver(_ message: Message) throws {
        if message.ppid == 50 {
            // The Live endpoint includes word padding in its DCEP ACK payload.
            // Accept only the one-byte ACK or that observed zero-padded form.
            guard message.data == Data([2]) || message.data == Data([2,0,0,0]) else {
                throw SwiftRTCError("Unexpected DCEP control message.")
            }
            channelReady = true
        } else {
            guard channelReady, messages.count < 128 else { throw SwiftRTCError("Invalid event channel message.") }
            switch message.ppid {
            case 51:
                guard String(data: message.data, encoding: .utf8) != nil else { throw SwiftRTCError("Invalid event channel message.") }
                messages.append(.text(message.data))
            case 53: messages.append(.binary(message.data))
            case 56:
                guard String(data: message.data, encoding: .utf8) != nil else { throw SwiftRTCError("Invalid event channel message.") }
                messages.append(.text(Data()))
            case 57:
                guard message.data.count == 1 else { throw SwiftRTCError("Invalid empty event channel message.") }
                messages.append(.binary(Data()))
            default: throw SwiftRTCError("Invalid event channel message.")
            }
        }
    }
    private func acknowledge() throws {
        guard let cumulative = receivedTSN else { return }
        let offsets = received.keys.map { $0 &- cumulative }.sorted()
        var gaps: [(UInt16,UInt16)] = []
        for offset in offsets {
            let value = UInt16(offset)
            if let last = gaps.last, value == last.1 + 1 { gaps[gaps.count - 1].1 = value }
            else { gaps.append((value,value)) }
        }
        var body = Data(); body.rtc32(cumulative)
        let buffered = received.values.reduce(0, { $0 + $1.payload.count }) + (message?.data.count ?? 0)
        body.rtc32(UInt32(max(0, 131072 - buffered))); body.rtc16(UInt16(gaps.count)); body.rtc16(0)
        for (first,last) in gaps { body.rtc16(first); body.rtc16(last) }
        try transmit(Self.chunk(3, body: body)); sackDeadline = nil; pendingAckCount = 0
    }
    private func reconfigure(_ body: Data) throws {
        var reader = RTCReader(body)
        while reader.remaining > 0 {
            let type = try reader.u16(), length = Int(try reader.u16())
            guard length >= 4 else { throw SwiftRTCError("Invalid SCTP reset parameter.") }
            var parameter = RTCReader(try reader.take(length - 4))
            if reader.remaining > 0 { _ = try reader.take((4 - length % 4) % 4) }
            if type == 13 {
                let request = try parameter.u32(); _ = try parameter.u32(); let last = try parameter.u32()
                while parameter.remaining > 0 { guard try parameter.u16() == 0 else { throw SwiftRTCError("Unknown SCTP reset stream.") } }
                if let receivedTSN, Self.atOrBefore(last, receivedTSN) { try resetResponse(request, result: 1); finish() }
                else { pendingReset = (request,last); try resetResponse(request, result: 6) }
            }
        }
    }
    private func resetResponse(_ request: UInt32, result: UInt32) throws {
        var body = Data(); body.rtc32(request); body.rtc32(result)
        try transmit(Self.chunk(130, body: Self.parameter(16, body)))
    }
    private func finish() { state = .closed; closed = true; channelReady = false; handshakeDeadline = nil; sackDeadline = nil }
}
